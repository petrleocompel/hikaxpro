import re
import uuid
from datetime import datetime
from typing import Optional, Union
from xml.etree import ElementTree

import consts
from errors import errors
from models.LogSearch import LogSearchItem, LogSearchPage

# Response examples in the guide use isapi.com; the UI request uses isapi.org.
# Parsing matches local names after a real XML parse so either default namespace works.
_MAJOR_TYPES = ("Alarm", "Operation", "Exception", "Event", "Mandatory")
_MINOR_TYPE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
_CONTINUATIONS = {"OK", "MORE", "NO MATCHES"}
# Never copy arbitrary device text into exceptions.
_SAFE_STATUS_FIELDS = {
    "statusCode": {"1", "2", "3", "4", "5", "6", "7"},
    "statusString": {"Invalid Operation", "Invalid XML Content", "Invalid XML Format", "Device Busy"},
    "subStatusCode": {"lowPrivilege", "notSupport", "badXmlContent", "badXmlFormat"},
}
_XML_ERRORS = (ElementTree.ParseError, LookupError, ValueError)
_MAX_RESPONSE_BYTES = 1_048_576


def format_log_search_time(value: Union[datetime, str]) -> str:
    """Format a panel wall clock as YYYY-MM-DDTHH:MM:SSZ.

    The web UI replaces the space in the selected time with T and appends Z.
    It does not convert that clock to UTC. Naive datetimes are sent the same way.
    """
    if isinstance(value, datetime):
        if value.tzinfo is not None or value.microsecond:
            raise ValueError(
                "log search time must be a naive datetime with second precision; "
                "the panel UI sends that wall clock with a Z suffix and does not convert time zones"
            )
        return value.strftime("%Y-%m-%dT%H:%M:%SZ")
    if not isinstance(value, str):
        raise TypeError("log search time must be a naive datetime or a YYYY-MM-DD HH:MM:SS string")

    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1]
    text = text.replace(" ", "T", 1)
    try:
        parsed = datetime.strptime(text, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        raise ValueError(
            "log search time must be YYYY-MM-DD HH:MM:SS or YYYY-MM-DDTHH:MM:SSZ"
        ) from None
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_meta_id(major_type: Optional[str], minor_type: Optional[str]) -> str:
    """Build the general-log metaId. Receiver logs use log.std-cgi.com and are not selected here."""
    major = "All" if major_type is None else major_type
    minor = "All" if minor_type is None else minor_type
    if not isinstance(major, str) or not isinstance(minor, str):
        raise TypeError("log search major_type and minor_type must be strings")
    if major == "All":
        if minor != "All":
            raise ValueError("log search minor_type requires a major_type")
        return consts.LOG_SEARCH_META_ROOT
    if major not in _MAJOR_TYPES:
        raise ValueError(
            "log search major_type must be one of Alarm, Operation, Exception, Event, Mandatory"
        )
    if minor == "All":
        return f"{consts.LOG_SEARCH_META_ROOT}/{major}"
    if _MINOR_TYPE_RE.fullmatch(minor) is None or minor.endswith("-"):
        raise ValueError("log search minor_type must be a single log-type token")
    return f"{consts.LOG_SEARCH_META_ROOT}/{major}/{minor}"


def normalize_search_id(search_id: Optional[str]) -> str:
    if search_id is None:
        return str(uuid.uuid4())
    if not isinstance(search_id, str):
        raise TypeError("search_id must be a UUID string")
    text = search_id.strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    try:
        return str(uuid.UUID(text))
    except ValueError:
        raise ValueError("search_id must be a UUID string") from None


def validate_page(search_result_position: int, max_results: int):
    if isinstance(search_result_position, bool) or not isinstance(search_result_position, int):
        raise TypeError("search_result_position must be an integer")
    if search_result_position < 0:
        raise ValueError("search_result_position must be non-negative")
    if isinstance(max_results, bool) or not isinstance(max_results, int):
        raise TypeError("max_results must be an integer")
    if max_results < 1 or max_results > consts.LOG_SEARCH_MAX_RESULTS:
        raise ValueError(f"max_results must be from 1 to {consts.LOG_SEARCH_MAX_RESULTS}")


def build_log_search_body(
    search_id: str,
    meta_id: str,
    start_time: str,
    end_time: str,
    max_results: int,
    search_result_position: int,
) -> str:
    """Serialize CMSearchDescription in the element order the panel UI sends."""
    root = ElementTree.Element(
        "CMSearchDescription", {"version": "2.0", "xmlns": consts.ISAPI_XML_SCHEMA}
    )
    ElementTree.SubElement(root, "searchID").text = search_id
    ElementTree.SubElement(root, "metaId").text = meta_id
    span_list = ElementTree.SubElement(root, "timeSpanList")
    span = ElementTree.SubElement(span_list, "timeSpan")
    ElementTree.SubElement(span, "startTime").text = start_time
    ElementTree.SubElement(span, "endTime").text = end_time
    ElementTree.SubElement(root, "maxResults").text = str(max_results)
    ElementTree.SubElement(root, consts.LOG_SEARCH_POSITION_TAG).text = str(search_result_position)
    return ElementTree.tostring(root, encoding="utf-8", xml_declaration=True).decode("utf-8")


def parse_log_search_response(
    payload: bytes,
    search_id: str,
    search_result_position: int,
    max_results: int,
) -> LogSearchPage:
    if len(payload) > _MAX_RESPONSE_BYTES:
        raise errors.LogSearchError(
            f"log search response exceeded {_MAX_RESPONSE_BYTES} bytes"
        )
    try:
        root = ElementTree.fromstring(payload)
    except _XML_ERRORS:
        raise errors.LogSearchError("log search response XML could not be parsed") from None

    if _local(root.tag) == "ResponseStatus":
        raise errors.LogSearchError(f"log search failed ({_status_detail(root)})")
    if _local(root.tag) != "CMSearchResult":
        raise errors.LogSearchError("log search response was not CMSearchResult")

    response_status = _parse_bool(_child_text(root, "responseStatus"))
    response_status_strg = _child_text(root, "responseStatusStrg")
    if response_status_strg is not None:
        response_status_strg = response_status_strg.strip().upper()
        if response_status_strg not in _CONTINUATIONS:
            raise errors.LogSearchError("log search returned an unknown responseStatusStrg")
    if response_status and not response_status_strg:
        raise errors.LogSearchError("log search response omitted responseStatusStrg")

    returned_id = _child_text(root, "searchID")
    if returned_id:
        try:
            search_id = normalize_search_id(returned_id)
        except (TypeError, ValueError):
            pass

    num_of_matches = _parse_count(_child_text(root, "numOfMatches"))
    items = tuple(_parse_item(node) for node in _match_items(root))
    more = response_status and response_status_strg == "MORE"
    if more and not items:
        raise errors.LogSearchError("log search returned MORE without any matches")
    next_position = search_result_position + len(items) if more else None
    return LogSearchPage(
        search_id=search_id,
        response_status=response_status,
        response_status_strg=response_status_strg,
        num_of_matches=num_of_matches,
        search_result_position=search_result_position,
        max_results=max_results,
        items=items,
        more=more,
        next_search_position=next_position,
    )


def failure_detail(payload: bytes, status_code: int) -> str:
    if len(payload) > _MAX_RESPONSE_BYTES:
        return f"HTTP {status_code}, response too large"
    try:
        root = ElementTree.fromstring(payload)
    except _XML_ERRORS:
        return f"HTTP {status_code}"
    if _local(root.tag) != "ResponseStatus":
        return f"HTTP {status_code}"
    return f"HTTP {status_code}, {_status_detail(root)}"


def _parse_item(node: ElementTree.Element) -> LogSearchItem:
    meta_id = _descendant_text(node, "metaId")
    major_type = None
    minor_type = None
    if meta_id:
        parts = meta_id.split("/")
        if len(parts) > 1 and parts[1]:
            major_type = parts[1]
        if len(parts) > 2 and parts[2]:
            minor_type = parts[2]
    ip_address = _descendant_text(node, "ipAddress")
    if ip_address == "0.0.0.0":
        ip_address = ""
    return LogSearchItem(
        start_time=_descendant_text(node, "StartDateTime"),
        meta_id=meta_id,
        major_type=major_type,
        minor_type=minor_type,
        user_name=_descendant_text(node, "userName"),
        ip_address=ip_address,
        operation_object=_descendant_text(node, "object"),
        params=_descendant_text(node, "params"),
        addition_information=_descendant_text(node, "additionInformation"),
        para_type=_descendant_text(node, "paraType"),
        sequence=_descendant_text(node, "seq"),
    )


def _match_items(root: ElementTree.Element):
    for node in root.iter():
        if _local(node.tag) == "matchList":
            return [child for child in list(node) if _local(child.tag) == "searchMatchItem"]
    return [node for node in root.iter() if _local(node.tag) == "searchMatchItem"]


def _parse_bool(value: Optional[str]) -> bool:
    if value is None:
        raise errors.LogSearchError("log search response omitted responseStatus")
    token = value.strip().lower()
    if token == "true":
        return True
    if token == "false":
        return False
    raise errors.LogSearchError("log search responseStatus was not true or false")


def _parse_count(value: Optional[str]) -> Optional[int]:
    if value is None or value.strip() == "":
        return None
    try:
        count = int(value.strip())
    except ValueError:
        raise errors.LogSearchError("log search numOfMatches was not an integer") from None
    if count < 0:
        raise errors.LogSearchError("log search numOfMatches was negative")
    return count


def _status_detail(root: ElementTree.Element) -> str:
    parts = []
    for name, allowed in _SAFE_STATUS_FIELDS.items():
        value = _child_text(root, name)
        if value in allowed:
            parts.append(f"{name}={value}")
    return ", ".join(parts) if parts else "no status details"


def _child_text(node: ElementTree.Element, name: str) -> Optional[str]:
    for child in list(node):
        if _local(child.tag) == name:
            return child.text if child.text is not None else ""
    return None


def _descendant_text(node: ElementTree.Element, name: str) -> Optional[str]:
    for child in node.iter():
        if child is node:
            continue
        if _local(child.tag) == name:
            return child.text if child.text is not None else ""
    return None


def _local(tag: str) -> str:
    if tag.startswith("{"):
        return tag.partition("}")[2]
    return tag
