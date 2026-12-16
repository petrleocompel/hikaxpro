#!/usr/bin/env python3
"""Offline summary of a saved ISAPI alertStream HTTP response.

Reads a local file or stdin. Does not open a socket, import hikaxpro, or
print raw field values. See docs/ALERTSTREAM_PROBE.md.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from typing import Optional

MAX_INPUT = 8 * 1024 * 1024
MAX_HEADER_BYTES = 64 * 1024
MAX_PART_BYTES = 1024 * 1024
MAX_PARTS = 100
MAX_DEPTH = 6
MAX_ARRAY_ITEMS = 20
MAX_FIELD_PATHS = 64

# Documented ISAPI schemas, then the vendor schema. Other URIs are omitted.
XMLNS_ROLES = {
    "http://www.isapi.org/ver20/XMLSchema": "isapi_org",
    "http://www.isapi.com/ver20/XMLSchema": "isapi_com",
    "http://www.hikvision.com/ver20/XMLSchema": "vendor_hikvision",
}
DOCUMENTED_XMLNS_ROLES = frozenset({"isapi_org", "isapi_com"})
KNOWN_VERSIONS = frozenset({"1.0", "2.0"})
KNOWN_ROOTS = frozenset({"EventNotificationAlert"})
KNOWN_STATES = frozenset({"active", "inactive"})
KNOWN_PROTOCOLS = frozenset({"HTTP", "HTTPS"})
KNOWN_CID_CONTAINERS = frozenset({"cidEvent", "CIDEvent"})
KNOWN_CID_TYPES = frozenset({"armAndDisarm", "zoneAlarmTamper"})
KNOWN_MEDIA = frozenset(
    {
        "multipart/mixed",
        "multipart/form-data",
        "multipart/x-mixed-replace",
        "application/xml",
        "text/xml",
        "application/json",
        "text/html",
        "application/xhtml+xml",
        "image/jpeg",
        "image/png",
        "application/octet-stream",
    }
)
KNOWN_FIELDS = frozenset(
    {
        "EventNotificationAlert",
        "ipAddress",
        "ipv6Address",
        "portNo",
        "protocol",
        "macAddress",
        "channelID",
        "dateTime",
        "activePostCount",
        "eventType",
        "eventState",
        "eventDescription",
        "channelName",
        "deviceID",
        "uuid",
        "cidEvent",
        "CIDEvent",
        "type",
        "uploadTime",
        "upload",
        "trigger",
        "code",
        "system",
        "zone",
        "version",
        "dynChannelID",
        "Extensions",
    }
)
BOUNDARY_RE = re.compile(r"[A-Za-z0-9'()+_,./:=?-]{1,70}")
_XML_ENCODING_RE = re.compile(
    br"""^(?:\xef\xbb\xbf)?<\?xml\s+[^?]*?\bencoding\s*=\s*(['"])([^'"]*)\1""",
    re.IGNORECASE,
)
_XML_ENCODINGS = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "us-ascii": "ascii",
    "ascii": "ascii",
    "iso-8859-1": "iso-8859-1",
    "latin-1": "iso-8859-1",
    "latin1": "iso-8859-1",
}
_REQUEST_PREFIXES = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ")
_BODYLESS_METHODS = {b"GET", b"HEAD", b"DELETE", b"OPTIONS"}
_HEADER_END = re.compile(rb"\r\n\r\n|\n\n")

# Leaf names whose values are identifiers or other raw personal data.
# Paths are reported; values are not.
IDENTIFIER_LEAVES = frozenset(
    {
        "ipaddress",
        "ipv6address",
        "macaddress",
        "deviceid",
        "uuid",
        "channelname",
        "devicename",
        "serialnumber",
        "serialno",
        "username",
        "password",
        "customid",
    }
)

# Single tokens taken from the general ISAPI event lists (EventTrigger remark
# and appendix entries that were not split across lines). This is not an
# AX Pro zone taxonomy. cidEvent is intentionally absent.
GENERAL_ISAPI_EVENT_TYPES = frozenset(
    {
        "AID",
        "ANPR",
        "GPSUpload",
        "HFPD",
        "HUMANATTRIBUTE",
        "HVTVehicleDetection",
        "IO",
        "LFPD",
        "PALMismatch",
        "PIR",
        "POS",
        "PeopleCounting",
        "SevereHDFailure",
        "TFS",
        "TPS",
        "VMD",
        "WLSensor",
        "abandonedObject",
        "abnormalDriving",
        "alarmResult",
        "allVehicleList",
        "analytics",
        "attendedBaggage",
        "audioexception",
        "badvideo",
        "blackList",
        "blackListFaceContrast",
        "cardMatch",
        "certificateRevocation",
        "collision",
        "congestion",
        "construction",
        "counting",
        "defocus",
        "diskUnformat",
        "diskerror",
        "diskfull",
        "dredgerDetection",
        "faceCapture",
        "faceContrast",
        "faceLib",
        "faceSnap",
        "facedetection",
        "fanfailure",
        "fielddetection",
        "fireDetection",
        "group",
        "hdBadBlock",
        "hdImpact",
        "heatMap",
        "heatmap",
        "highHDTemperature",
        "highTempAlarm",
        "hotSpare",
        "humanAttribute",
        "illaccess",
        "illegalParking",
        "intersectionAnalysis",
        "ipconflict",
        "leavePosition",
        "linedetection",
        "loitering",
        "lowHDTemperature",
        "luma",
        "mixedTargetDetection",
        "nicbroken",
        "otherVehicleList",
        "overSpeed",
        "overheat",
        "parallelParking",
        "parking",
        "parkingState",
        "pedestrian",
        "peopleDetection",
        "personDensityDetection",
        "personQueueDetecton",
        "poe",
        "poePowerException",
        "radifailure",
        "raidfailure",
        "rapidMove",
        "recordException",
        "recordingfailure",
        "regionEntrance",
        "regionExiting",
        "resolutionmismatch",
        "retention",
        "reverseEntrance",
        "roadblock",
        "rollover",
        "running",
        "safetyHelmetDetection",
        "shelteralarm",
        "shipsDetection",
        "shipsFlowDetection",
        "smokeDetection",
        "spareException",
        "storageDetection",
        "tamperdetection",
        "temperature",
        "thermometry",
        "trafficAccident",
        "unattendedBaggage",
        "vehicledetection",
        "videoException",
        "videoloss",
        "videomismatch",
        "violentMotion",
        "voltageinstable",
        "whitelist",
        "whiteListFaceContrast",
    }
)
RECOGNIZED_EVENT_TYPES = GENERAL_ISAPI_EVENT_TYPES | {"heartBeat", "cidEvent"}

CAPTURE_NOTE_ORDER = (
    "empty_input",
    "input_capped",
    "http_request_not_response",
    "http_response_missing",
    "multiple_http_exchanges",
    "http_exchange_unframed",
    "http_headers_incomplete",
    "http_status_not_200",
    "chunked_decode_failed",
    "not_multipart",
    "boundary_inferred",
    "boundary_rejected",
    "framing_not_found",
    "framing_interrupted",
    "capture_truncated",
    "part_limit",
    "media_type_withheld",
    "field_paths_limited",
    "heartbeat_only",
    "no_heartbeat",
    "no_event",
    "single_complete_part",
    "cid_without_type",
    "attachment_present",
    "identifier_fields_present",
)

READING_INTRO = (
    "This is an offline reading of saved bytes. It does not show whether "
    "disarmed zone motion is sent on alertStream."
)


def analyze_bytes(data: bytes) -> dict:
    """Return a privacy-preserving summary of a saved response."""
    notes: set[str] = set()
    truncated = False
    if len(data) > MAX_INPUT:
        data = data[:MAX_INPUT]
        notes.add("input_capped")
        truncated = True

    report = _empty_report(len(data))
    if not data.strip():
        notes.add("empty_input")
        notes.add("no_event")
        return _finish(report, notes)

    data, frame_notes, rejected = _frame_capture(data)
    notes.update(frame_notes)
    if rejected:
        report["truncated"] = truncated or "capture_truncated" in notes
        notes.add("no_event")
        return _finish(report, notes)

    status: Optional[int] = None
    headers: dict[str, str] = {}
    body = data
    if data.startswith(b"HTTP/"):
        split = _split_http(data)
        if split is None:
            notes.add("http_headers_incomplete")
            notes.add("capture_truncated")
            notes.add("no_event")
            report["truncated"] = True
            return _finish(report, notes)
        status, headers, body = split

    report["http_status"] = status
    if status is not None and status != 200:
        notes.add("http_status_not_200")

    media, params = _content_type_parts(headers.get("content-type", ""))
    public_media, media_withheld = _known_media(media)
    # A non-multipart body is one part and counts its own media type.
    # An unknown multipart subtype is not repeated on the parts.
    header_tokens = 1 if media_withheld and media.startswith("multipart/") else 0
    if media_withheld:
        notes.add("media_type_withheld")
    report["media_type"] = public_media
    report["withheld_tokens"] = header_tokens

    if "http_status_not_200" in notes:
        # A server error can contain event-shaped data. Skip its body entirely.
        part = _blank_part(0, public_media, len(body), not truncated)
        if media in {"text/html", "application/xhtml+xml"}:
            part["notes"].append("html_body")
        report["parts"] = [part]
        report["truncated"] = truncated
        report["withheld_tokens"] = int(media_withheld)
        notes.add("no_event")
        return _finish(report, notes)

    if "chunked" in headers.get("transfer-encoding", "").lower():
        decoded, chunk_truncated, _consumed, fatal = _decode_chunked(body)
        if fatal:
            notes.add("chunked_decode_failed")
            notes.add("capture_truncated")
            notes.add("no_event")
            report["truncated"] = True
            return _finish(report, notes)
        body = decoded
        if chunk_truncated:
            notes.add("capture_truncated")
            truncated = True
    elif "content-length" in headers:
        length, reason = _part_length(headers["content-length"])
        if reason:
            notes.add(reason)
        if length is not None:
            if len(body) < length:
                notes.add("capture_truncated")
                truncated = True
            body = body[:length]

    boundary = params.get("boundary") or ""
    part_notes: list[str] = []
    if media.startswith("multipart/"):
        if boundary and _boundary_ok(boundary):
            report["boundary"] = "present"
            raw_parts, part_notes, framing_truncated = _split_multipart(body, boundary)
        elif boundary:
            report["boundary"] = "present"
            notes.add("boundary_rejected")
            raw_parts, framing_truncated = [], False
        else:
            inferred = _infer_boundary(body)
            if inferred:
                report["boundary"] = "inferred"
                notes.add("boundary_inferred")
                raw_parts, part_notes, framing_truncated = _split_multipart(body, inferred)
            else:
                report["boundary"] = "absent"
                notes.add("framing_not_found")
                raw_parts, framing_truncated = [], False
    else:
        inferred = _infer_boundary(body) if not media else None
        if inferred:
            report["boundary"] = "inferred"
            notes.add("boundary_inferred")
            raw_parts, part_notes, framing_truncated = _split_multipart(body, inferred)
        else:
            report["boundary"] = "absent"
            notes.add("not_multipart")
            raw_parts = [
                {
                    "media_type": media or None,
                    "headers": {},
                    "body": body,
                    "complete": not truncated,
                    "length_note": None,
                    "reported_length": None,
                }
            ]
            framing_truncated = False

    notes.update(part_notes)
    if framing_truncated:
        truncated = True
        if "capture_truncated" not in notes and "part_limit" not in notes:
            notes.add("capture_truncated")
        if "framing_interrupted" in notes or any(
            item == "capture_truncated" for item in part_notes
        ):
            notes.add("capture_truncated")

    parts = [_summarize_part(index, raw) for index, raw in enumerate(raw_parts)]
    if "part_limit" in notes:
        truncated = True

    report["parts"] = parts
    report["truncated"] = truncated or any(not part["complete"] for part in parts)
    if any(not part["complete"] for part in parts):
        notes.add("capture_truncated")
    _fill_aggregates(report, notes, header_tokens)
    return _finish(report, notes)


def render_text(report: dict) -> str:
    lines = [
        "alertStream offline summary",
        f"input_bytes: {report['input_bytes']}",
        "http_status: " + _plain(report.get("http_status")),
        "media_type: " + _plain(report.get("media_type")),
        f"boundary: {report['boundary']}",
        f"truncated: {'yes' if report['truncated'] else 'no'}",
        f"heartbeat_count: {report['heartbeat_count']}",
        f"event_count: {report['event_count']}",
        "heartbeat_rules: " + ", ".join(report["heartbeat_rules"]),
        "event_types: " + ", ".join(report["event_types"]),
        "cid_containers: " + ", ".join(report["cid_containers"]),
        "cid_types: " + ", ".join(report["cid_types"]),
        "field_paths: " + ", ".join(report["field_paths"]),
        "identifier_fields: " + ", ".join(report["identifier_fields"]),
        f"withheld_field_names: {report['withheld_field_names']}",
        f"withheld_tokens: {report['withheld_tokens']}",
        "notes: " + ", ".join(report["notes"]),
    ]
    for part in report["parts"]:
        bits = [
            f"part {part['index']}:",
            f"kind={part['kind']}",
            f"complete={'yes' if part['complete'] else 'no'}",
            f"bytes={part['byte_length']}",
        ]
        for key in (
            "media_type",
            "heartbeat_rule",
            "event_type",
            "event_type_label",
            "event_state",
            "protocol",
            "cid_container",
            "cid_type",
            "cid_type_label",
            "root",
            "version",
            "xmlns_role",
        ):
            value = part.get(key)
            if value:
                bits.append(f"{key}={value}")
        if part.get("xmlns_documented") is True:
            bits.append("xmlns_documented=yes")
        elif part.get("xmlns_documented") is False:
            bits.append("xmlns_documented=no")
        if part.get("withheld_field_names"):
            bits.append(f"withheld_field_names={part['withheld_field_names']}")
        if part.get("withheld_tokens"):
            bits.append(f"withheld_tokens={part['withheld_tokens']}")
        if part.get("notes"):
            bits.append("notes=" + ",".join(part["notes"]))
        lines.append(" ".join(bits))
    lines.append("reading:")
    lines.extend(f"- {sentence}" for sentence in report["reading"])
    return "\n".join(lines) + "\n"


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Summarize a saved ISAPI alertStream HTTP response from a file "
            "or stdin. Does not contact a device."
        )
    )
    parser.add_argument(
        "source",
        nargs="?",
        default="-",
        help="Path to a saved response, or - to read stdin",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the summary as JSON",
    )
    args = parser.parse_args(argv)
    source = args.source
    if source.lower().startswith(("http://", "https://")):
        sys.stderr.write(
            "This tool reads a local file or stdin. It does not open network URLs.\n"
        )
        return 2
    try:
        if source == "-":
            if sys.stdin.isatty():
                parser.print_help(sys.stderr)
                return 2
            data = sys.stdin.buffer.read(MAX_INPUT + 1)
        else:
            with open(source, "rb") as handle:
                data = handle.read(MAX_INPUT + 1)
    except OSError:
        sys.stderr.write("Saved response could not be read.\n")
        return 2
    try:
        report = analyze_bytes(data)
    except Exception:
        sys.stderr.write("Saved response could not be summarized.\n")
        return 2
    sys.stdout.write(render_json(report) if args.json else render_text(report))
    return 0


def _empty_report(size: int) -> dict:
    return {
        "input_bytes": size,
        "http_status": None,
        "media_type": None,
        "boundary": "absent",
        "truncated": False,
        "parts": [],
        "heartbeat_count": 0,
        "event_count": 0,
        "heartbeat_rules": [],
        "event_types": [],
        "cid_containers": [],
        "cid_types": [],
        "field_paths": [],
        "identifier_fields": [],
        "withheld_field_names": 0,
        "withheld_tokens": 0,
        "notes": [],
        "reading": [],
    }


def _finish(report: dict, notes: set[str]) -> dict:
    report["notes"] = _ordered_notes(notes)
    report["reading"] = _reading(report)
    return report


def _plain(value: Optional[object]) -> str:
    if value is None:
        return "none"
    return str(value)


def _add_note(notes: list[str], name: str) -> None:
    if name not in notes:
        notes.append(name)


def _ordered_notes(notes: set[str]) -> list[str]:
    ordered = [note for note in CAPTURE_NOTE_ORDER if note in notes]
    extras = sorted(notes.difference(CAPTURE_NOTE_ORDER))
    return ordered + extras


def _remember(items: list[str], value: Optional[str]) -> None:
    if value and value not in items:
        items.append(value)


def _fill_aggregates(report: dict, notes: set[str], header_tokens: int) -> None:
    parts = report["parts"]
    paths: set[str] = set()
    identifiers: set[str] = set()
    withheld_names = 0
    withheld_tokens = header_tokens
    path_limited = False
    for part in parts:
        if part["kind"] == "heartbeat":
            report["heartbeat_count"] += 1
            _remember(report["heartbeat_rules"], part.get("heartbeat_rule"))
        elif part["kind"] == "event":
            report["event_count"] += 1
            _remember(report["event_types"], part.get("event_type"))
        if part["kind"] == "attachment":
            notes.add("attachment_present")
        _remember(report["cid_containers"], part.get("cid_container"))
        _remember(report["cid_types"], part.get("cid_type"))
        if part.get("cid_container") and not part.get("cid_type"):
            notes.add("cid_without_type")
        withheld_names += part.get("withheld_field_names") or 0
        withheld_tokens += part.get("withheld_tokens") or 0
        if not path_limited:
            for path in part["field_paths"]:
                if path in paths:
                    continue
                if len(paths) >= MAX_FIELD_PATHS:
                    notes.add("field_paths_limited")
                    path_limited = True
                    break
                paths.add(path)
        for path in part["identifier_fields"]:
            if len(identifiers) >= MAX_FIELD_PATHS:
                notes.add("field_paths_limited")
                break
            identifiers.add(path)
    report["field_paths"] = sorted(paths)
    report["identifier_fields"] = sorted(identifiers)
    report["withheld_field_names"] = withheld_names
    report["withheld_tokens"] = withheld_tokens
    if report["identifier_fields"]:
        notes.add("identifier_fields_present")
    parsed = [part for part in parts if part["kind"] in {"heartbeat", "event", "inconclusive"}]
    if report["heartbeat_count"] == 0 and parsed:
        notes.add("no_heartbeat")
    if (
        report["heartbeat_count"] > 0
        and report["event_count"] == 0
        and parts
        and all(part["kind"] in {"heartbeat", "empty"} for part in parts)
    ):
        notes.add("heartbeat_only")
    if report["event_count"] == 0:
        notes.add("no_event")
    if sum(1 for part in parts if part["complete"]) == 1:
        notes.add("single_complete_part")


def _reading(report: dict) -> list[str]:
    notes = set(report["notes"])
    part_notes = {note for part in report["parts"] for note in part["notes"]}
    sentences = [READING_INTRO]
    if "empty_input" in notes:
        sentences.append("The input is empty, so there is no format, heartbeat, or event evidence.")
    if "input_capped" in notes:
        sentences.append("Only the first 8 MiB were read. The rest was not summarized.")
    if "http_status_not_200" in notes:
        sentences.append("The status is not 200, so this is not a successful alertStream response.")
    if "http_response_missing" in notes:
        sentences.append("The final request has no response in this capture. No HTTP status was selected.")
    elif "multiple_http_exchanges" in notes and report["http_status"] is not None:
        sentences.append("The capture contains several HTTP exchanges. Only the last response is shown.")
    if "http_exchange_unframed" in notes:
        sentences.append(
            "This file has more than one HTTP exchange, and an earlier response is not length-delimited. "
            "No exchange was summarized, so a challenge is not shown as the final status."
        )
    if "http_request_not_response" in notes:
        sentences.append(
            "The capture includes a request. "
            "Request headers, including any digest material, are not printed."
        )
    if "http_headers_incomplete" in notes:
        sentences.append("The HTTP headers are incomplete or exceed the size limit. No part was read.")
    if "chunked_decode_failed" in notes:
        sentences.append(
            "Chunked transfer encoding was declared but did not decode. The body was not parsed."
        )
    if "not_multipart" in notes:
        sentences.append(
            "The body is not multipart. A documented successful alertStream response "
            "is a persistent multipart body with one XML or JSON document in each part."
        )
    if "boundary_inferred" in notes:
        sentences.append(
            "The boundary was taken from the first body line because the saved bytes "
            "had no Content-Type boundary parameter."
        )
    if "framing_not_found" in notes:
        sentences.append("A multipart type was declared, but no matching boundary was found.")
    if "capture_truncated" in notes or "part_limit" in notes or "part_incomplete" in part_notes:
        sentences.append(
            "The capture stops early. Counts are a lower bound, and a missing close "
            "does not show how the device ends the stream."
        )
    if "part_too_large" in part_notes:
        sentences.append(
            "A length-declared part over 1 MiB was skipped, and later parts in the saved bytes were still read. "
            "The input cap is 8 MiB. A part over 1 MiB is not parsed."
        )
    if "array_not_classified" in part_notes:
        sentences.append(
            "A JSON array with more than one object is inconclusive. "
            "eventType and eventState are not combined across entries."
        )
    if "xml_doctype_rejected" in part_notes:
        sentences.append(
            "An XML DTD or entity declaration was rejected before the parser could expand it."
        )
    if "xml_encoding_rejected" in part_notes:
        sentences.append(
            "An unrecognized XML encoding was not parsed. The encoding name is omitted."
        )
    if "json_depth_limited" in part_notes:
        sentences.append("JSON nested too deeply was not parsed. The document text is omitted.")
    if "content_length_ignored" in part_notes:
        sentences.append(
            "A non-decimal Content-Length was ignored. The length text is omitted."
        )
    if any(part.get("xmlns_role") == "vendor_hikvision" for part in report["parts"]):
        sentences.append(
            "The XML namespace is the vendor Hikvision schema. "
            "It is kept separate from the documented ISAPI schemas."
        )
    if any(part.get("xmlns_role") in DOCUMENTED_XMLNS_ROLES for part in report["parts"]):
        sentences.append("The XML namespace is a documented ISAPI schema.")
    if "heartbeat_only" in notes:
        sentences.append(
            "The only classified messages are documented heartbeats. That shows "
            "heartbeat framing, not which alarms this panel uploads."
        )
    if "no_heartbeat" in notes:
        sentences.append(
            "No documented heartbeat pair is in this capture. A short or cut sample "
            "can omit heartbeats. Absence here is not evidence that the device never sends one."
        )
    if "no_event" in notes and "empty_input" not in notes:
        sentences.append(
            "No alarm or event document was classified. This sample does not show "
            "whether the panel emits cidEvent."
        )
    if "single_complete_part" in notes:
        sentences.append(
            "One complete part cannot show a later heartbeat, a repeat, or a second event type."
        )
    if "alertstream_videoloss_inactive" in report["heartbeat_rules"]:
        sentences.append(
            "eventType videoloss with eventState inactive is the heartbeat test "
            "written for alertStream. It is not a video-loss alarm."
        )
    if "subscription_heartBeat_active" in report["heartbeat_rules"]:
        sentences.append(
            "eventType heartBeat with eventState active matches the subscription "
            "heartbeat example. The alertStream section instead says to treat "
            "videoloss with inactive as the heartbeat."
        )
    if "heartbeat_pair_not_met" in part_notes:
        sentences.append(
            "A heartbeat-like type is present, but it is not one of the two "
            "documented pairs, so it is not counted as a heartbeat."
        )
    if "videoloss_active_is_alarm" in part_notes:
        sentences.append(
            "eventType videoloss with eventState active is an alarm in the general "
            "guide, not the alertStream heartbeat."
        )
    if "empty_part" in part_notes:
        sentences.append("An empty part is not the documented heartbeat payload.")
    if "armAndDisarm" in report["cid_types"]:
        sentences.append(
            "The nested type armAndDisarm is the shared arm and disarm type from "
            "prior AX Pro HTTP observations. This sample does not say which transition it was."
        )
    if "zoneAlarmTamper" in report["cid_types"]:
        sentences.append(
            "The nested zoneAlarmTamper token has been observed while armed. "
            "It cannot establish the current alarm state or disarmed motion."
        )
    if "cid_without_type" in notes:
        sentences.append(
            "A CID container has no nested type token, so arm and disarm cannot "
            "be separated. Zone motion is not shown."
        )
    if "CIDEvent" in report["cid_containers"]:
        sentences.append(
            "CIDEvent occurs in HTTP samples and in WebSocket worker output. "
            "Casing alone cannot identify the transport."
        )
    if "attachment_present" in notes:
        sentences.append("A non-text part is reported by size only. Its bytes are omitted.")
    if any(
        part.get("event_type_label") == "general_isapi_listed" and part["kind"] == "event"
        for part in report["parts"]
    ):
        sentences.append(
            "A token from the general ISAPI event list is not an AX Pro zone-motion result."
        )
    if report.get("withheld_field_names") or report.get("withheld_tokens"):
        sentences.append(
            "Names and values outside the lists this tool knows were counted and left out. "
            "Treat them as names from this file, and keep the raw capture private."
        )
    if "identifier_fields_present" in notes:
        sentences.append(
            "Fields that can hold addresses, hardware IDs, or device IDs are named "
            "only. Their values are omitted."
        )
    return sentences


def _starts_request(data: bytes, pos: int) -> bool:
    return data.startswith(_REQUEST_PREFIXES, pos)


def _starts_response(data: bytes, pos: int) -> bool:
    return data.startswith(b"HTTP/", pos)


def _skip_gap(data: bytes, pos: int) -> int:
    if _starts_request(data, pos) or _starts_response(data, pos):
        return pos
    if data.startswith(b"\r\n", pos) and (
        _starts_request(data, pos + 2) or _starts_response(data, pos + 2)
    ):
        return pos + 2
    if data.startswith(b"\n", pos) and (
        _starts_request(data, pos + 1) or _starts_response(data, pos + 1)
    ):
        return pos + 1
    return pos


def _embedded_message(data: bytes, pos: int) -> bool:
    markers = (
        b"\r\nGET ",
        b"\nGET ",
        b"\r\nPOST ",
        b"\nPOST ",
        b"\r\nPUT ",
        b"\nPUT ",
        b"\r\nHEAD ",
        b"\nHEAD ",
        b"\r\nDELETE ",
        b"\nDELETE ",
        b"\r\nOPTIONS ",
        b"\nOPTIONS ",
        b"\r\nHTTP/",
        b"\nHTTP/",
    )
    return any(data.find(marker, pos) >= 0 for marker in markers)


def _message_follows(data: bytes, pos: int) -> bool:
    if pos < len(data) and (_starts_request(data, pos) or _starts_response(data, pos)):
        return True
    return _embedded_message(data, pos)


def _unframed(notes: set[str], saw_request: bool) -> tuple[bytes, set[str], bool]:
    notes.add("http_exchange_unframed")
    if saw_request:
        notes.add("http_request_not_response")
    return b"", notes, True


def _frame_capture(data: bytes) -> tuple[bytes, set[str], bool]:
    """Select the response bytes to summarize.

    Earlier exchanges must have a known length or complete chunk framing.
    A request without a response invalidates any earlier response.
    """
    notes: set[str] = set()
    if not data or not (_starts_request(data, 0) or _starts_response(data, 0)):
        return data, notes, False

    pos = 0
    response_start = None
    pending_request = False
    saw_request = False
    while pos < len(data):
        if _starts_request(data, pos):
            saw_request = True
            pending_request = True
            split = _header_end(data, pos)
            if split is None:
                notes.add("http_headers_incomplete")
                break
            header_blob, body_at = split
            if body_at <= pos:
                break
            method = header_blob.split(b" ", 1)[0]
            header_lines = header_blob.decode("iso-8859-1", "replace").splitlines()
            headers = _header_map(header_lines[1:])
            length, _ignored = _part_length(headers.get("content-length"))
            if length is None and method in _BODYLESS_METHODS:
                pos = body_at
                continue
            if length is None:
                if _message_follows(data, body_at):
                    return _unframed(notes, saw_request)
                break
            end = body_at + length
            if end > len(data):
                break
            nxt = _skip_gap(data, end)
            if nxt <= pos:
                break
            if nxt < len(data) and not (_starts_request(data, nxt) or _starts_response(data, nxt)):
                if _message_follows(data, end):
                    return _unframed(notes, saw_request)
                break
            pos = nxt
            continue

        if _starts_response(data, pos):
            pending_request = False
            if response_start is not None:
                notes.add("multiple_http_exchanges")
            response_start = pos
            split = _header_end(data, pos)
            if split is None:
                break
            header_blob, body_at = split
            header_lines = header_blob.decode("iso-8859-1", "replace").splitlines()
            headers = _header_map(header_lines[1:])
            if "chunked" in headers.get("transfer-encoding", "").lower():
                _payload, chunk_truncated, end, fatal = _decode_chunked(data, body_at)
                if fatal or chunk_truncated or end <= body_at:
                    if _message_follows(data, body_at):
                        return _unframed(notes, saw_request)
                    break
                nxt = _skip_gap(data, end)
                if nxt <= pos:
                    break
                if nxt < len(data) and (_starts_request(data, nxt) or _starts_response(data, nxt)):
                    pos = nxt
                    continue
                if _message_follows(data, end):
                    return _unframed(notes, saw_request)
                break
            length, _ignored = _part_length(headers.get("content-length"))
            if length is None:
                if _message_follows(data, body_at):
                    return _unframed(notes, saw_request)
                break
            end = body_at + length
            if end > len(data):
                break
            nxt = _skip_gap(data, end)
            if nxt <= pos:
                break
            if nxt < len(data) and (_starts_request(data, nxt) or _starts_response(data, nxt)):
                pos = nxt
                continue
            if _message_follows(data, end):
                return _unframed(notes, saw_request)
            break

        if response_start is not None and _message_follows(data, pos):
            return _unframed(notes, saw_request)
        break

    if saw_request:
        notes.add("http_request_not_response")
    if pending_request:
        notes.update(("http_response_missing", "capture_truncated"))
        return b"", notes, True
    return data[response_start:], notes, False


def _split_http(data: bytes) -> Optional[tuple[int, dict[str, str], bytes]]:
    split = _header_end(data, 0)
    if split is None:
        return None
    header_blob, body_at = split
    lines = header_blob.decode("iso-8859-1", "replace").splitlines()
    if not lines:
        return None
    status = _status_code(lines[0])
    headers = _header_map(lines[1:])
    return status, headers, data[body_at:]


def _status_code(line: str) -> Optional[int]:
    pieces = line.split(" ", 2)
    if len(pieces) >= 2 and pieces[0].startswith("HTTP/") and re.fullmatch(r"[0-9]{3}", pieces[1]):
        return int(pieces[1])
    return None


def _header_map(lines: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in lines:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    return headers


def _header_end(data: bytes, pos: int) -> Optional[tuple[bytes, int]]:
    match = _HEADER_END.search(data, pos, pos + MAX_HEADER_BYTES)
    if match is None:
        return None
    return data[pos:match.start()], match.end()


def _content_type_parts(value: str) -> tuple[str, dict[str, str]]:
    if not value:
        return "", {}
    pieces = value.split(";")
    media = pieces[0].strip().lower()
    params: dict[str, str] = {}
    for piece in pieces[1:]:
        if "=" not in piece:
            continue
        key, raw_value = piece.split("=", 1)
        params[key.strip().lower()] = raw_value.strip().strip('"')
    return media, params


def _known_media(media: Optional[str]) -> tuple[Optional[str], bool]:
    if not media:
        return None, False
    if media in KNOWN_MEDIA:
        return media, False
    return None, True


def _boundary_ok(boundary: str) -> bool:
    return BOUNDARY_RE.fullmatch(boundary) is not None


def _infer_boundary(body: bytes) -> Optional[str]:
    line = body.splitlines()[0] if body else b""
    if not line.startswith(b"--") or line.endswith(b"--"):
        return None
    try:
        token = line[2:].decode("ascii")
    except UnicodeDecodeError:
        return None
    if _boundary_ok(token):
        return token
    return None


def _consume_break(data: bytes, pos: int) -> int:
    if data.startswith(b"\r\n", pos):
        return pos + 2
    if data.startswith(b"\n", pos):
        return pos + 1
    return pos


def _decode_chunked(data: bytes, pos: int = 0) -> tuple[bytes, bool, int, bool]:
    """Decode chunked bytes.

    Returns payload, truncated, end offset, and fatal. A short read keeps
    earlier complete chunks and sets truncated. A non-hex size with no kept
    chunk is fatal.
    """
    output = bytearray()
    while True:
        line_end = data.find(b"\n", pos)
        if line_end < 0:
            return bytes(output), True, len(data), False
        raw_line = data[pos:line_end]
        if raw_line.endswith(b"\r"):
            raw_line = raw_line[:-1]
        size_token = raw_line.split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size_token):
            if output:
                return bytes(output), True, pos, False
            return b"", False, pos, True
        size = int(size_token, 16)
        pos = line_end + 1
        if size == 0:
            if data.startswith(b"\r\n", pos):
                pos += 2
            elif data.startswith(b"\n", pos):
                pos += 1
            else:
                trailer = _header_end(data, pos)
                if trailer is None:
                    return bytes(output), True, len(data), False
                pos = trailer[1]
            return bytes(output), False, pos, False
        if pos + size > len(data):
            return bytes(output), True, len(data), False
        output += data[pos : pos + size]
        pos += size
        if data.startswith(b"\r\n", pos):
            pos += 2
        elif data.startswith(b"\n", pos):
            pos += 1
        elif pos >= len(data):
            return bytes(output), True, pos, False
        else:
            return bytes(output), True, pos, False


def _split_multipart(body: bytes, boundary: str) -> tuple[list[dict], list[str], bool]:
    delimiter = b"--" + boundary.encode("ascii")
    notes: list[str] = []
    start = body.find(delimiter)
    if start < 0:
        return [], ["framing_not_found"], False
    parts: list[dict] = []
    pos = start
    closed = False
    truncated = False
    while pos < len(body):
        if len(parts) >= MAX_PARTS:
            notes.append("part_limit")
            truncated = True
            break
        if not body.startswith(delimiter, pos):
            notes.append("framing_interrupted")
            truncated = True
            break
        pos += len(delimiter)
        if body.startswith(b"--", pos):
            closed = True
            break
        if body.startswith(b"\r\n", pos):
            pos += 2
        elif body.startswith(b"\n", pos):
            pos += 1
        else:
            notes.append("framing_interrupted")
            truncated = True
            break
        if body.startswith(b"\r\n", pos) or body.startswith(b"\n", pos):
            pos = _consume_break(body, pos)
            headers: dict[str, str] = {}
            media = ""
            length, length_note = None, None
        else:
            header_split = _header_end(body, pos)
            if header_split is None:
                notes.append("capture_truncated")
                truncated = True
                break
            header_blob, pos = header_split
            headers = _header_map(header_blob.decode("iso-8859-1", "replace").splitlines())
            media, _params = _content_type_parts(headers.get("content-type", ""))
            length, length_note = _part_length(headers.get("content-length"))

        if length is not None and length > MAX_PART_BYTES:
            end = pos + length
            if end <= len(body):
                parts.append(_raw_part(media, headers, b"", True, "part_too_large", length))
                pos = _consume_break(body, end)
                continue
            notes.append("capture_truncated")
            truncated = True
            parts.append(
                _raw_part(media, headers, b"", False, "part_too_large", max(0, len(body) - pos))
            )
            break

        complete = True
        reported: Optional[int] = None
        if length is None:
            found = body.find(delimiter, pos)
            if found < 0:
                raw = body[pos:]
                notes.append("capture_truncated")
                truncated = True
                parts.append(_raw_part(media, headers, raw, False, length_note))
                break
            raw = body[pos:found]
            if raw.endswith(b"\r\n"):
                raw = raw[:-2]
            elif raw.endswith(b"\n"):
                raw = raw[:-1]
            pos = found
        else:
            end = pos + length
            if end > len(body):
                notes.append("capture_truncated")
                truncated = True
                parts.append(
                    _raw_part(
                        media,
                        headers,
                        b"",
                        False,
                        length_note,
                        max(0, len(body) - pos),
                    )
                )
                break
            raw = body[pos:end]
            pos = _consume_break(body, end)
        parts.append(_raw_part(media, headers, raw, complete, length_note, reported))
    if not closed:
        truncated = True
        if "capture_truncated" not in notes and "part_limit" not in notes:
            notes.append("capture_truncated")
    return parts, notes, truncated


def _raw_part(
    media: str,
    headers: dict[str, str],
    body: bytes,
    complete: bool,
    length_note: Optional[str],
    reported_length: Optional[int] = None,
) -> dict:
    return {
        "media_type": media or None,
        "headers": headers,
        "body": body,
        "complete": complete,
        "length_note": length_note,
        "reported_length": reported_length,
    }


def _part_length(value: Optional[str]) -> tuple[Optional[int], Optional[str]]:
    if value is None:
        return None, None
    token = value.strip()
    if not re.fullmatch(r"[0-9]{1,10}", token):
        return None, "content_length_ignored"
    try:
        return int(token), None
    except ValueError:
        return None, "content_length_ignored"


def _summarize_part(index: int, raw: dict) -> dict:
    body: bytes = raw["body"]
    notes: list[str] = []
    if raw.get("length_note"):
        _add_note(notes, raw["length_note"])
    raw_media = raw.get("media_type")
    public_media, media_withheld = _known_media(raw_media)
    if raw.get("reported_length") is not None:
        size = raw["reported_length"]
    else:
        size = len(body)
    part = _blank_part(index, public_media, size, raw["complete"])
    token_base = 0
    if media_withheld:
        _add_note(notes, "media_type_withheld")
        token_base = 1
        part["withheld_tokens"] = 1
    if "content-disposition" in raw.get("headers", {}):
        _add_note(notes, "content_disposition_omitted")
    if "part_too_large" in notes:
        if not raw["complete"]:
            _add_note(notes, "part_incomplete")
        part["kind"] = "attachment" if _is_attachment_media(raw_media) else "unparsed"
        part["notes"] = sorted(set(notes))
        return part
    if not raw["complete"]:
        _add_note(notes, "part_incomplete")
    if not body.strip():
        part["kind"] = "empty"
        _add_note(notes, "empty_part")
        part["notes"] = sorted(set(notes))
        return part
    if raw_media in {"text/html", "application/xhtml+xml"}:
        part["kind"] = "unparsed"
        _add_note(notes, "html_body")
        part["notes"] = sorted(set(notes))
        return part
    if _is_attachment_media(raw_media):
        part["kind"] = "attachment"
        part["notes"] = sorted(set(notes))
        return part
    if len(body) > MAX_PART_BYTES:
        part["kind"] = "unparsed"
        _add_note(notes, "part_too_large")
        part["notes"] = sorted(set(notes))
        return part

    parse_as = _declared_parser(raw_media)
    if parse_as is None:
        sniffed = _sniff(body)
        if sniffed in {"xml", "json"}:
            parse_as = sniffed
            _add_note(notes, "media_type_sniffed")
        elif sniffed in {"jpeg", "png"} or raw_media == "application/octet-stream":
            part["kind"] = "attachment"
            if sniffed in {"jpeg", "png"} and not raw_media:
                _add_note(notes, "media_type_sniffed")
            part["notes"] = sorted(set(notes))
            return part
        else:
            part["kind"] = "unparsed"
            part["notes"] = sorted(set(notes))
            return part

    extracted = _extract(parse_as, body)
    if not extracted["parsed"]:
        part["kind"] = "unparsed"
        _copy_structure(part, extracted, token_base)
        notes.extend(extracted["notes"])
        part["notes"] = sorted(set(notes))
        return part
    _apply_extracted(part, extracted, notes, token_base)
    part["notes"] = sorted(set(notes))
    return part


def _is_attachment_media(media: Optional[str]) -> bool:
    if not media:
        return False
    return (
        media.startswith("image/")
        or media.startswith("audio/")
        or media.startswith("video/")
        or media == "application/octet-stream"
    )


def _blank_part(index: int, media: Optional[str], size: int, complete: bool) -> dict:
    return {
        "index": index,
        "kind": "unparsed",
        "complete": complete,
        "byte_length": size,
        "media_type": media,
        "heartbeat_rule": None,
        "root": None,
        "version": None,
        "xmlns_documented": None,
        "xmlns_role": None,
        "event_type": None,
        "event_type_label": None,
        "event_state": None,
        "protocol": None,
        "cid_container": None,
        "cid_type": None,
        "cid_type_label": None,
        "field_paths": [],
        "identifier_fields": [],
        "withheld_field_names": 0,
        "withheld_tokens": 0,
        "element_count": None,
        "notes": [],
    }


def _declared_parser(media: Optional[str]) -> Optional[str]:
    if media in {"application/xml", "text/xml"}:
        return "xml"
    if media == "application/json":
        return "json"
    return None


def _sniff(raw: bytes) -> str:
    stripped = raw.lstrip()
    if stripped.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if stripped.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if stripped.startswith(b"<"):
        return "xml"
    if stripped.startswith((b"{", b"[")):
        return "json"
    if b"\x00" in raw[:200]:
        return "binary"
    return "text"


def _blank_extracted() -> dict:
    return {
        "parsed": False,
        "root": None,
        "version": None,
        "xmlns_documented": None,
        "xmlns_role": None,
        "event_type_raw": None,
        "event_state_raw": None,
        "protocol_raw": None,
        "cid_container": None,
        "cid_type_raw": None,
        "path_set": set(),
        "identifier_set": set(),
        "withheld_field_names": 0,
        "withheld_tokens": 0,
        "element_count": None,
        "array_inconclusive": False,
        "notes": [],
    }


def _extract(kind: str, body: bytes) -> dict:
    extracted = _blank_extracted()
    if kind == "xml":
        _extract_xml(body, extracted)
    else:
        _extract_json(body, extracted)
    extracted["field_paths"] = sorted(extracted["path_set"])
    extracted["identifier_fields"] = sorted(extracted["identifier_set"])
    return extracted


def _withhold_name(extracted: dict) -> None:
    extracted["withheld_field_names"] += 1
    _add_note(extracted["notes"], "field_names_withheld")


def _withhold_token(extracted: dict, note: str) -> None:
    extracted["withheld_tokens"] += 1
    _add_note(extracted["notes"], note)


def _add_path(extracted: dict, path: str, name: str) -> None:
    paths: set[str] = extracted["path_set"]
    if path not in paths:
        if len(paths) >= MAX_FIELD_PATHS:
            _add_note(extracted["notes"], "field_paths_limited")
            return
        paths.add(path)
    if name.casefold() in IDENTIFIER_LEAVES:
        extracted["identifier_set"].add(path)


def _take_event_type(extracted: dict, text: str) -> None:
    if extracted["event_type_raw"] is not None:
        return
    if text in RECOGNIZED_EVENT_TYPES:
        extracted["event_type_raw"] = text
    elif text:
        _withhold_token(extracted, "event_type_withheld")


def _take_event_state(extracted: dict, text: str) -> None:
    if extracted["event_state_raw"] is not None:
        return
    if text in KNOWN_STATES:
        extracted["event_state_raw"] = text
    elif text:
        _withhold_token(extracted, "event_state_withheld")


def _take_protocol(extracted: dict, text: str) -> None:
    if extracted["protocol_raw"] is not None:
        return
    if text in KNOWN_PROTOCOLS:
        extracted["protocol_raw"] = text
    elif text:
        _withhold_token(extracted, "protocol_withheld")


def _decode_xml(body: bytes) -> Optional[str]:
    """Decode once so the XML parser cannot reinterpret the byte encoding."""
    if body.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return None
    try:
        if body.startswith((b"\xff\xfe", b"\xfe\xff")):
            return body.decode("utf-16")
        if body[:1] in (b"<", b" ", b"\t", b"\r", b"\n") and body[1:2] == b"\x00":
            return body.decode("utf-16-le")
        if body[:1] == b"\x00" and body[1:2] in (b"<", b" ", b"\t", b"\r", b"\n"):
            return body.decode("utf-16-be")
        if b"\x00" in body:
            return None
        match = _XML_ENCODING_RE.match(body)
        if match is None:
            return body.decode("utf-8-sig")
        codec = _XML_ENCODINGS.get(match.group(2).decode("ascii").lower())
        return body.decode(codec) if codec else None
    except UnicodeError:
        return None


class _ForbiddenDoctype(Exception):
    """A document type declaration is outside the event format."""


class _EventTreeBuilder(ET.TreeBuilder):
    def doctype(self, name, pubid, system):
        # Expat calls this before reading the internal subset.
        raise _ForbiddenDoctype


def _extract_xml(body: bytes, extracted: dict) -> None:
    text = _decode_xml(body)
    if text is None:
        _withhold_token(extracted, "xml_encoding_rejected")
        return
    try:
        root = ET.fromstring(text, parser=ET.XMLParser(target=_EventTreeBuilder()))
    except _ForbiddenDoctype:
        _withhold_token(extracted, "xml_doctype_rejected")
        return
    except (ET.ParseError, LookupError, ValueError, UnicodeError, OverflowError, RecursionError):
        _add_note(extracted["notes"], "xml_not_parsed")
        return
    if not isinstance(root.tag, str):
        _add_note(extracted["notes"], "xml_not_parsed")
        return
    uri, name = _local_name(root.tag)
    if name in KNOWN_ROOTS:
        extracted["root"] = name
    elif name:
        _withhold_name(extracted)
    role = XMLNS_ROLES.get(uri)
    extracted["xmlns_role"] = role
    if not uri:
        _add_note(extracted["notes"], "no_xmlns")
        extracted["xmlns_documented"] = False
    elif role in DOCUMENTED_XMLNS_ROLES:
        extracted["xmlns_documented"] = True
    elif role == "vendor_hikvision":
        extracted["xmlns_documented"] = False
        _add_note(extracted["notes"], "xmlns_vendor_hikvision")
    else:
        extracted["xmlns_documented"] = False
        _add_note(extracted["notes"], "xmlns_undocumented")
        _withhold_token(extracted, "xmlns_withheld")
    version = root.attrib.get("version")
    if version in KNOWN_VERSIONS:
        extracted["version"] = version
    elif version is not None:
        _withhold_token(extracted, "version_withheld")
    for attr in root.attrib:
        attr_name = _local_name(attr)[1]
        if attr_name in KNOWN_FIELDS:
            _add_path(extracted, "@" + attr_name, attr_name)
        else:
            _withhold_name(extracted)
    extracted["parsed"] = True
    _walk_xml(root, "", 0, extracted)
    if name not in KNOWN_ROOTS:
        # Retain the structural summary without claiming alert evidence.
        extracted["parsed"] = False
        _add_note(extracted["notes"], "unknown_xml_root")


def _walk_xml(element: ET.Element, prefix: str, depth: int, extracted: dict) -> None:
    if depth > MAX_DEPTH:
        _add_note(extracted["notes"], "field_depth_limited")
        return
    for child in list(element):
        if not isinstance(child.tag, str):
            continue
        _uri, name = _local_name(child.tag)
        if name not in KNOWN_FIELDS:
            _withhold_name(extracted)
            continue
        path = f"{prefix}.{name}" if prefix else name
        _add_path(extracted, path, name)
        if prefix == "":
            text = (child.text or "").strip()
            if name == "eventType":
                _take_event_type(extracted, text)
            elif name == "eventState":
                _take_event_state(extracted, text)
            elif name == "protocol":
                _take_protocol(extracted, text)
        if name.casefold() == "cidevent" and extracted["cid_container"] is None:
            if name in KNOWN_CID_CONTAINERS:
                extracted["cid_container"] = name
            else:
                _withhold_token(extracted, "cid_container_withheld")
            _take_cid_children(child, extracted)
        _walk_xml(child, path, depth + 1, extracted)


def _take_cid_children(child: ET.Element, extracted: dict) -> None:
    for grandchild in list(child):
        if not isinstance(grandchild.tag, str):
            continue
        gname = _local_name(grandchild.tag)[1]
        if gname.casefold() == "type" and gname != "type":
            _add_note(extracted["notes"], "cid_type_key_casing")
            _withhold_name(extracted)
            continue
        if gname != "type":
            continue
        raw = (grandchild.text or "").strip()
        if raw in KNOWN_CID_TYPES:
            extracted["cid_type_raw"] = raw
        elif raw:
            _withhold_token(extracted, "cid_type_withheld")


def _extract_json(body: bytes, extracted: dict) -> None:
    try:
        payload = json.loads(body.decode("utf-8-sig"))
    except RecursionError:
        _withhold_token(extracted, "json_depth_limited")
        return
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, OverflowError):
        _add_note(extracted["notes"], "json_not_parsed")
        return
    extracted["parsed"] = True
    if isinstance(payload, list):
        _read_json_array(payload, extracted)
        return
    if not isinstance(payload, dict):
        _add_note(extracted["notes"], "json_not_object")
        return
    inner = payload.get("EventNotificationAlert")
    if isinstance(inner, dict):
        _add_note(extracted["notes"], "json_wrapped")
        extracted["root"] = "EventNotificationAlert"
        for key in payload:
            if key == "EventNotificationAlert":
                continue
            if isinstance(key, str) and key in KNOWN_FIELDS:
                _add_path(extracted, key, key)
            else:
                _withhold_name(extracted)
        payload = inner
    _walk_json(payload, "", 0, extracted, True)


def _read_json_array(payload: list, extracted: dict) -> None:
    _add_note(extracted["notes"], "json_array")
    extracted["element_count"] = len(payload)
    dicts = [item for item in payload if isinstance(item, dict)]
    if len(dicts) == 1:
        _walk_json(dicts[0], "", 0, extracted, True)
        return
    extracted["array_inconclusive"] = True
    for item in payload[:MAX_ARRAY_ITEMS]:
        _walk_json(item, "[]", 0, extracted, False)
    if len(payload) > MAX_ARRAY_ITEMS:
        _add_note(extracted["notes"], "array_truncated")


def _walk_json(payload: object, prefix: str, depth: int, extracted: dict, classify: bool) -> None:
    if depth > MAX_DEPTH:
        _add_note(extracted["notes"], "field_depth_limited")
        return
    if isinstance(payload, list):
        child_prefix = prefix + "[]" if prefix else "[]"
        for item in payload[:MAX_ARRAY_ITEMS]:
            _walk_json(item, child_prefix, depth + 1, extracted, False)
        if len(payload) > MAX_ARRAY_ITEMS:
            _add_note(extracted["notes"], "array_truncated")
        return
    if not isinstance(payload, dict):
        return
    for key, value in payload.items():
        if not isinstance(key, str) or key not in KNOWN_FIELDS:
            _withhold_name(extracted)
            continue
        path = f"{prefix}.{key}" if prefix else key
        _add_path(extracted, path, key)
        if classify and prefix == "":
            if key == "eventType" and extracted["event_type_raw"] is None:
                if isinstance(value, str):
                    _take_event_type(extracted, value.strip())
                else:
                    _withhold_token(extracted, "event_type_withheld")
            elif key == "eventState" and extracted["event_state_raw"] is None:
                if isinstance(value, str):
                    _take_event_state(extracted, value.strip())
                else:
                    _withhold_token(extracted, "event_state_withheld")
            elif key == "protocol" and extracted["protocol_raw"] is None:
                if isinstance(value, str):
                    _take_protocol(extracted, value.strip())
                else:
                    _withhold_token(extracted, "protocol_withheld")
        if (
            classify
            and key.casefold() == "cidevent"
            and extracted["cid_container"] is None
            and isinstance(value, dict)
        ):
            if key in KNOWN_CID_CONTAINERS:
                extracted["cid_container"] = key
            else:
                _withhold_token(extracted, "cid_container_withheld")
            _take_cid_json(value, extracted)
        _walk_json(value, path, depth + 1, extracted, classify)


def _take_cid_json(value: dict, extracted: dict) -> None:
    type_value = value.get("type")
    if isinstance(type_value, str):
        stripped = type_value.strip()
        if stripped in KNOWN_CID_TYPES:
            extracted["cid_type_raw"] = stripped
        elif stripped:
            _withhold_token(extracted, "cid_type_withheld")
    elif any(isinstance(item, str) and item.casefold() == "type" and item != "type" for item in value):
        _add_note(extracted["notes"], "cid_type_key_casing")


def _local_name(tag: str) -> tuple[str, str]:
    if tag.startswith("{") and "}" in tag:
        uri, name = tag[1:].split("}", 1)
        return uri, name
    return "", tag


def _copy_structure(part: dict, extracted: dict, token_base: int) -> None:
    part["root"] = extracted["root"]
    part["version"] = extracted["version"]
    part["xmlns_documented"] = extracted["xmlns_documented"]
    part["xmlns_role"] = extracted["xmlns_role"]
    part["field_paths"] = extracted["field_paths"]
    part["identifier_fields"] = extracted["identifier_fields"]
    part["withheld_field_names"] = extracted["withheld_field_names"]
    part["withheld_tokens"] = extracted["withheld_tokens"] + token_base
    part["element_count"] = extracted["element_count"]


def _apply_extracted(part: dict, extracted: dict, notes: list[str], token_base: int) -> None:
    _copy_structure(part, extracted, token_base)
    notes.extend(extracted["notes"])
    if extracted.get("array_inconclusive"):
        part["kind"] = "inconclusive"
        _add_note(notes, "array_not_classified")
        return

    event_type = extracted["event_type_raw"]
    if event_type not in RECOGNIZED_EVENT_TYPES:
        event_type = None
    event_state = extracted["event_state_raw"]
    if event_state in KNOWN_STATES:
        part["event_state"] = event_state
    if extracted["protocol_raw"] in KNOWN_PROTOCOLS:
        part["protocol"] = extracted["protocol_raw"]

    container = extracted["cid_container"]
    if container in KNOWN_CID_CONTAINERS:
        part["cid_container"] = container
    cid_type = extracted["cid_type_raw"]
    if cid_type in KNOWN_CID_TYPES:
        part["cid_type"] = cid_type
        if cid_type == "armAndDisarm":
            part["cid_type_label"] = "axpro_shared_arm_disarm"
            _add_note(notes, "cid_type_shared_for_arm_and_disarm")
        elif cid_type == "zoneAlarmTamper":
            part["cid_type_label"] = "axpro_zone_alarm_tamper_token"

    if event_type == "videoloss" and part["event_state"] == "inactive":
        part["kind"] = "heartbeat"
        part["heartbeat_rule"] = "alertstream_videoloss_inactive"
        part["event_type"] = event_type
        part["event_type_label"] = "documented_heartbeat_token"
        _add_note(notes, "alertstream_heartbeat_rule")
        return
    if event_type == "heartBeat" and part["event_state"] == "active":
        part["kind"] = "heartbeat"
        part["heartbeat_rule"] = "subscription_heartBeat_active"
        part["event_type"] = event_type
        part["event_type_label"] = "documented_heartbeat_token"
        _add_note(notes, "subscription_heartbeat_shape")
        return
    if event_type == "videoloss" and part["event_state"] == "active":
        part["kind"] = "event"
        part["event_type"] = event_type
        part["event_type_label"] = "general_isapi_listed"
        _add_note(notes, "general_isapi_token")
        _add_note(notes, "videoloss_active_is_alarm")
        return
    if event_type and event_type.casefold() in {"videoloss", "heartbeat"}:
        part["kind"] = "inconclusive"
        part["event_type"] = event_type
        part["event_type_label"] = "documented_heartbeat_token"
        _add_note(notes, "heartbeat_pair_not_met")
        return
    if event_type:
        part["kind"] = "event"
        part["event_type"] = event_type
        if event_type == "cidEvent":
            part["event_type_label"] = "axpro_http_observation"
        else:
            part["event_type_label"] = "general_isapi_listed"
            _add_note(notes, "general_isapi_token")
        return
    part["kind"] = "inconclusive"
    _add_note(notes, "no_event_type")


if __name__ == "__main__":
    sys.exit(main())
