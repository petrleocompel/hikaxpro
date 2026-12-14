import logging
from datetime import datetime, timezone
from xml.etree import ElementTree

import pytest
import requests_mock

from errors.errors import LogSearchError
from helpers import logSearch
from src import consts, hikaxpro

NS = consts.ISAPI_XML_SCHEMA
SEARCH_ID = "11111111-1111-4111-8111-111111111111"
OPERATOR = "operator-example"
ADDRESS = "203.0.113.8"
NOTE = "example-note"


@pytest.fixture
def panel():
    client = hikaxpro.HikAxPro("192.0.2.10", "user-example", "secret-example")
    client._cookie = "WebSession=example"
    return client


def _url(panel):
    return f"http://{panel.host}{consts.Endpoints.LogSearch}"


def _result(body_items, status_strg="OK", response_status="true", matches=None, namespace=NS, search_id=SEARCH_ID):
    count = matches if matches is not None else body_items.count("<searchMatchItem>")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<CMSearchResult version="2.0" xmlns="{namespace}">
  <searchID>{{{search_id}}}</searchID>
  <responseStatus>{response_status}</responseStatus>
  <responseStatusStrg>{status_strg}</responseStatusStrg>
  <numOfMatches>{count}</numOfMatches>
  <matchList>
    {body_items}
  </matchList>
</CMSearchResult>"""


def _nested_item():
    return f"""<searchMatchItem>
      <logDescriptor>
        <metaId>log.hikvision.com/Operation/arm</metaId>
        <StartDateTime>2024-01-02T03:04:05Z</StartDateTime>
        <paraType>zone</paraType>
        <userName>{OPERATOR}</userName>
        <ipAddress>0.0.0.0</ipAddress>
        <object>keypad</object>
        <params>1</params>
        <seq>7</seq>
        <additionInformation>{NOTE}</additionInformation>
      </logDescriptor>
    </searchMatchItem>"""


def _posted_root(mock):
    body = mock.last_request.body
    root = ElementTree.fromstring(body)
    assert root.tag == f"{{{NS}}}CMSearchDescription"
    return root


def _text(root, name):
    node = root.find(f"{{{NS}}}{name}")
    assert node is not None
    return node.text


@requests_mock.Mocker(kw="mock")
def test_posts_one_namespaced_page_and_parses_log_descriptor(panel, caplog, **kwargs):
    caplog.set_level(logging.DEBUG)
    kwargs["mock"].post(_url(panel), text=_result(_nested_item(), status_strg="MORE", matches=1), status_code=200)

    page = panel.log_search(
        datetime(2024, 1, 1, 0, 0, 0),
        "2024-01-01 23:59:59",
        search_result_position=0,
        max_results=40,
        search_id="{" + SEARCH_ID + "}",
        major_type="Operation",
        minor_type="arm",
    )

    assert kwargs["mock"].call_count == 1
    request = kwargs["mock"].last_request
    assert request.method == "POST"
    assert request.url == _url(panel)
    assert "format=json" not in request.url
    assert request.headers["Content-Type"] == "application/xml; charset=UTF-8"
    assert request.headers["Cookie"] == "WebSession=example"

    root = _posted_root(kwargs["mock"])
    assert [child.tag.partition("}")[2] for child in list(root)] == [
        "searchID",
        "metaId",
        "timeSpanList",
        "maxResults",
        "searchResultPostion",
    ]
    assert _text(root, "searchID") == SEARCH_ID
    assert _text(root, "metaId") == "log.hikvision.com/Operation/arm"
    assert root.find(f"{{{NS}}}searchResultPosition") is None
    assert _text(root, "searchResultPostion") == "0"
    assert _text(root, "maxResults") == "40"
    span = root.find(f"{{{NS}}}timeSpanList/{{{NS}}}timeSpan")
    assert span.find(f"{{{NS}}}startTime").text == "2024-01-01T00:00:00Z"
    assert span.find(f"{{{NS}}}endTime").text == "2024-01-01T23:59:59Z"
    raw_body = request.body.decode() if isinstance(request.body, bytes) else request.body
    assert 'xmlns="http://www.isapi.org/ver20/XMLSchema"' in raw_body
    assert "ns0" not in raw_body
    assert "searchResultPosition" not in raw_body
    assert "searchResultPostion" in raw_body

    assert page.response_status is True
    assert page.response_status_strg == "MORE"
    assert page.more is True
    assert page.next_search_position == 1
    assert page.num_of_matches == 1
    assert page.search_id == SEARCH_ID
    item = page.items[0]
    assert item.start_time == "2024-01-02T03:04:05Z"
    assert item.major_type == "Operation"
    assert item.minor_type == "arm"
    assert item.user_name == OPERATOR
    assert item.ip_address == ""
    assert item.operation_object == "keypad"
    assert item.params == "1"
    assert item.addition_information == NOTE
    assert item.para_type == "zone"
    assert item.sequence == "7"
    rendered = f"{page!r} {item!r} {caplog.text}"
    assert OPERATOR not in rendered
    assert ADDRESS not in rendered
    assert NOTE not in rendered


@requests_mock.Mocker(kw="mock")
def test_parses_isapi_com_namespace_and_does_not_fetch_the_next_page(panel, **kwargs):
    flat = f"""<searchMatchItem>
      <metaId>log.hikvision.com/Alarm/zoneAlarm</metaId>
      <StartDateTime>2024-03-04T05:06:07Z</StartDateTime>
      <userName>{OPERATOR}</userName>
      <ipAddress>{ADDRESS}</ipAddress>
    </searchMatchItem>"""
    kwargs["mock"].post(
        _url(panel),
        text=_result(flat, status_strg="OK", namespace="http://www.isapi.com/ver20/XMLSchema"),
        status_code=200,
    )

    page = panel.log_search(
        datetime(2024, 3, 4, 0, 0, 0),
        datetime(2024, 3, 4, 23, 59, 59),
        search_result_position=40,
        max_results=10,
    )

    assert kwargs["mock"].call_count == 1
    assert page.more is False
    assert page.next_search_position is None
    assert page.search_result_position == 40
    assert page.items[0].ip_address == ADDRESS
    assert page.items[0].major_type == "Alarm"
    assert page.items[0].minor_type == "zoneAlarm"
    assert ADDRESS not in repr(page)
    assert ADDRESS not in repr(page.items[0])
    assert OPERATOR not in repr(page.items[0])
    root = _posted_root(kwargs["mock"])
    assert _text(root, "metaId") == "log.hikvision.com"
    assert _text(root, "searchResultPostion") == "40"
    assert _text(root, "maxResults") == "10"


@requests_mock.Mocker(kw="mock")
def test_failed_status_does_not_continue_even_if_strg_says_more(panel, **kwargs):
    kwargs["mock"].post(_url(panel), text=_result("", status_strg="MORE", response_status="false", matches=0), status_code=200)

    page = panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 1, 1))

    assert page.response_status is False
    assert page.more is False
    assert page.next_search_position is None
    assert page.items == ()
    assert kwargs["mock"].call_count == 1


@requests_mock.Mocker(kw="mock")
def test_no_matches_is_an_empty_page(panel, **kwargs):
    kwargs["mock"].post(_url(panel), text=_result("", status_strg="NO MATCHES", matches=0), status_code=200)

    page = panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 2))

    assert page.response_status_strg == "NO MATCHES"
    assert page.more is False
    assert page.items == ()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"start": datetime(2024, 1, 2), "end": datetime(2024, 1, 1)},
        {"start": datetime(2024, 1, 1, tzinfo=timezone.utc), "end": datetime(2024, 1, 1, 1)},
        {"start": datetime(2024, 1, 1), "end": datetime(2024, 1, 1, 1), "search_result_position": -1},
        {"start": datetime(2024, 1, 1), "end": datetime(2024, 1, 1, 1), "search_result_position": True},
        {"start": datetime(2024, 1, 1), "end": datetime(2024, 1, 1, 1), "max_results": 41},
        {"start": datetime(2024, 1, 1), "end": datetime(2024, 1, 1, 1), "max_results": 0},
        {"start": datetime(2024, 1, 1), "end": datetime(2024, 1, 1, 1), "minor_type": "arm"},
        {"start": datetime(2024, 1, 1), "end": datetime(2024, 1, 1, 1), "major_type": "Information"},
        {"start": datetime(2024, 1, 1), "end": datetime(2024, 1, 1, 1), "major_type": "Alarm", "minor_type": "a<b"},
        {"start": "2024-01-01T00:00:00+01:00", "end": datetime(2024, 1, 1, 1)},
    ],
)
@requests_mock.Mocker(kw="mock")
def test_rejects_bad_input_before_the_request(panel, kwargs, **mock_kwargs):
    start = kwargs.pop("start")
    end = kwargs.pop("end")
    with pytest.raises((ValueError, TypeError)):
        panel.log_search(start, end, **kwargs)
    assert mock_kwargs["mock"].call_count == 0


@requests_mock.Mocker(kw="mock")
def test_minor_type_is_sent_unchanged(panel, **kwargs):
    kwargs["mock"].post(_url(panel), text=_result("", matches=0), status_code=200)

    panel.log_search(
        datetime(2024, 1, 1),
        datetime(2024, 1, 1, 1),
        major_type="Exception",
        minor_type="modHostConfig-AHP",
    )

    root = _posted_root(kwargs["mock"])
    assert _text(root, "metaId") == "log.hikvision.com/Exception/modHostConfig-AHP"


@requests_mock.Mocker(kw="mock")
def test_http_error_omits_response_body(panel, caplog, **kwargs):
    caplog.set_level(logging.DEBUG)
    body = f"""<?xml version="1.0" encoding="UTF-8"?>
<ResponseStatus xmlns="{NS}">
  <statusCode>4</statusCode>
  <statusString>Invalid Operation</statusString>
  <subStatusCode>lowPrivilege</subStatusCode>
  <userName>{OPERATOR}</userName>
</ResponseStatus>"""
    kwargs["mock"].post(_url(panel), text=body, status_code=403)

    with pytest.raises(LogSearchError) as caught:
        panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 1, 1))

    message = str(caught.value)
    assert "HTTP 403" in message
    assert "lowPrivilege" in message
    assert OPERATOR not in message
    assert OPERATOR not in caplog.text


@requests_mock.Mocker(kw="mock")
def test_malformed_success_body_is_not_echoed(panel, **kwargs):
    kwargs["mock"].post(_url(panel), text=f"not-xml {OPERATOR}", status_code=200)

    with pytest.raises(LogSearchError) as caught:
        panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 1, 1))

    assert "could not be parsed" in str(caught.value)
    assert OPERATOR not in str(caught.value)


@requests_mock.Mocker(kw="mock")
def test_response_status_document_on_http_200(panel, **kwargs):
    body = f"""<ResponseStatus xmlns="{NS}"><statusCode>6</statusCode><statusString>Invalid XML Content</statusString></ResponseStatus>"""
    kwargs["mock"].post(_url(panel), text=body, status_code=200)

    with pytest.raises(LogSearchError) as caught:
        panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 1, 1))

    assert "Invalid" in str(caught.value)
    assert "XML" in str(caught.value)


@requests_mock.Mocker(kw="mock")
def test_oversized_body_is_rejected_without_parsing_personal_data(panel, monkeypatch, **kwargs):
    monkeypatch.setattr(logSearch, "_MAX_RESPONSE_BYTES", 64)
    payload = _result(_nested_item())
    assert len(payload) > 64
    kwargs["mock"].post(_url(panel), text=payload, status_code=200)

    with pytest.raises(LogSearchError) as caught:
        panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 1, 1))

    assert "exceeded" in str(caught.value)
    assert OPERATOR not in str(caught.value)


@requests_mock.Mocker(kw="mock")
def test_failed_reauth_does_not_post_twice_or_leak_the_body(panel, **kwargs):
    panel._cookie = "WebSession=expired"
    body = f"<userName>{OPERATOR}</userName>"
    kwargs["mock"].post(_url(panel), text=body, status_code=401)
    caps = f"http://{panel.host}{consts.Endpoints.Session_Capabilities}{panel.username}"
    kwargs["mock"].get(caps, text=body, status_code=401)

    with pytest.raises(LogSearchError) as caught:
        panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 1, 1))

    posts = [request for request in kwargs["mock"].request_history if request.method == "POST"]
    assert len(posts) == 1
    assert OPERATOR not in str(caught.value)


def test_page_repr_keeps_personal_fields_off_the_object_text():
    item = logSearch._parse_item(ElementTree.fromstring(_nested_item()))
    assert item.user_name == OPERATOR
    assert OPERATOR not in repr(item)
    assert NOTE not in repr(item)


@pytest.mark.parametrize("minor", [
    "24HAlarm", "24HAlarmRestored", "24HZoneAlarm", "24HZoneRestored",
    "3GAbnormal", "3GRestore",
])
def test_ui_minor_types_can_start_with_a_digit(minor):
    major = "Exception" if minor.startswith("3G") else "Alarm"
    assert logSearch.build_meta_id(major, minor) == f"log.hikvision.com/{major}/{minor}"


def test_short_page_resumes_after_last_returned_match(panel, requests_mock):
    requests_mock.post(_url(panel), [
        {"text": _result(_nested_item() * 2, status_strg="MORE")},
        {"text": _result(_nested_item())},
    ])
    times = (datetime(2024, 1, 1), datetime(2024, 1, 2))
    first = panel.log_search(*times, search_id=SEARCH_ID, search_result_position=100000)
    assert first.next_search_position == 100002
    last = panel.log_search(
        *times, search_id=first.search_id, search_result_position=first.next_search_position
    )
    assert _text(_posted_root(requests_mock), "searchResultPostion") == "100002"
    assert _text(_posted_root(requests_mock), "searchID") == SEARCH_ID
    assert last.next_search_position is None
    assert requests_mock.call_count == 2


def test_empty_more_page_cannot_make_progress(panel, requests_mock):
    requests_mock.post(_url(panel), text=_result("", status_strg="MORE"))
    with pytest.raises(LogSearchError, match="MORE"):
        panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 2))
    assert requests_mock.call_count == 1


@pytest.mark.parametrize("status", [200, 403])
@pytest.mark.parametrize("encoding", ["BADENC_operator-example", "UTF-32"])
def test_encoding_errors_are_sanitized(panel, requests_mock, status, encoding):
    body = f'<?xml version="1.0" encoding="{encoding}"?><ResponseStatus/>'
    requests_mock.post(_url(panel), text=body, status_code=status)
    with pytest.raises(LogSearchError) as caught:
        panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 2))
    assert encoding not in str(caught.value)
    assert OPERATOR not in str(caught.value)


@pytest.mark.parametrize("status", [200, 403])
def test_response_status_cannot_echo_personal_details(panel, requests_mock, caplog, status):
    caplog.set_level(logging.DEBUG)
    body = (f"<ResponseStatus><statusCode>{OPERATOR}</statusCode>"
            f"<statusString>Denied for {OPERATOR} at {ADDRESS}</statusString>"
            f"<subStatusCode>{NOTE}</subStatusCode></ResponseStatus>")
    requests_mock.post(_url(panel), text=body, status_code=status)
    with pytest.raises(LogSearchError) as caught:
        panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 2))
    for value in (OPERATOR, ADDRESS, NOTE):
        assert value not in str(caught.value) + caplog.text


@pytest.mark.parametrize("success", ["true", "false"])
def test_unknown_continuation_does_not_reach_logs(panel, requests_mock, caplog, success):
    caplog.set_level(logging.DEBUG)
    requests_mock.post(_url(panel), text=_result("", OPERATOR, response_status=success))
    with pytest.raises(LogSearchError) as caught:
        panel.log_search(datetime(2024, 1, 1), datetime(2024, 1, 2))
    assert OPERATOR not in str(caught.value) + caplog.text


def test_build_request_does_not_register_process_wide_namespace(monkeypatch):
    def forbidden(*args):
        pytest.fail("request construction changed the global namespace registry")

    monkeypatch.setattr(ElementTree, "register_namespace", forbidden)
    body = logSearch.build_log_search_body(
        SEARCH_ID, "log.hikvision.com", "2024-01-01T00:00:00Z", "2024-01-02T00:00:00Z", 5, 0
    )
    assert ElementTree.fromstring(body).tag == f"{{{NS}}}CMSearchDescription"
