"""Synthetic checks for the offline alertStream probe.

These samples are constructed. They are not device captures.
Run from the hikaxpro directory:

    python tools/test_alertstream_probe.py
"""

from __future__ import annotations

import ast
import importlib.util
import json
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).with_name("alertstream_probe.py")
spec = importlib.util.spec_from_file_location("alertstream_probe", MODULE_PATH)
probe = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(probe)

IP = "192.0.2.10"
IPV6 = "2001:db8::10"
MAC = "00:00:5e:00:53:01"
DEVICE_ID = "SYNTHETIC-DEVICE-ID"
UUID = "00112233-4455-6677-8899-aabbccddeeff"
CHANNEL_NAME = "Front Door"
PERSON = "Alice Example"
WHEN = "2009-11-14T15:27:00+00:00"
ZONE_VALUE = "424242424242"
IMAGE_MARKER = b"SECRET-IMAGE-BYTES-9f3a"
USER_NAME = "synthetic-user"
NONCE = "deadbeefdeadbeef"
BOUNDARY = "synthbound7"
REASON = "SyntheticReasonZZ"


def http_response(body: bytes, content_type: str, status: int = 200, extra: str = "") -> bytes:
    header = (
        f"HTTP/1.1 {status} {REASON if status != 200 else 'OK'}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"{extra}"
        "\r\n"
    )
    return header.encode("ascii") + body


def multipart(parts: list[tuple[str, bytes]], boundary: str = BOUNDARY, form: bool = False) -> bytes:
    chunks: list[bytes] = []
    for media, payload in parts:
        chunks.append(
            (
                f"--{boundary}\r\n"
                f"Content-Type: {media}\r\n"
                f"Content-Length: {len(payload)}\r\n"
                "\r\n"
            ).encode("ascii")
            + payload
            + b"\r\n"
        )
    body = b"".join(chunks) + f"--{boundary}--\r\n".encode("ascii")
    subtype = "form-data" if form else "mixed"
    quoted = f'"{boundary}"' if form else boundary
    return http_response(body, f"multipart/{subtype}; boundary={quoted}")


def xml_alert(event_type: str, event_state: str, extra: str = "") -> bytes:
    document = f"""<?xml version="1.0" encoding="UTF-8"?>
<EventNotificationAlert version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<ipAddress>{IP}</ipAddress>
<ipv6Address>{IPV6}</ipv6Address>
<portNo>80</portNo>
<protocol>HTTP</protocol>
<macAddress>{MAC}</macAddress>
<channelID>1</channelID>
<dateTime>{WHEN}</dateTime>
<activePostCount>1</activePostCount>
<eventType>{event_type}</eventType>
<eventState>{event_state}</eventState>
<eventDescription>{PERSON}</eventDescription>
<channelName>{CHANNEL_NAME}</channelName>
<deviceID>{DEVICE_ID}</deviceID>
<uuid>{UUID}</uuid>
<customNote>{ZONE_VALUE}</customNote>
{extra}
</EventNotificationAlert>
"""
    return document.encode("utf-8")


def secrets() -> list[bytes]:
    return [
        IP.encode(),
        IPV6.encode(),
        MAC.encode(),
        DEVICE_ID.encode(),
        UUID.encode(),
        CHANNEL_NAME.encode(),
        PERSON.encode(),
        WHEN.encode(),
        ZONE_VALUE.encode(),
        IMAGE_MARKER,
        USER_NAME.encode(),
        NONCE.encode(),
        BOUNDARY.encode(),
        REASON.encode(),
    ]


def assert_private(report: dict) -> None:
    rendered = probe.render_text(report).encode() + probe.render_json(report).encode()
    for secret in secrets():
        assert secret not in rendered, secret


def test_xml_multipart_heartbeat_and_cid_event() -> None:
    cid = xml_alert(
        "cidEvent",
        "active",
        "<cidEvent><type>armAndDisarm</type></cidEvent>",
    )
    sample = multipart(
        [
            ('application/xml; charset="UTF-8"', xml_alert("videoloss", "inactive")),
            ("application/xml", cid),
        ]
    )
    report = probe.analyze_bytes(sample)
    assert_private(report)
    assert report["http_status"] == 200
    assert report["media_type"] == "multipart/mixed"
    assert report["boundary"] == "present"
    assert report["truncated"] is False
    assert report["heartbeat_count"] == 1
    assert report["event_count"] == 1
    assert report["heartbeat_rules"] == ["alertstream_videoloss_inactive"]
    assert report["event_types"] == ["cidEvent"]
    assert report["cid_containers"] == ["cidEvent"]
    assert report["cid_types"] == ["armAndDisarm"]
    assert "cidEvent.type" in report["field_paths"]
    assert "eventDescription" in report["field_paths"]
    assert "customNote" not in report["field_paths"]
    for name in ("ipAddress", "ipv6Address", "macAddress", "deviceID", "uuid", "channelName"):
        assert name in report["identifier_fields"]
    heartbeat, event = report["parts"]
    assert heartbeat["kind"] == "heartbeat"
    assert heartbeat["event_state"] == "inactive"
    assert heartbeat["xmlns_documented"] is False
    assert heartbeat["xmlns_role"] == "vendor_hikvision"
    assert "xmlns_vendor_hikvision" in heartbeat["notes"]
    assert heartbeat["version"] == "2.0"
    assert event["kind"] == "event"
    assert event["event_type_label"] == "axpro_http_observation"
    assert event["cid_type_label"] == "axpro_shared_arm_disarm"
    assert "identifier_fields_present" in report["notes"]
    assert "no_event" not in report["notes"]
    assert "no_heartbeat" not in report["notes"]
    text = probe.render_text(report)
    assert "videoloss with eventState inactive" in text
    assert "shared arm and disarm type" in text


def test_json_subscription_heartbeat_shape() -> None:
    payload = {
        "ipAddress": IP,
        "protocol": "HTTP",
        "eventType": "heartBeat",
        "eventState": "active",
        "eventDescription": PERSON,
        "deviceID": DEVICE_ID,
    }
    body = json.dumps(payload).encode()
    sample = multipart([("application/json", body)])
    report = probe.analyze_bytes(sample)
    assert_private(report)
    assert report["heartbeat_rules"] == ["subscription_heartBeat_active"]
    assert report["event_types"] == []
    assert report["parts"][0]["kind"] == "heartbeat"
    assert "subscription heartbeat example" in probe.render_text(report)
    assert "heartbeat_only" in report["notes"]


def test_videoloss_active_is_an_alarm() -> None:
    payload = {"eventType": "videoloss", "eventState": "active", "eventDescription": PERSON}
    report = probe.analyze_bytes(
        http_response(json.dumps(payload).encode(), "application/json")
    )
    assert_private(report)
    part = report["parts"][0]
    assert part["kind"] == "event"
    assert part["event_type_label"] == "general_isapi_listed"
    assert report["heartbeat_count"] == 0
    assert "not_multipart" in report["notes"]
    assert "not an AX Pro zone-motion result" in probe.render_text(report)


def test_heartbeat_pair_must_match_documented_spelling_and_state() -> None:
    payload = {"eventType": "heartBeat", "eventState": "inactive", "macAddress": MAC}
    report = probe.analyze_bytes(
        http_response(json.dumps(payload).encode(), "application/json")
    )
    assert_private(report)
    assert report["parts"][0]["kind"] == "inconclusive"
    assert report["heartbeat_count"] == 0
    assert "heartbeat_pair_not_met" in report["parts"][0]["notes"]

    other = probe.analyze_bytes(
        http_response(
            json.dumps({"eventType": "heartbeat", "eventState": "active"}).encode(),
            "application/json",
        )
    )
    assert other["parts"][0]["kind"] == "inconclusive"
    assert other["event_types"] == []


def test_zone_alarm_tamper_token_is_not_a_state_or_arm_transition() -> None:
    event = {
        "eventType": "cidEvent", "eventState": "active",
        "CIDEvent": {
            "type": "zoneAlarmTamper", "zone": int(ZONE_VALUE), "system": DEVICE_ID,
            "code": 1103, "trigger": WHEN, "upload": WHEN, "name": PERSON,
        },
    }
    inactive = {"eventType": "cidEvent", "eventState": "inactive"}
    unknown = {"eventType": "cidEvent", "CIDEvent": {"type": NONCE}}
    report = probe.analyze_bytes(multipart([
        ("application/json", json.dumps(message).encode())
        for message in (event, inactive, unknown)
    ]))
    assert_private(report)
    assert report["cid_types"] == ["zoneAlarmTamper"]
    assert report["heartbeat_count"] == 0
    assert "CIDEvent.zone" in report["field_paths"]
    assert "1103" not in probe.render_json(report) + probe.render_text(report)
    first, second, third = report["parts"]
    assert first["cid_type_label"] == "axpro_zone_alarm_tamper_token"
    assert "cid_type_shared_for_arm_and_disarm" not in first["notes"]
    assert second["cid_type"] is third["cid_type"] is None
    assert "cid_type_withheld" in third["notes"]
    assert "cannot establish the current alarm state" in probe.render_text(report)


def test_cid_casing_and_missing_type() -> None:
    websocket_case = {
        "eventType": "cidEvent",
        "eventState": "active",
        "CIDEvent": {"type": "armAndDisarm", "uploadTime": WHEN},
    }
    report = probe.analyze_bytes(
        http_response(json.dumps(websocket_case).encode(), "application/json")
    )
    assert_private(report)
    assert report["cid_containers"] == ["CIDEvent"]
    assert "CIDEvent.type" in report["field_paths"]
    assert "CIDEvent.uploadTime" in report["field_paths"]
    assert WHEN.encode() not in probe.render_json(report).encode()
    assert "Casing alone cannot identify the transport" in probe.render_text(report)

    missing = xml_alert("cidEvent", "active", "<cidEvent></cidEvent>")
    bare = probe.analyze_bytes(multipart([("application/xml", missing)]))
    assert_private(bare)
    assert bare["cid_containers"] == ["cidEvent"]
    assert bare["cid_types"] == []
    assert "cid_without_type" in bare["notes"]
    assert "Zone motion is not shown" in probe.render_text(bare)


def test_truncated_part_does_not_echo_partial_text() -> None:
    secret = b"TRUNCATE-SECRET-VALUE"
    full = secret + b"<cidEvent><type>armAndDisarm</type></cidEvent></EventNotificationAlert>"
    sample = multipart(
        [
            ("application/xml", xml_alert("videoloss", "inactive")),
            ("application/xml", full),
        ]
    )
    cut = sample[: sample.rfind(b"--" + BOUNDARY.encode()) - 10]
    report = probe.analyze_bytes(cut)
    rendered = probe.render_json(report).encode()
    assert secret not in rendered
    assert report["truncated"] is True
    assert report["heartbeat_count"] == 1
    assert any(part["complete"] is False for part in report["parts"])
    assert "lower bound" in probe.render_text(report)


def test_http_error_html_is_not_an_event() -> None:
    body = f"<html><title>{USER_NAME}</title><p>{PERSON}</p></html>".encode()
    report = probe.analyze_bytes(http_response(body, "text/html", status=401))
    assert_private(report)
    assert report["http_status"] == 401
    assert report["event_count"] == 0
    assert report["parts"][0]["kind"] == "unparsed"
    assert "html_body" in report["parts"][0]["notes"]
    assert "http_status_not_200" in report["notes"]


def test_error_body_cannot_supply_event_or_heartbeat_evidence() -> None:
    for body in (b'{"eventType":"PIR"}', b'{"eventType":"videoloss","eventState":"inactive"}'):
        report = probe.analyze_bytes(http_response(body, "application/json", status=403))
        assert report["http_status"] == 403
        assert report["parts"][0]["kind"] == "unparsed"
        assert report["event_count"] == report["heartbeat_count"] == 0


def test_response_body_obeys_content_length() -> None:
    body = b'{"eventType":"PIR"}'
    empty = http_response(body, "application/json", extra="Content-Length: 0\r\n")
    assert probe.analyze_bytes(empty)["event_count"] == 0
    short = http_response(body, "application/json", extra="Content-Length: 500\r\n")
    report = probe.analyze_bytes(short)
    assert report["truncated"]
    assert not report["parts"][0]["complete"]


def test_unrecognized_xml_root_cannot_supply_event_evidence() -> None:
    report = probe.analyze_bytes(b"<OtherRoot><eventType>PIR</eventType></OtherRoot>")
    assert report["event_count"] == report["heartbeat_count"] == 0
    assert "OtherRoot" not in _rendered(report)


def test_image_part_is_size_only() -> None:
    image = b"\xff\xd8\xff" + IMAGE_MARKER + b"\xff\xd9"
    sample = multipart(
        [
            ("application/json", json.dumps({"eventType": "PIR", "eventState": "active"}).encode()),
            ("image/jpeg", image),
        ]
    )
    # Content-Disposition can carry a filename; the probe must drop it.
    sample = sample.replace(
        b"Content-Type: image/jpeg\r\n",
        b"Content-Type: image/jpeg\r\nContent-Disposition: attachment; filename=\"Front Door.jpg\"\r\n",
        1,
    )
    report = probe.analyze_bytes(sample)
    assert_private(report)
    image_part = report["parts"][1]
    assert image_part["kind"] == "attachment"
    assert image_part["byte_length"] == len(image)
    assert "content_disposition_omitted" in image_part["notes"]
    assert report["parts"][0]["event_type"] == "PIR"
    assert "not an AX Pro zone-motion result" in probe.render_text(report)


def test_request_headers_are_not_summarized() -> None:
    request = (
        "GET /ISAPI/Event/notification/alertStream HTTP/1.1\r\n"
        f'Authorization: Digest username="{USER_NAME}", nonce="{NONCE}"\r\n'
        "\r\n"
    ).encode()
    response = http_response(
        json.dumps({"eventType": "cidEvent", "eventState": "active", "deviceID": DEVICE_ID}).encode(),
        "application/json",
    )
    report = probe.analyze_bytes(request + response)
    assert_private(report)
    assert report["http_status"] == 200
    assert report["event_types"] == ["cidEvent"]
    assert "http_request_not_response" in report["notes"]
    assert "digest material" in probe.render_text(report)


def test_empty_part_is_not_a_heartbeat() -> None:
    sample = multipart(
        [
            ("application/xml", b""),
            ("application/json", json.dumps({"eventType": "zoneOpened", "eventState": "active"}).encode()),
        ]
    )
    report = probe.analyze_bytes(sample)
    assert report["parts"][0]["kind"] == "empty"
    assert report["heartbeat_count"] == 0
    assert report["event_count"] == 0
    assert report["event_types"] == []
    assert "zoneOpened" not in probe.render_text(report)
    assert "zoneOpened" not in probe.render_json(report)
    assert report["parts"][1]["kind"] == "inconclusive"
    assert report["parts"][1]["withheld_tokens"] >= 1
    assert "empty_part" in report["parts"][0]["notes"]
    assert "keep the raw capture private" in probe.render_text(report)


def test_body_only_boundary_is_inferred_without_echoing_it() -> None:
    payload = json.dumps({"eventType": "cidEvent", "eventState": "active"}).encode()
    body = (
        b"--onlybound\n"
        b"Content-Type: application/json\n"
        b"\n"
        + payload
        + b"\n--onlybound--\n"
    )
    report = probe.analyze_bytes(body)
    assert report["boundary"] == "inferred"
    assert report["event_types"] == ["cidEvent"]
    assert b"onlybound" not in probe.render_json(report).encode()


def test_missing_boundary_and_doctype_and_chunked() -> None:
    missing = http_response(b"not-a-stream", "multipart/mixed; boundary=missingbound")
    report = probe.analyze_bytes(missing)
    assert report["parts"] == []
    assert "framing_not_found" in report["notes"]
    assert b"missingbound" not in probe.render_text(report).encode()

    doctype = b"""<!DOCTYPE foo [<!ENTITY leak "ENTITY-SECRET-VALUE">]>
<EventNotificationAlert><eventType>&leak;</eventType></EventNotificationAlert>"""
    rejected = probe.analyze_bytes(http_response(doctype, "application/xml"))
    assert rejected["parts"][0]["kind"] == "unparsed"
    assert "xml_doctype_rejected" in rejected["parts"][0]["notes"]
    assert b"ENTITY-SECRET-VALUE" not in probe.render_json(rejected).encode()

    payload = json.dumps(
        {"EventNotificationAlert": {"eventType": "cidEvent", "eventState": "active"}}
    ).encode()
    chunked = f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n"
    decoded = probe.analyze_bytes(
        http_response(chunked, "application/json", extra="Transfer-Encoding: chunked\r\n")
    )
    assert decoded["event_types"] == ["cidEvent"]
    assert decoded["parts"][0]["root"] == "EventNotificationAlert"
    assert "json_wrapped" in decoded["parts"][0]["notes"]

    broken = probe.analyze_bytes(
        http_response(b"zz\r\n", "application/xml", extra="Transfer-Encoding: chunked\r\n")
    )
    assert broken["parts"] == []
    assert "chunked_decode_failed" in broken["notes"]


def test_withheld_field_name_and_empty_input() -> None:
    payload = {
        "eventType": "cidEvent",
        "eventState": "active",
        "Alice Example": "hidden-person",
    }
    report = probe.analyze_bytes(http_response(json.dumps(payload).encode(), "application/json"))
    rendered = probe.render_json(report)
    assert "Alice Example" not in rendered
    assert "hidden-person" not in rendered
    assert report["parts"][0]["withheld_field_names"] == 1
    assert "field_names_withheld" in report["parts"][0]["notes"]

    empty = probe.analyze_bytes(b" \n")
    assert empty["notes"][0] == "empty_input"
    assert empty["parts"] == []


def test_bare_xml_document_is_one_part() -> None:
    document = b"""<EventNotificationAlert version="2.0">
<eventType>cidEvent</eventType>
<eventState>active</eventState>
<cidEvent><type>armAndDisarm</type></cidEvent>
</EventNotificationAlert>"""
    report = probe.analyze_bytes(document)
    assert report["http_status"] is None
    assert report["boundary"] == "absent"
    assert "not_multipart" in report["notes"]
    assert report["event_types"] == ["cidEvent"]
    assert report["cid_types"] == ["armAndDisarm"]
    assert report["parts"][0]["xmlns_documented"] is False
    assert "no_xmlns" in report["parts"][0]["notes"]
    assert "media_type_sniffed" in report["parts"][0]["notes"]


def test_form_data_quoted_boundary() -> None:
    payload = json.dumps({"eventType": "cidEvent", "eventState": "inactive"}).encode()
    sample = multipart([("application/json", payload)], boundary="MIME_boundary", form=True)
    report = probe.analyze_bytes(sample)
    assert report["media_type"] == "multipart/form-data"
    assert report["event_types"] == ["cidEvent"]
    assert b"MIME_boundary" not in probe.render_text(report).encode()


def test_cli_file_stdin_and_url() -> None:
    payload = multipart(
        [("application/json", json.dumps({"eventType": "cidEvent", "eventState": "active"}).encode())]
    )
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "capture.http"
        path.write_bytes(payload)
        completed = subprocess.run(
            [sys.executable, str(MODULE_PATH), "--json", str(path)],
            check=False,
            capture_output=True,
            timeout=5,
        )
    assert completed.returncode == 0
    assert json.loads(completed.stdout.decode())["event_types"] == ["cidEvent"]

    piped = subprocess.run(
        [sys.executable, str(MODULE_PATH), "-"],
        input=payload,
        check=False,
        capture_output=True,
        timeout=5,
    )
    assert piped.returncode == 0
    assert b"event_types: cidEvent" in piped.stdout
    assert IP.encode() not in piped.stdout

    refused = subprocess.run(
        [sys.executable, str(MODULE_PATH), "https://example.test/ISAPI/Event/notification/alertStream"],
        check=False,
        capture_output=True,
        timeout=5,
    )
    assert refused.returncode == 2
    assert refused.stdout == b""
    assert b"does not open network URLs" in refused.stderr

    missing = subprocess.run(
        [sys.executable, str(MODULE_PATH), "no-such-capture.http"],
        check=False,
        capture_output=True,
        timeout=5,
    )
    assert missing.returncode == 2
    assert b"no-such-capture.http" not in missing.stderr


def _rendered(report: dict) -> str:
    return probe.render_text(report) + probe.render_json(report)


def _cli(data: bytes) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(MODULE_PATH), "--json", "-"],
        input=data,
        check=False,
        capture_output=True,
        timeout=5,
    )


def test_unknown_output_tokens_are_withheld() -> None:
    secrets = (
        "RootSecretZZ",
        "9.9",
        "AttrSecretZZ",
        "FieldSecretZZ",
        "ValueSecretZZ",
        "EventSecretZZ",
        "StateSecretZZ",
        "CidSecretZZ",
        "application/x-secret-zz",
        "http://secret.example/SchemaZZ",
    )
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<RootSecretZZ version="9.9" AttrSecretZZ="ValueSecretZZ" xmlns="http://secret.example/SchemaZZ">
<eventType>EventSecretZZ</eventType>
<eventState>StateSecretZZ</eventState>
<FieldSecretZZ>ValueSecretZZ</FieldSecretZZ>
<cidEvent><type>CidSecretZZ</type></cidEvent>
</RootSecretZZ>
""".encode()
    xml_report = probe.analyze_bytes(http_response(xml, "application/x-secret-zz"))
    xml_text = _rendered(xml_report)
    for secret in secrets:
        assert secret not in xml_text, secret
    assert xml_report["event_count"] == 0
    assert xml_report["event_types"] == []
    assert xml_report["cid_types"] == []
    assert xml_report["media_type"] is None
    assert xml_report["parts"][0]["root"] is None
    assert xml_report["parts"][0]["version"] is None
    assert xml_report["withheld_field_names"] >= 1
    assert xml_report["withheld_tokens"] >= 1

    payload = {
        "eventType": "EventSecretZZ",
        "eventState": "StateSecretZZ",
        "FieldSecretZZ": "ValueSecretZZ",
        "cidEvent": {"type": "CidSecretZZ"},
    }
    json_report = probe.analyze_bytes(
        http_response(json.dumps(payload).encode(), "application/x-secret-zz")
    )
    json_text = _rendered(json_report)
    for secret in ("EventSecretZZ", "StateSecretZZ", "FieldSecretZZ", "ValueSecretZZ", "CidSecretZZ", "application/x-secret-zz"):
        assert secret not in json_text, secret
    assert json_report["event_count"] == 0
    assert json_report["parts"][0]["withheld_field_names"] >= 1
    assert json_report["parts"][0]["withheld_tokens"] >= 1

    completed = _cli(xml)
    assert b"Traceback" not in completed.stderr
    for secret in secrets:
        assert secret.encode() not in completed.stdout
        assert secret.encode() not in completed.stderr


def test_bad_encoding_numbers_and_deep_json_stay_quiet() -> None:
    encoding_name = "EncodingSecretZZ"
    xml = (
        f'<?xml version="1.0" encoding="{encoding_name}"?>'
        "<EventNotificationAlert><eventType>cidEvent</eventType></EventNotificationAlert>"
    ).encode()
    encoded = probe.analyze_bytes(http_response(xml, "application/xml"))
    encoded_text = _rendered(encoded)
    assert encoding_name not in encoded_text
    assert "xml_encoding_rejected" in encoded["parts"][0]["notes"]
    assert encoded["event_count"] == 0
    assert "Traceback" not in encoded_text

    secret = b"SuperscriptSecretZZ"
    payload = json.dumps(
        {"eventType": "cidEvent", "eventState": "active", "eventDescription": secret.decode()}
    ).encode()
    part = (
        b"--b\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: \xb9\r\n"
        b"\r\n"
        + payload
        + b"\r\n--b--\r\n"
    )
    numbered = probe.analyze_bytes(http_response(part, "multipart/mixed; boundary=b"))
    numbered_text = _rendered(numbered)
    assert "\u00b9" not in numbered_text
    assert "\\u00b9" not in numbered_text
    assert secret.decode() not in numbered_text
    assert "content_length_ignored" in numbered["parts"][0]["notes"]

    deep_secret = "DeepJsonSecretZZ"
    nested = "[" * 1200 + json.dumps(deep_secret) + "]" * 1200
    deep = probe.analyze_bytes(http_response(nested.encode(), "application/json"))
    deep_text = _rendered(deep)
    assert deep_secret not in deep_text
    # The decoder nesting limit varies by Python build. If decoding succeeds,
    # the bounded field walker must still stop before reaching the leaf.
    assert {"json_depth_limited", "field_depth_limited"}.intersection(
        deep["parts"][0]["notes"]
    )
    assert deep["event_count"] == 0

    for sample in (
        http_response(xml, "application/xml"),
        http_response(part, "multipart/mixed; boundary=b"),
        http_response(nested.encode(), "application/json"),
    ):
        completed = _cli(sample)
        assert completed.returncode == 0
        assert b"Traceback" not in completed.stderr
        assert b"EncodingSecretZZ" not in completed.stdout + completed.stderr
        assert b"DeepJsonSecretZZ" not in completed.stdout + completed.stderr
        assert b"SuperscriptSecretZZ" not in completed.stdout + completed.stderr
        assert "\u00b9".encode() not in completed.stdout + completed.stderr


def test_json_decoder_recursion_error_is_sanitized() -> None:
    with patch.object(probe.json, "loads", side_effect=RecursionError("DeepJsonSecretZZ")):
        report = probe.analyze_bytes(http_response(b"[]", "application/json"))
    assert "json_depth_limited" in report["parts"][0]["notes"]
    assert report["event_count"] == report["heartbeat_count"] == 0
    assert "DeepJsonSecretZZ" not in _rendered(report)


def test_json_array_does_not_combine_event_fields() -> None:
    mixed = [
        {"eventType": "videoloss"},
        {"eventState": "inactive", "FieldSecretZZ": "ArraySecretZZ"},
    ]
    report = probe.analyze_bytes(http_response(json.dumps(mixed).encode(), "application/json"))
    assert_private(report)
    assert "ArraySecretZZ" not in _rendered(report)
    assert "FieldSecretZZ" not in _rendered(report)
    assert report["heartbeat_count"] == 0
    assert report["event_count"] == 0
    assert report["parts"][0]["kind"] == "inconclusive"
    assert "array_not_classified" in report["parts"][0]["notes"]

    alone = [{"eventType": "videoloss", "eventState": "inactive"}]
    single = probe.analyze_bytes(http_response(json.dumps(alone).encode(), "application/json"))
    assert single["heartbeat_count"] == 1
    assert single["parts"][0]["kind"] == "heartbeat"
    assert single["parts"][0]["event_state"] == "inactive"


def test_documented_isapi_namespaces_differ_from_vendor() -> None:
    org = xml_alert("videoloss", "inactive").replace(
        b"http://www.hikvision.com/ver20/XMLSchema",
        b"http://www.isapi.org/ver20/XMLSchema",
    )
    com = xml_alert("videoloss", "inactive").replace(
        b"http://www.hikvision.com/ver20/XMLSchema",
        b"http://www.isapi.com/ver20/XMLSchema",
    )
    vendor = xml_alert("videoloss", "inactive")
    org_part = probe.analyze_bytes(http_response(org, "application/xml"))["parts"][0]
    com_part = probe.analyze_bytes(http_response(com, "application/xml"))["parts"][0]
    vendor_part = probe.analyze_bytes(http_response(vendor, "application/xml"))["parts"][0]
    assert org_part["xmlns_documented"] is True
    assert org_part["xmlns_role"] == "isapi_org"
    assert com_part["xmlns_documented"] is True
    assert com_part["xmlns_role"] == "isapi_com"
    assert vendor_part["xmlns_documented"] is False
    assert vendor_part["xmlns_role"] == "vendor_hikvision"
    assert "xmlns_vendor_hikvision" in vendor_part["notes"]
    unknown = xml_alert("videoloss", "inactive").replace(
        b"http://www.hikvision.com/ver20/XMLSchema",
        b"http://secret.example/SchemaZZ",
    )
    unknown_report = probe.analyze_bytes(http_response(unknown, "application/xml"))
    assert "http://secret.example/SchemaZZ" not in _rendered(unknown_report)
    assert unknown_report["parts"][0]["xmlns_role"] is None
    assert unknown_report["parts"][0]["xmlns_documented"] is False
    assert "xmlns_undocumented" in unknown_report["parts"][0]["notes"]


def test_multipart_part_without_headers() -> None:
    payload = json.dumps({"eventType": "cidEvent", "eventState": "active"}).encode()
    body = b"--b\r\n\r\n" + payload + b"\r\n--b--\r\n"
    report = probe.analyze_bytes(http_response(body, "multipart/mixed; boundary=b"))
    assert report["truncated"] is False
    assert report["event_types"] == ["cidEvent"]
    assert report["event_count"] == 1
    assert report["parts"][0]["complete"] is True
    assert report["parts"][0]["kind"] == "event"


def test_truncated_chunked_stream_keeps_complete_chunks() -> None:
    event = json.dumps(
        {"eventType": "cidEvent", "eventState": "active", "deviceID": DEVICE_ID}
    ).encode()
    secret = b"MID-CHUNK-SECRET-ZZ"
    first = f"{len(event):x}\r\n".encode() + event + b"\r\n"
    cut_later = first + b"40\r\n" + secret
    missing_zero = first
    for body in (cut_later, missing_zero):
        report = probe.analyze_bytes(
            http_response(body, "application/json", extra="Transfer-Encoding: chunked\r\n")
        )
        rendered = _rendered(report).encode()
        assert secret not in rendered
        assert report["truncated"] is True
        assert report["event_types"] == ["cidEvent"]
        assert "chunked_decode_failed" not in report["notes"]
        assert "capture_truncated" in report["notes"]


def test_large_attachment_is_skipped_and_later_event_kept() -> None:
    secret = b"LARGE-PART-SECRET-ZZ"
    blob = b"\xff\xd8\xff" + secret + (b"B" * probe.MAX_PART_BYTES)
    assert probe.MAX_PART_BYTES < len(blob) < probe.MAX_INPUT
    first = json.dumps({"eventType": "cidEvent", "eventState": "active"}).encode()
    later = json.dumps({"eventType": "PIR", "eventState": "active"}).encode()
    sample = multipart(
        [
            ("application/json", first),
            ("image/jpeg", blob),
            ("application/json", later),
        ]
    )
    assert len(sample) < probe.MAX_INPUT
    report = probe.analyze_bytes(sample)
    rendered = _rendered(report)
    assert secret.decode() not in rendered
    assert report["truncated"] is False
    assert report["event_types"] == ["cidEvent", "PIR"]
    assert report["event_count"] == 2
    skipped = report["parts"][1]
    assert skipped["kind"] == "attachment"
    assert skipped["complete"] is True
    assert skipped["byte_length"] == len(blob)
    assert "part_too_large" in skipped["notes"]
    assert report["parts"][2]["event_type"] == "PIR"


def test_xml_dtd_rejected_before_expansion_in_utf16() -> None:
    document = """<?xml version="1.0" encoding="UTF-16"?>
<!DOCTYPE foo [<!ENTITY leak "videoloss"><!ENTITY other "DtdSecretZZ">]>
<EventNotificationAlert>
<eventType>&leak;</eventType>
<eventState>inactive</eventState>
<eventDescription>&other;</eventDescription>
</EventNotificationAlert>
"""
    for encoded in (document.encode("utf-16"), document.encode("utf-16-le"), document.encode("utf-16-be")):
        report = probe.analyze_bytes(http_response(encoded, "application/xml"))
        rendered = _rendered(report)
        assert "DtdSecretZZ" not in rendered
        assert "videoloss" not in rendered
        assert report["heartbeat_count"] == 0
        assert report["event_count"] == 0
        assert report["parts"][0]["kind"] == "unparsed"
        assert "xml_doctype_rejected" in report["parts"][0]["notes"]


def test_many_json_keys_stay_bounded() -> None:
    limit = getattr(probe, "MAX_FIELD_PATHS", None)
    assert isinstance(limit, int) and 1 <= limit <= 128
    secret_name = "FieldSecretZZ"
    secret_value = "ValueSecretZZ"
    payload = {f"k{index}": index for index in range(50000)}
    payload[secret_name] = secret_value
    payload["eventType"] = "cidEvent"
    payload["eventState"] = "active"
    started = time.perf_counter()
    report = probe.analyze_bytes(http_response(json.dumps(payload).encode(), "application/json"))
    elapsed = time.perf_counter() - started
    rendered = _rendered(report)
    assert elapsed < 2
    assert secret_name not in rendered
    assert secret_value not in rendered
    assert "k49999" not in rendered
    assert report["event_types"] == ["cidEvent"]
    assert len(report["field_paths"]) <= limit
    assert len(report["parts"][0]["field_paths"]) <= limit
    assert report["withheld_field_names"] >= 50000


def test_multiple_http_exchanges_do_not_keep_the_challenge() -> None:
    body = json.dumps(
        {"eventType": "cidEvent", "eventState": "active", "deviceID": DEVICE_ID}
    ).encode()
    first_request = (
        "GET /ISAPI/Event/notification/alertStream HTTP/1.1\r\n"
        f'Authorization: Digest username="{USER_NAME}", nonce="{NONCE}"\r\n'
        "\r\n"
    ).encode()
    second_request = (
        "GET /ISAPI/Event/notification/alertStream HTTP/1.1\r\n"
        f'Authorization: Digest username="{USER_NAME}", nonce="{NONCE}", response="abcdef"\r\n'
        "\r\n"
    ).encode()
    challenge = (
        "HTTP/1.1 401 Unauthorized\r\n"
        f'WWW-Authenticate: Digest realm="axpro", nonce="{NONCE}"\r\n'
        "Content-Length: 0\r\n"
        "\r\n"
    ).encode()
    framed = probe.analyze_bytes(first_request + challenge + second_request + http_response(body, "application/json"))
    assert_private(framed)
    assert framed["http_status"] == 200
    assert framed["event_types"] == ["cidEvent"]
    assert "multiple_http_exchanges" in framed["notes"]
    assert "http_status_not_200" not in framed["notes"]
    assert NONCE not in _rendered(framed)

    unframed_challenge = (
        "HTTP/1.1 401 Unauthorized\r\n"
        f'WWW-Authenticate: Digest realm="axpro", nonce="{NONCE}"\r\n'
        "\r\n"
    ).encode()
    rejected = probe.analyze_bytes(
        first_request + unframed_challenge + second_request + http_response(body, "application/json")
    )
    assert_private(rejected)
    assert rejected["http_status"] is None
    assert rejected["event_count"] == 0
    assert rejected["parts"] == []
    assert "http_exchange_unframed" in rejected["notes"]
    assert NONCE not in _rendered(rejected)
    assert "401" not in probe.render_json(rejected)


def test_xml_dtd_after_whitespace_in_bomless_utf16() -> None:
    event = ("<EventNotificationAlert><eventType>videoloss</eventType>"
             "<eventState>inactive</eventState></EventNotificationAlert>")
    dtd = '<!DOCTYPE EventNotificationAlert [<!ENTITY test "videoloss">]>'
    for codec in ("utf-16-le", "utf-16-be"):
        for prefix in (" ", "\t", "\r\n"):
            body = prefix + dtd + event.replace("videoloss", "&test;")
            report = probe.analyze_bytes(http_response(body.encode(codec), "application/xml"))
            assert report["heartbeat_count"] == report["event_count"] == 0
            assert "xml_doctype_rejected" in report["parts"][0]["notes"]
            clean = http_response((prefix + event).encode(codec), "application/xml")
            assert probe.analyze_bytes(clean)["heartbeat_count"] == 1


def test_http_header_search_is_bounded_and_stops_at_first_separator() -> None:
    oversized = http_response(b'{"eventType":"PIR"}', "application/json",
                              extra="X-Pad: " + "x" * 65536 + "\r\n")
    report = probe.analyze_bytes(oversized)
    assert report["truncated"] and report["parts"] == []
    assert "http_headers_incomplete" in report["notes"]
    previous = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
    last = http_response(b'{"eventType":"PIR"}', "application/json")
    for newline in (b"\r\n", b"\n"):
        capture = previous.replace(b"\r\n", newline) * 4000 + last
        result = probe.analyze_bytes(capture)
        assert result["http_status"] == 200 and result["event_types"] == ["PIR"]


def test_pending_retry_omits_previous_response() -> None:
    request = b"GET / HTTP/1.1\r\n\r\n"
    challenge = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
    chunked = b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    for earlier in (b"", request + challenge, request + chunked):
        for retry in (request, request[:-1]):
            report = probe.analyze_bytes(earlier + retry)
            assert report["http_status"] is None and report["parts"] == []
            assert report["truncated"] and "capture_truncated" in report["notes"]
            assert "http_response_missing" in report["notes"]
            assert "401" not in _rendered(report)


def test_chunked_requires_final_blank_line_after_trailers() -> None:
    body = b'{"eventType":"PIR"}'
    first = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n"
    for trailer in (b"", b"X-Trailer: yes\r\n"):
        for ending in (b"", b"\r", b"\r\n"):
            wire = http_response(first + trailer + ending, "application/json",
                                 extra="Transfer-Encoding: chunked\r\n")
            report = probe.analyze_bytes(wire)
            assert report["event_types"] == ["PIR"]
            assert report["truncated"] == (ending != b"\r\n")
            assert ("capture_truncated" in report["notes"]) == report["truncated"]


def test_tool_does_not_import_network_or_library_clients() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "argparse", "json", "re", "sys", "typing", "xml"}


if __name__ == "__main__":
    failed = 0
    for name in sorted(item for item in list(globals()) if item.startswith("test_")):
        try:
            globals()[name]()
        except Exception:
            failed += 1
            traceback.print_exc()
            print(f"FAIL {name}", file=sys.stderr)
        else:
            print(f"ok {name}")
    raise SystemExit(1 if failed else 0)
