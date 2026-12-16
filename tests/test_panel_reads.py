import logging
from types import SimpleNamespace

import pytest
import requests

import consts
from hikaxpro import HikAxPro, errors
from helpers import panel_reads
from helpers.panel_reads import (
    OUTPUT_STATUS_DEFAULT_MAX_RESULTS,
    OUTPUT_STATUS_DEFAULT_MODULE_TYPE,
    OUTPUT_STATUS_DEFAULT_POSITION,
    OUTPUT_STATUS_DEFAULT_SEARCH_ID,
    OUTPUT_STATUS_MAX_POSITION,
    OUTPUT_STATUS_MAX_RESULTS,
)

HOST = "192.0.2.10"
SECRET_MARKER = "synthetic-private-value-do-not-leak"


class _RecordingPanel(HikAxPro):
    """Record wrapper arguments and send requests through the actual V3 client."""

    def __init__(self, host: str = HOST):
        super().__init__(host, "example", "example")
        self.checked_calls = []
        self.json_calls = []

    def request_checked(
        self,
        endpoint: str,
        method: str,
        data=None,
        is_json: bool = False,
        extra_headers=None,
    ) -> requests.Response:
        self.checked_calls.append(
            {
                "endpoint": endpoint,
                "method": method,
                "data": data,
                "is_json": is_json,
                "extra_headers": extra_headers,
            }
        )
        return super().request_checked(endpoint, method, data, is_json, extra_headers)

    def _base_json_request(self, url: str, method: str = consts.Method.GET, data=None):
        self.json_calls.append({"url": url, "method": method, "data": data})
        return super()._base_json_request(url, method, data)


@pytest.fixture
def panel():
    return _RecordingPanel()


def test_endpoint_constants():
    assert consts.Endpoints.SystemDeviceInfo == "/ISAPI/System/deviceInfo"
    assert consts.Endpoints.ZonesConfig == "/ISAPI/SecurityCP/Configuration/zones"
    assert consts.Endpoints.OutputConfig == "/ISAPI/SecurityCP/Configuration/outputs"
    assert consts.Endpoints.HostCapabilities == "/ISAPI/SecurityCP/control/capabilities"
    assert consts.Endpoints.ACPowerStatus == "/ISAPI/SecurityCP/status/acPowerStatus"
    assert consts.Endpoints.BatteriesStatus == "/ISAPI/SecurityCP/status/batteries"
    assert consts.Endpoints.OutputStatus == "/ISAPI/SecurityCP/status/outputStatus"


@pytest.mark.parametrize(
    "xml_body",
    [
        (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<DeviceInfo version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">'
            "<deviceName>AX PRO Synthetic</deviceName>"
            "<model>DS-PWA96-M-WE</model>"
            "</DeviceInfo>"
        ),
        (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<DeviceInfo version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
            "<deviceName>Panel &amp; Hub</deviceName>"
            "</DeviceInfo>"
        ),
        (
            '<ns:DeviceInfo xmlns:ns="http://www.isapi.org/ver20/XMLSchema">'
            "<ns:model>DS-PWA96-M2H-WE</ns:model>"
            "</ns:DeviceInfo>"
        ),
        "<DeviceInfo><deviceName>NoNamespace</deviceName></DeviceInfo>",
        "<!-- <!DOCTYPE ignored> --><DeviceInfo><model>WithComment</model></DeviceInfo>",
    ],
)
def test_device_info_returns_validated_xml_text(panel, requests_mock, xml_body):
    url = f"http://{panel.host}{consts.Endpoints.SystemDeviceInfo}"
    requests_mock.get(url, text=xml_body, status_code=200, complete_qs=True)

    result = panel.device_info()

    assert result == xml_body
    assert isinstance(result, str)
    assert requests_mock.call_count == 1
    sent = requests_mock.last_request
    assert sent.method == "GET"
    assert sent.url == url
    assert "format=json" not in sent.url
    assert panel.checked_calls == [
        {
            "endpoint": url,
            "method": consts.Method.GET,
            "data": None,
            "is_json": False,
            "extra_headers": None,
        }
    ]


@pytest.mark.parametrize(
    "bad_body",
    [
        "",
        "   \n\t  ",
        f"not xml at all {SECRET_MARKER}",
        f'{{"DeviceInfo": {{"secret": "{SECRET_MARKER}"}}}}',
        f"<ResponseStatus><statusString>{SECRET_MARKER}</statusString></ResponseStatus>",
        f"<Wrapper><DeviceInfo>{SECRET_MARKER}</DeviceInfo></Wrapper>",
        f"<deviceInfo><model>{SECRET_MARKER}</model></deviceInfo>",
        f"<DeviceInfoExtra><model>{SECRET_MARKER}</model></DeviceInfoExtra>",
        f"<DeviceInfo><unclosed>{SECRET_MARKER}</DeviceInfo>",
        f"<DeviceInfo/>{SECRET_MARKER}",
        "<DeviceInfo/><DeviceInfo/>",
        f'<Other xmlns="http://example.com}}DeviceInfo">{SECRET_MARKER}</Other>',
        f"<!DOCTYPE DeviceInfo><DeviceInfo>{SECRET_MARKER}</DeviceInfo>",
        (
            '<!DOCTYPE DeviceInfo SYSTEM "http://192.0.2.99/ext.dtd">'
            f"<DeviceInfo>{SECRET_MARKER}</DeviceInfo>"
        ),
        (
            f'<!DOCTYPE DeviceInfo [<!ENTITY leak "{SECRET_MARKER}">]>'
            "<DeviceInfo>&leak;</DeviceInfo>"
        ),
        (
            '<!DOCTYPE lolz [<!ENTITY a "1234567890">'
            '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
            f"<DeviceInfo>&b;{SECRET_MARKER}</DeviceInfo>"
        ),
        (
            '<!DOCTYPE DeviceInfo [<!ENTITY % pe SYSTEM "http://192.0.2.99/p.dtd"> %pe;]>'
            f"<DeviceInfo>{SECRET_MARKER}</DeviceInfo>"
        ),
        f"<DeviceInfo>&undefinedEntity;{SECRET_MARKER}</DeviceInfo>",
    ],
)
def test_device_info_rejects_invalid_or_dtd_xml_without_leaks(
    panel, requests_mock, caplog, bad_body
):
    caplog.set_level(logging.DEBUG)
    url = f"http://{panel.host}{consts.Endpoints.SystemDeviceInfo}"
    requests_mock.get(url, text=bad_body, status_code=200, complete_qs=True)

    with pytest.raises(errors.IncorrectResponseContentError) as caught:
        panel.device_info()

    assert caught.value.__cause__ is None
    assert SECRET_MARKER not in str(caught.value)
    assert SECRET_MARKER not in caplog.text
    assert requests_mock.call_count == 1


def test_device_info_rejects_oversized_payload_without_leaks(panel, requests_mock, monkeypatch):
    monkeypatch.setattr(panel_reads, "_MAX_DEVICE_INFO_BYTES", 64)
    url = f"http://{panel.host}{consts.Endpoints.SystemDeviceInfo}"
    xml_body = f"<DeviceInfo><note>{SECRET_MARKER}{'-' * 64}</note></DeviceInfo>"
    assert len(xml_body) > 64
    requests_mock.get(url, text=xml_body, status_code=200, complete_qs=True)

    with pytest.raises(errors.IncorrectResponseContentError) as caught:
        panel.device_info()

    assert SECRET_MARKER not in str(caught.value)


@pytest.mark.parametrize("non_text", [None, b"<DeviceInfo/>", 123, "\ud800"])
def test_device_info_rejects_non_string_or_unencodable_text(panel, monkeypatch, non_text):
    monkeypatch.setattr(panel, "request_checked", lambda *args, **kwargs: SimpleNamespace(text=non_text))

    with pytest.raises(errors.IncorrectResponseContentError):
        panel.device_info()


@pytest.mark.parametrize("status_code", [401, 403, 500])
def test_device_info_propagates_http_errors_from_request_checked(panel, requests_mock, status_code):
    url = f"http://{panel.host}{consts.Endpoints.SystemDeviceInfo}"
    requests_mock.get(url, text="<ResponseStatus/>", status_code=status_code, complete_qs=True)

    if status_code == 401:
        requests_mock.get(f"http://{HOST}{consts.Endpoints.Session_Capabilities}example", status_code=401)
    with pytest.raises(errors.UnexpectedResponseCodeError):
        panel.device_info()
    assert requests_mock.call_count == (2 if status_code == 401 else 1)
    assert sum(r.url == url for r in requests_mock.request_history) == 1


@pytest.mark.parametrize(
    ("method_name", "endpoint_path", "payload"),
    [
        ("capabilities", "/ISAPI/SecurityCP/capabilities", {"SecurityCPCap": {}}),
        ("status_capabilities", "/ISAPI/SecurityCP/status/capabilities", {"HostStatusCap": {}}),
        ("configuration_capabilities", "/ISAPI/SecurityCP/Configuration/capabilities", {"HostConfigCap": {}}),
        (
            "zones_config",
            consts.Endpoints.ZonesConfig,
            {"List": [{"Zone": {"id": 1, "name": "Front Door", "unknownFlag": True}}]},
        ),
        (
            "outputs_config",
            consts.Endpoints.OutputConfig,
            {"List": [{"Output": {"id": 1, "name": "Relay 1", "extra": "keep"}}]},
        ),
        (
            "host_control_capabilities",
            consts.Endpoints.HostCapabilities,
            {"HostControlCap": {"isSptOneKeyAlarmCtrl": True, "isSptSirenCtrl": False}},
        ),
        (
            "ac_power_status",
            consts.Endpoints.ACPowerStatus,
            {"ACPowerStatus": {"connect": "normal", "extraField": 1}},
        ),
        (
            "batteries_status",
            consts.Endpoints.BatteriesStatus,
            {"BatteryList": [{"Battery": {"id": 1, "status": "normal", "percent": 100}}]},
        ),
    ],
)
def test_get_json_read_wrappers_use_base_json_request(
    panel, requests_mock, method_name, endpoint_path, payload
):
    base_url = f"http://{panel.host}{endpoint_path}"
    full_url = f"{base_url}?format=json"
    requests_mock.get(full_url, json=payload, status_code=200, complete_qs=True)

    result = getattr(panel, method_name)()

    assert result == payload
    assert requests_mock.call_count == 1
    sent = requests_mock.last_request
    assert sent.method == "GET"
    assert sent.url == full_url
    assert not sent.body
    assert panel.json_calls == [{"url": base_url, "method": consts.Method.GET, "data": None}]


@pytest.mark.parametrize(
    ("method_name", "endpoint_path"),
    [
        ("zones_config", consts.Endpoints.ZonesConfig),
        ("outputs_config", consts.Endpoints.OutputConfig),
        ("host_control_capabilities", consts.Endpoints.HostCapabilities),
        ("ac_power_status", consts.Endpoints.ACPowerStatus),
        ("batteries_status", consts.Endpoints.BatteriesStatus),
    ],
)
def test_get_json_read_wrappers_propagate_http_and_json_errors(
    panel, requests_mock, method_name, endpoint_path
):
    full_url = f"http://{panel.host}{endpoint_path}?format=json"
    requests_mock.get(full_url, text="error", status_code=503, complete_qs=True)

    with pytest.raises(errors.UnexpectedResponseCodeError):
        getattr(panel, method_name)()

    requests_mock.get(full_url, text="not-json", status_code=200, complete_qs=True)
    with pytest.raises(errors.IncorrectResponseContentError):
        getattr(panel, method_name)()


def test_output_status_posts_hacs_default_payload(panel, requests_mock):
    base_url = f"http://{panel.host}{consts.Endpoints.OutputStatus}"
    full_url = f"{base_url}?format=json"
    payload = {
        "OutputSearchResult": {
            "searchID": OUTPUT_STATUS_DEFAULT_SEARCH_ID,
            "responseStatusStrg": "OK",
            "numOfMatches": 1,
            "OutputList": [{"Output": {"id": 1, "status": "off"}}],
        }
    }
    requests_mock.post(full_url, json=payload, status_code=200, complete_qs=True)

    result = panel.output_status()

    assert result == payload
    assert requests_mock.call_count == 1
    sent = requests_mock.last_request
    assert sent.method == "POST"
    assert sent.url == full_url
    expected_body = {
        "OutputCond": {
            "searchID": "homeassistant",
            "searchResultPosition": 1,
            "maxResults": 50,
            "moduleType": "localWired",
        }
    }
    assert sent.json() == expected_body
    assert panel.json_calls == [
        {"url": base_url, "method": consts.Method.POST, "data": expected_body}
    ]
    assert OUTPUT_STATUS_DEFAULT_POSITION == 1
    assert OUTPUT_STATUS_DEFAULT_MAX_RESULTS == 50
    assert OUTPUT_STATUS_DEFAULT_MODULE_TYPE == "localWired"


@pytest.mark.parametrize(
    "kwargs",
    [
        {
            "search_result_position": 0,
            "max_results": 1,
            "search_id": "11111111-1111-4111-8111-111111111111",
            "module_type": "wireless",
        },
        {
            "search_result_position": OUTPUT_STATUS_MAX_POSITION,
            "max_results": OUTPUT_STATUS_MAX_RESULTS,
            "search_id": "panel.read:1",
            "module_type": "localTransmitter",
        },
    ],
)
def test_output_status_custom_bounded_pagination_single_request(panel, requests_mock, kwargs):
    full_url = f"http://{panel.host}{consts.Endpoints.OutputStatus}?format=json"
    response_payload = {
        "OutputSearchResult": {
            "responseStatusStrg": "MORE",
            "OutputList": [{"Output": {"id": 2, "status": "on"}}],
        }
    }
    requests_mock.post(full_url, json=response_payload, status_code=200, complete_qs=True)

    result = panel.output_status(**kwargs)

    assert result == response_payload
    # Read-only single page: must never poll or auto-fetch subsequent pages.
    assert requests_mock.call_count == 1
    assert requests_mock.last_request.json() == {
        "OutputCond": {
            "searchID": kwargs["search_id"],
            "searchResultPosition": kwargs["search_result_position"],
            "maxResults": kwargs["max_results"],
            "moduleType": kwargs["module_type"],
        }
    }


@pytest.mark.parametrize(
    ("kwargs", "exc_type"),
    [
        ({"search_result_position": -1}, ValueError),
        ({"search_result_position": OUTPUT_STATUS_MAX_POSITION + 1}, ValueError),
        ({"search_result_position": True}, TypeError),
        ({"search_result_position": False}, TypeError),
        ({"search_result_position": "1"}, TypeError),
        ({"search_result_position": 1.5}, TypeError),
        ({"search_result_position": None}, TypeError),
        ({"max_results": 0}, ValueError),
        ({"max_results": -10}, ValueError),
        ({"max_results": OUTPUT_STATUS_MAX_RESULTS + 1}, ValueError),
        ({"max_results": True}, TypeError),
        ({"max_results": False}, TypeError),
        ({"max_results": "50"}, TypeError),
        ({"max_results": 10.0}, TypeError),
        ({"max_results": None}, TypeError),
        ({"search_id": ""}, ValueError),
        ({"search_id": "   "}, ValueError),
        ({"search_id": f"bad {SECRET_MARKER}"}, ValueError),
        ({"search_id": f"{SECRET_MARKER}\n"}, ValueError),
        ({"search_id": "a" * 65}, ValueError),
        ({"search_id": 123}, TypeError),
        ({"search_id": None}, TypeError),
        ({"module_type": ""}, ValueError),
        ({"module_type": "   "}, ValueError),
        ({"module_type": "-invalid"}, ValueError),
        ({"module_type": f"bad {SECRET_MARKER}"}, ValueError),
        ({"module_type": f"{SECRET_MARKER}/evil"}, ValueError),
        ({"module_type": "a" * 65}, ValueError),
        ({"module_type": 123}, TypeError),
        ({"module_type": None}, TypeError),
    ],
)
def test_output_status_rejects_bad_inputs_before_request_without_leaks(
    panel, requests_mock, kwargs, exc_type
):
    with pytest.raises(exc_type) as caught:
        panel.output_status(**kwargs)

    assert requests_mock.call_count == 0
    assert panel.json_calls == []
    assert SECRET_MARKER not in str(caught.value)


def test_output_status_propagates_http_and_json_errors(panel, requests_mock):
    full_url = f"http://{panel.host}{consts.Endpoints.OutputStatus}?format=json"
    requests_mock.post(full_url, text="denied", status_code=403, complete_qs=True)

    with pytest.raises(errors.UnexpectedResponseCodeError):
        panel.output_status()

    requests_mock.post(full_url, text="{bad json", status_code=200, complete_qs=True)
    with pytest.raises(errors.IncorrectResponseContentError):
        panel.output_status()
