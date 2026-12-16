"""Exercise V3 through requests' mock adapter, with no real credentials."""

import logging
from xml.etree import ElementTree

import pytest
import requests

from hikaxpro import HikAxPro, consts, errors


HOST = "panel.invalid"
BASE = "http://" + HOST
CAP = BASE + consts.Endpoints.Session_Capabilities + "private-user"
LOGIN = BASE + consts.Endpoints.Session_Login
STATUS = BASE + consts.Endpoints.HostStatus + "?format=json"
CAP_XML = """<SessionLoginCap xmlns="http://www.hikvision.com/ver20/XMLSchema">
<sessionID>private-id</sessionID><challenge>private-challenge</challenge>
<sessionIDVersion>2</sessionIDVersion><iterations>2</iterations></SessionLoginCap>"""
COOKIE = "WebSession=private-cookie"


@pytest.fixture
def client():
    return HikAxPro(HOST, "private-user", "private-password", 0, timeout=4.5)


def assert_private(error, caplog):
    assert error.__context__ is error.__cause__ is None
    assert "private-" not in (str(error) + repr(error) + repr(vars(error)) + caplog.text)


@pytest.mark.parametrize("timeout", [0, -1, True, None, "20", float("inf"), float("nan")])
def test_timeout_must_be_finite_positive(timeout):
    with pytest.raises(ValueError):
        HikAxPro(HOST, "", "", timeout=timeout)


@pytest.mark.parametrize("cause,expected", [
    (requests.ConnectTimeout, errors.RequestTimeout),
    (requests.ReadTimeout, errors.RequestTimeout),
    (requests.ConnectionError, errors.Unreachable),
    (requests.exceptions.SSLError, errors.Unreachable),
])
@pytest.mark.parametrize("phase", ["capabilities", "login", "read"])
def test_transport_errors(client, requests_mock, caplog, cause, expected, phase):
    caplog.set_level(logging.DEBUG, logger="hikaxpro")
    client._cookie = COOKIE
    if phase == "login":
        requests_mock.get(CAP, text=CAP_XML)
        requests_mock.post(LOGIN, exc=cause("private-error"))
    else:
        requests_mock.get(CAP if phase == "capabilities" else STATUS, exc=cause("private-error"))
    with pytest.raises(expected) as caught:
        (client.host_status if phase == "read" else client.connect_or_raise)()
    assert_private(caught.value, caplog)
    assert requests_mock.call_count == (2 if phase == "login" else 1)
    assert all(r.timeout == 4.5 for r in requests_mock.request_history)
    assert client.is_logged_in() == (phase == "read")


@pytest.mark.parametrize("response", [
    "<broken", "<SessionLoginCap/>", "<!DOCTYPE SessionLoginCap>" + CAP_XML, CAP_XML.replace(">2</iterations>", ">nan</iterations>"),
    CAP_XML.replace("</SessionLoginCap>", "<isIrreversible>true</isIrreversible></SessionLoginCap>"),
    '<?xml version="1.0" encoding="private-encoding"?><bad/>',
])
def test_malformed_capabilities_stop_before_login(client, requests_mock, response, caplog):
    requests_mock.get(CAP, text=response)
    with pytest.raises(errors.IncorrectResponseContentError) as caught:
        client.connect_or_raise()
    assert_private(caught.value, caplog)
    assert requests_mock.call_count == 1


@pytest.mark.parametrize("header,body", [
    ("WebSession=; Path=/", ""), ("", "<SessionLogin/>"), ("", "private-bad"),
    ("Other=private-cookie", ""), ("", "<Response><sessionID>bad\nvalue</sessionID></Response>"),
])
def test_missing_or_unusable_cookie(client, requests_mock, header, body, caplog):
    requests_mock.get(CAP, text=CAP_XML)
    requests_mock.post(LOGIN, headers={"Set-Cookie": header}, text=body)
    with pytest.raises(errors.IncorrectResponseContentError) as caught:
        client.connect_or_raise()
    assert_private(caught.value, caplog)
    assert not client.is_logged_in()


def test_session_id_login_and_logout(client, requests_mock):
    client.username = "user&<>"
    requests_mock.get(BASE + consts.Endpoints.Session_Capabilities + "user%26%3C%3E", text=CAP_XML)
    requests_mock.post(LOGIN, text="<SessionLogin><sessionID>private-cookie</sessionID></SessionLogin>")
    assert client.connect_or_raise() is True
    assert ElementTree.fromstring(requests_mock.last_request.body).findtext("userName") == client.username
    assert client.is_logged_in()
    requests_mock.put(BASE + consts.Endpoints.Session_Logout + "?format=json", status_code=200)
    assert client.logout()
    assert requests_mock.last_request.headers["Cookie"] == COOKIE
    assert not client.is_logged_in()


def test_logout_never_reauthenticates(client, requests_mock):
    client._cookie = COOKIE
    requests_mock.put(BASE + consts.Endpoints.Session_Logout + "?format=json", status_code=401)
    with pytest.raises(errors.SessionExpired):
        client.logout()
    assert requests_mock.call_count == 1
    assert not client.is_logged_in()


def test_refusal_prevents_automatic_login_until_explicit_success(client, requests_mock, caplog):
    client._cookie = COOKIE
    requests_mock.get(STATUS, status_code=401)
    requests_mock.get(CAP, text=CAP_XML)
    requests_mock.post(LOGIN, [
        {"status_code": 401, "text": "private-refusal"},
        {"status_code": 200, "headers": {"Set-Cookie": COOKIE}},
    ])
    with pytest.raises(errors.BadCredentials) as caught:
        client.host_status()
    assert_private(caught.value, caplog)
    assert not client.is_logged_in()
    with pytest.raises(errors.BadCredentials) as again:
        client.host_status()
    assert again.value is not caught.value
    with pytest.raises(errors.BadCredentials):
        client.make_request(STATUS, "GET")
    assert [r.method for r in requests_mock.request_history] == ["GET", "GET", "POST"]
    assert client.connect_or_raise()
    assert client.is_logged_in()


def test_locked_response_even_with_cookie(client, requests_mock):
    requests_mock.get(CAP, text=CAP_XML)
    requests_mock.post(LOGIN, headers={"Set-Cookie": COOKIE},
                       json={"statusCode": 4, "subStatusCode": "userLocked", "unlockTime": 12})
    with pytest.raises(errors.LockedOut):
        client.connect_or_raise()
    assert not client.is_logged_in()
    with pytest.raises(errors.LockedOut) as caught:
        client.host_status()
    assert caught.value.retry_after == 12
    assert requests_mock.call_count == 2


def test_reauth_once_preserves_body_headers_and_installer_level(client, requests_mock):
    client._cookie = "WebSession=old"
    requests_mock.get(CAP, text=CAP_XML)
    requests_mock.post(LOGIN, headers={"Set-Cookie": COOKIE})
    requests_mock.post(STATUS, status_code=401)
    with pytest.raises(errors.SessionExpired):
        client.request_checked(STATUS, "POST", b"<query/>", extra_headers={
            "Content-Type": "application/xml", "cookie": "bad",
        })
    first, cap, login, second = requests_mock.request_history
    assert first.body == second.body == b"<query/>"
    assert first.headers["Cookie"] == "WebSession=old"
    assert second.headers["Cookie"] == COOKIE
    assert first.headers["Content-Type"] == second.headers["Content-Type"] == "application/xml"
    assert first.headers["X-Userlevel"] == second.headers["X-Userlevel"] == cap.headers["X-Userlevel"] == "0"
    assert not client.is_logged_in()


@pytest.mark.parametrize("status", [302, 403, 404, 503])
def test_no_redirect_or_retry_raw_and_checked(client, requests_mock, caplog, status):
    requests_mock.get(STATUS, status_code=status, text="private-body",
                      headers={"Location": "http://other.invalid/private-location"})
    assert client.make_request(STATUS, "GET").status_code == status
    with pytest.raises(errors.UnexpectedResponseCodeError) as caught:
        client.host_status()
    assert caught.value.status_code == status
    assert_private(caught.value, caplog)
    assert requests_mock.call_count == 2


@pytest.mark.parametrize("payload", ["private-bad", "[]", "false", "null"])
def test_malformed_json(client, requests_mock, caplog, payload):
    requests_mock.get(STATUS, text=payload)
    with pytest.raises(errors.IncorrectResponseContentError) as caught:
        client.host_status()
    assert_private(caught.value, caplog)


def test_typed_rejection_inside_success(client, requests_mock):
    requests_mock.get(STATUS, json={"statusCode": 4, "subStatusCode": "lowPrivilege"})
    with pytest.raises(errors.Forbidden):
        client.host_status()
    assert requests_mock.call_count == 1


def test_invalid_area_and_interface(client, requests_mock):
    requests_mock.get(BASE + consts.Endpoints.InterfaceInfo, text="<unexpected/>")
    requests_mock.post(BASE + consts.Endpoints.AreaArmStatus, json={"ArmStatusList": []})
    with pytest.raises(errors.IncorrectResponseContentError):
        client.get_interface_mac_address(1)
    with pytest.raises(errors.IncorrectResponseContentError):
        client.get_area_arm_status(0)


def test_no_session_cookie_sent_elsewhere(client, requests_mock):
    client._cookie = COOKIE
    with pytest.raises(ValueError):
        client.request_checked(BASE + ".other.invalid/test", "GET")
    assert not requests_mock.called


def test_expired_session_in_2xx_never_replays_write(client, requests_mock):
    requests_mock.put(STATUS, json={"statusCode": 4, "subStatusCode": "sessionExpired"})
    with pytest.raises(errors.SessionExpired):
        client.request_checked(STATUS, "PUT")
    assert requests_mock.call_count == 1


def test_bad_credentials_on_ordinary_read_block_client_locally(client, requests_mock):
    client._cookie = COOKIE
    requests_mock.get(STATUS, status_code=401, json={
        "statusCode": 4, "subStatusCode": "badCredentials", "retryTimes": 0,
    })
    for _ in range(2):
        with pytest.raises(errors.BadCredentials) as caught:
            client.host_status()
        assert caught.value.retries_left == 0
    assert requests_mock.call_count == 1
    assert not client.is_logged_in()
