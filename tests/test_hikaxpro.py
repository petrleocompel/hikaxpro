import pytest
import requests_mock
from src import hikaxpro
from src.models import SessionLoginCap
from src.helpers import xmlBuilder
from src import consts

@pytest.fixture(scope="session")
def theaxpro():
    theaxpro = hikaxpro.HikAxPro("192.168.72.136", "blabla@blabla.com", "blabla")
    return theaxpro

@requests_mock.Mocker(kw='mock')
def test_getSessionParams(theaxpro, **kwargs):        
    url = f"http://{theaxpro.host}{consts.Endpoints.Session_Capabilities}{theaxpro.username}"
    responseText = """<SessionLoginCap version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
                            <sessionID>116c191b1981ca41fd110a4140e63c522c0d168a460fed22bc0b4ca84e18fe0e</sessionID>
                            <challenge>f0a902b12718652487db2b0cd9e83c4a</challenge><iterations>100</iterations>
                            <isSupportRTSPWithSession>true</isSupportRTSPWithSession>
                            <isIrreversible>true</isIrreversible>
                            <sessionIDVersion>2.1</sessionIDVersion>
                            <salt>22CF57B6ADE75214A4C87042B3272630C55EF5D782AB3BE4C9EC4DA1CD95AF3B</salt>
                            <salt2>7BEB8CA39D05B89CABC4003FDCBA5AE73556CB8008BCEE3CBCA48CABC3AC201B</salt2>
                        </SessionLoginCap>"""    

    kwargs["mock"].get(url, text=responseText, status_code=200)

    sessionCap = theaxpro.get_session_params()
    assert sessionCap is not None

def test_parseSessionResponse(theaxpro):
    sessionXml = """<SessionLoginCap version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
                        <sessionID>2109bea576cb68f1c2fc7de994efae250de4e2d75c0856762e97429f1f8bce17</sessionID>
                        <challenge>ab1c5d159387de8388b097709e8fecf9</challenge>
                        <iterations>100</iterations>
                        <isSupportRTSPWithSession>true</isSupportRTSPWithSession>
                        <isIrreversible>true</isIrreversible>
                        <sessionIDVersion>2.1</sessionIDVersion>
                        <salt>22CF57B6ADE75214A4C87042B3272630C55EF5D782AB3BE4C9EC4DA1CD95AF3B</salt>
                        <salt2>7BEB8CA39D05B89CABC4003FDCBA5AE73556CB8008BCEE3CBCA48CABC3AC201B</salt2>
                    </SessionLoginCap>"""
    
    axProSession = theaxpro.parse_session_response(sessionXml)
    
    assert len(axProSession.session_id) > 0
    assert len(axProSession.challenge) > 0
    assert len(axProSession.salt) > 0
    assert len(axProSession.salt2) > 0

def test_encodePassword_Irrevesible(theaxpro):
    sessionID = ''
    challange = '82360cd6ffd7beda4398cf67bfbd1ea9'
    iteration = 100
    salt = '22CF57B6ADE75214A4C87042B3272630C55EF5D782AB3BE4C9EC4DA1CD95AF3B'
    salt2 = '7BEB8CA39D05B89CABC4003FDCBA5AE73556CB8008BCEE3CBCA48CABC3AC201B'
    sessionCap = SessionLoginCap.SessionLoginCap(sessionID, "2.1", challange, salt, salt2, True, iteration)

    encodedPassword = theaxpro.encode_password(sessionCap)

    # hashlib.sha256 of username+salt+password, then username+salt2+that,
    # then that+challenge, then 98 more rounds (range 2..iterations).
    assert encodedPassword == "8066da460542906bf6b4d0db45226ca1cfd786683f0c37499dac8948fd69fcf6"


def test_encodePassword_Irrevesible_olderVersion():
    theaxpro = hikaxpro.HikAxPro("192.168.72.136", "dalferin", "test123456")
    sessionID = "2c9ac7c6d7002d6bc1359c59c7968fd6683569cf47ad149826cf1e5c84cbb7"
    challange = "9524eedd2912a46ef2c0fcfa27e412c1"
    iteration = 100
    salt = "bef6d541c1ac37f74d90b9d3dc642ab6ea54b17d653b10f24464867b6dbeacb5"
    salt2 = None
    # Version "2" selects the irreversible encoder that ignores salt2.
    sessionCap = SessionLoginCap.SessionLoginCap(sessionID, "2", challange, salt, salt2, True, iteration)

    encodedPassword = theaxpro.encode_password(sessionCap)

    # hashlib.sha256 of username+salt+password, then that+challenge,
    # then 98 more rounds (range 2..iterations). salt2 is unused.
    assert encodedPassword == "86c59b2a28aafd52fccbd0a46f06200e50467cec0758eb32a8c5d5cce5b55abc"

def test_encodePassword_Not_Irreversible(theaxpro):
    sessionID = ''
    challange = '82360cd6ffd7beda4398cf67bfbd1ea9'
    iteration = 100
    salt = '22CF57B6ADE75214A4C87042B3272630C55EF5D782AB3BE4C9EC4DA1CD95AF3B'
    salt2 = '7BEB8CA39D05B89CABC4003FDCBA5AE73556CB8008BCEE3CBCA48CABC3AC201B'
    sessionCap = SessionLoginCap.SessionLoginCap(sessionID, "2", challange, salt, salt2, False, iteration)

    encodedPassword = theaxpro.encode_password(sessionCap)
    # hashlib.sha256(password) concatenated with the challenge, then hashed
    # iterations-1 times.
    assert encodedPassword == "79b8c7b38fcd5fee3921a87867228c2621a96fb6dba1ef627bd6ceca83c60684"

@requests_mock.Mocker(kw='mock')
def test_connect_successfull(theaxpro, **kwargs):  
    url = f"http://{theaxpro.host}{consts.Endpoints.Session_Capabilities}{theaxpro.username}"
    responseText = """<SessionLoginCap version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
                            <sessionID>116c191b1981ca41fd110a4140e63c522c0d168a460fed22bc0b4ca84e18fe0e</sessionID>
                            <challenge>f0a902b12718652487db2b0cd9e83c4a</challenge><iterations>100</iterations>
                            <isSupportRTSPWithSession>true</isSupportRTSPWithSession>
                            <isIrreversible>true</isIrreversible>
                            <sessionIDVersion>2.1</sessionIDVersion>
                            <salt>22CF57B6ADE75214A4C87042B3272630C55EF5D782AB3BE4C9EC4DA1CD95AF3B</salt>
                            <salt2>7BEB8CA39D05B89CABC4003FDCBA5AE73556CB8008BCEE3CBCA48CABC3AC201B</salt2>
                        </SessionLoginCap>"""    

    kwargs["mock"].get(url, text=responseText, status_code=200)
    sessionLoginUrl = f"http://{theaxpro.host}{consts.Endpoints.Session_Login}" 
    kwargs["mock"].post(sessionLoginUrl, headers={"Set-Cookie": "WebSession=abc123; Path=/; HttpOnly"}, status_code=200)
    loginResult = theaxpro.connect()
    assert loginResult is True
    assert theaxpro._cookie == "WebSession=abc123"


@requests_mock.Mocker(kw='mock')
def test_connect_returns_false_when_session_capabilities_fail(theaxpro, **kwargs):
    url = f"http://{theaxpro.host}{consts.Endpoints.Session_Capabilities}{theaxpro.username}"
    kwargs["mock"].get(url, status_code=401)

    assert theaxpro.connect() is False
    assert theaxpro._cookie is None


@requests_mock.Mocker(kw='mock')
def test_make_request_does_not_recurse_when_reauth_fails(theaxpro, **kwargs):
    theaxpro._cookie = "WebSession=expired"
    endpoint = f"http://{theaxpro.host}{consts.Endpoints.InterfaceInfo}"
    caps_url = f"http://{theaxpro.host}{consts.Endpoints.Session_Capabilities}{theaxpro.username}"

    kwargs["mock"].get(endpoint, status_code=401)
    kwargs["mock"].get(caps_url, status_code=401)

    response = theaxpro.make_request(endpoint, consts.Method.GET)

    assert response.status_code == 401
    assert kwargs["mock"].call_count == 2


@requests_mock.Mocker(kw='mock')
def test_make_request_retries_once_after_successful_reauth(theaxpro, **kwargs):
    theaxpro._cookie = "WebSession=expired"
    endpoint = f"http://{theaxpro.host}{consts.Endpoints.InterfaceInfo}"
    caps_url = f"http://{theaxpro.host}{consts.Endpoints.Session_Capabilities}{theaxpro.username}"
    session_login_url = f"http://{theaxpro.host}{consts.Endpoints.Session_Login}"
    response_text = """<SessionLoginCap version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
                            <sessionID>116c191b1981ca41fd110a4140e63c522c0d168a460fed22bc0b4ca84e18fe0e</sessionID>
                            <challenge>f0a902b12718652487db2b0cd9e83c4a</challenge><iterations>100</iterations>
                            <isSupportRTSPWithSession>true</isSupportRTSPWithSession>
                            <isIrreversible>true</isIrreversible>
                            <sessionIDVersion>2.1</sessionIDVersion>
                            <salt>22CF57B6ADE75214A4C87042B3272630C55EF5D782AB3BE4C9EC4DA1CD95AF3B</salt>
                            <salt2>7BEB8CA39D05B89CABC4003FDCBA5AE73556CB8008BCEE3CBCA48CABC3AC201B</salt2>
                        </SessionLoginCap>"""

    kwargs["mock"].get(endpoint, [{"status_code": 401}, {"status_code": 200, "text": "<NetworkInterface></NetworkInterface>"}])
    kwargs["mock"].get(caps_url, text=response_text, status_code=200)
    kwargs["mock"].post(session_login_url, headers={"Set-Cookie": "WebSession=fresh"}, status_code=200)

    response = theaxpro.make_request(endpoint, consts.Method.GET)

    assert response.status_code == 200
    assert theaxpro._cookie == "WebSession=fresh"


def test_buildUrl_json(theaxpro):    
    url = theaxpro.build_url("http://blabla.com", True)
    assert url == "http://blabla.com?format=json"

def test_buildUrl_not_json(theaxpro):    
    url = theaxpro.build_url("http://blabla.com", False)
    assert url == "http://blabla.com"

def _assert_control_put(mock, url, invoke):
    payload = {"statusCode": 1, "statusString": "OK"}
    mock.put(url, json=payload, status_code=200, complete_qs=True)
    assert invoke() == payload
    assert mock.call_count == 1
    sent = mock.last_request
    assert sent.method == "PUT"
    assert sent.url == url
    assert not sent.body


@requests_mock.Mocker(kw='mock')
def test_arm_home(theaxpro, **kwargs):
    url = f"http://{theaxpro.host}/ISAPI/SecurityCP/control/arm/0xffffffff?ways=stay&format=json"
    _assert_control_put(kwargs["mock"], url, theaxpro.arm_home)

@pytest.mark.skip(reason="Integration test. Requires actual credentials.")
def test_arm_home_integration(theaxpro):
    url = url = f"http://{theaxpro.host}{consts.Endpoints.Alarm_ArmHome}"
    result = theaxpro.arm_home()
    assert result is True

@requests_mock.Mocker(kw='mock')
def test_arm_away(theaxpro, **kwargs):
    url = f"http://{theaxpro.host}/ISAPI/SecurityCP/control/arm/0xffffffff?ways=away&format=json"
    _assert_control_put(kwargs["mock"], url, theaxpro.arm_away)

@pytest.mark.skip(reason="Integration test. Requires actual credentials.")
def test_arm_away_integration(theaxpro):
    url = f"http://{theaxpro.host}{consts.Endpoints.Alarm_ArmAway}"
    result = theaxpro.arm_away()
    assert result is True

@requests_mock.Mocker(kw='mock')
def test_disarm(theaxpro, **kwargs):
    url = f"http://{theaxpro.host}/ISAPI/SecurityCP/control/disarm/0xffffffff?format=json"
    _assert_control_put(kwargs["mock"], url, theaxpro.disarm)

@pytest.mark.skip(reason="Integration test. Requires actual credentials.")
def test_disarm_integration(theaxpro):
    url = f"http://{theaxpro.host}{consts.Endpoints.Alarm_Disarm}"
    result = theaxpro.disarm()
    assert result is True

@requests_mock.Mocker(kw='mock')
def test_subsystem_status(theaxpro, **kwargs):    
    url = f"http://{theaxpro.host}{consts.Endpoints.SubSystemStatus}"
    kwargs["mock"].get(url, json={"SubSysList":[]}, status_code=200)
    result = theaxpro.subsystem_status()
    assert ("SubSysList" in result) is True

@requests_mock.Mocker(kw='mock')
def test_peripherals_status_success(theaxpro, **kwargs):    
    url = f"http://{theaxpro.host}{consts.Endpoints.PeripheralsStatus}"    
    kwargs["mock"].get(url, json={ 'ExDevStatus': 'x'}, status_code=200)
    result = theaxpro.peripherals_status()
    assert ("ExDevStatus" in result) is True

@requests_mock.Mocker(kw='mock')
def test_zone_status_success(theaxpro, **kwargs):    
    url = f"http://{theaxpro.host}{consts.Endpoints.ZoneStatus}"
    responseJson = '{"ZoneList": []}'
    kwargs["mock"].get(url, json=responseJson, status_code=200)
    result = theaxpro.zone_status()
    assert ("ZoneList" in result) is True

@requests_mock.Mocker(kw='mock')
def test_bypass_zone(theaxpro, **kwargs):
    url = f"http://{theaxpro.host}{consts.Endpoints.BypassZone}1"
    kwargs["mock"].put(url, status_code=200)
    result = theaxpro.bypass_zone(1)
    assert result is True

@requests_mock.Mocker(kw='mock')
def test_recover_bypass_zone(theaxpro, **kwargs):
    url = f"http://{theaxpro.host}{consts.Endpoints.RecoverBypassZone}1"
    kwargs["mock"].put(url, status_code=200)
    result = theaxpro.recover_bypass_zone(1)
    assert result is True

@pytest.mark.skip(reason="Integration test. Requires actual credentials.")
def test_get_interface_mac_address():
    axpro = hikaxpro.HikAxPro('192.168.72.226', 'blabla@bla.com', 'blabla')
    mac_address = axpro.get_interface_mac_address(1)

    assert mac_address == '2c:a5:9c:cd:20:0a'

@pytest.mark.skip(reason="Integration test. Requires actual credentials.")
def test_get_area_arm_status():
    axpro = hikaxpro.HikAxPro('192.168.72.226', 'blabla@bla.com', 'blabla')
    status = axpro.get_area_arm_status(1)

    assert status == 'disarmed'