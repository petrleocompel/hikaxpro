import http
import json
import logging

import pytest

from errors import errors


SECRET = "super-secret-password-and-operator-token-999"
SENSITIVE_IP = "203.0.113.42"
ISAPI_NS = "http://www.hikvision.com/ver20/XMLSchema"
ALT_NS = "http://www.isapi.org/ver20/XMLSchema"


def _assert_no_secret_leak(exc: BaseException, caplog=None) -> None:
    parts = [str(exc), repr(exc), repr(exc.args), repr(getattr(exc, "__dict__", {}))]
    if caplog is not None:
        parts.append(caplog.text)
    combined = "\n".join(parts)
    assert SECRET not in combined
    assert SENSITIVE_IP not in combined
    assert exc.__cause__ is None
    assert exc.__context__ is None


def test_exception_hierarchy():
    assert issubclass(errors.HikAxProError, Exception)
    assert issubclass(errors.Unreachable, errors.HikAxProError)
    assert issubclass(errors.RequestTimeout, errors.Unreachable)
    assert issubclass(errors.IncorrectResponseContentError, errors.HikAxProError)
    assert issubclass(errors.LogSearchError, errors.HikAxProError)
    assert issubclass(errors.UnexpectedResponseCodeError, errors.HikAxProError)
    assert issubclass(errors.AuthenticationError, errors.UnexpectedResponseCodeError)
    assert issubclass(errors.BadCredentials, errors.AuthenticationError)
    assert issubclass(errors.LockedOut, errors.AuthenticationError)
    assert issubclass(errors.SessionExpired, errors.AuthenticationError)
    assert issubclass(errors.Forbidden, errors.UnexpectedResponseCodeError)
    assert issubclass(errors.Unsupported, errors.UnexpectedResponseCodeError)
    assert issubclass(errors.DeviceRejected, errors.UnexpectedResponseCodeError)


def test_simple_constructors_and_compatibility():
    assert isinstance(errors.Unreachable(), errors.HikAxProError)
    assert isinstance(errors.RequestTimeout(), errors.Unreachable)

    content_err = errors.IncorrectResponseContentError()
    assert str(content_err) == "Response content is not in expected form."

    log_err = errors.LogSearchError("log search failed (HTTP 403)")
    assert str(log_err) == "log search failed (HTTP 403)"
    assert isinstance(log_err, errors.HikAxProError)

    session_err = errors.SessionExpired(401)
    assert session_err.status_code == 401
    assert session_err.response_code == 401
    assert type(session_err.status_code) is int
    assert type(session_err.response_code) is int

    # IntEnum (HTTPStatus) normalizes to plain int.
    http_enum_err = errors.Forbidden(http.HTTPStatus.FORBIDDEN)
    assert http_enum_err.status_code == 403
    assert http_enum_err.response_code == 403
    assert type(http_enum_err.status_code) is int
    assert type(http_enum_err.response_code) is int

    bad_creds = errors.BadCredentials(401, retries_left=3)
    assert bad_creds.status_code == 401
    assert bad_creds.response_code == 401
    assert bad_creds.retries_left == 3
    assert "3 retries left" in str(bad_creds)

    bad_creds_one = errors.BadCredentials(401, retries_left=1)
    assert bad_creds_one.retries_left == 1
    assert "1 retry left" in str(bad_creds_one)

    bad_creds_zero = errors.BadCredentials(401, retries_left=0)
    assert bad_creds_zero.retries_left == 0

    locked = errors.LockedOut(401, retry_after=1800)
    assert locked.status_code == 401
    assert locked.response_code == 401
    assert locked.retry_after == 1800
    assert "1800s" in str(locked)

    assert errors.Unsupported(404).status_code == 404
    assert errors.DeviceRejected(500).status_code == 500
    assert errors.UnexpectedResponseCodeError(502).status_code == 502


@pytest.mark.parametrize(
    "cls,code",
    [
        (errors.UnexpectedResponseCodeError, 500),
        (errors.AuthenticationError, 401),
        (errors.BadCredentials, 401),
        (errors.LockedOut, 401),
        (errors.SessionExpired, 401),
        (errors.Forbidden, 403),
        (errors.Unsupported, 404),
        (errors.DeviceRejected, 400),
    ],
)
def test_unexpected_response_code_sanitizes_response_text(cls, code, caplog):
    caplog.set_level(logging.DEBUG)
    err = cls(code, f"raw body {SECRET} from {SENSITIVE_IP}")
    assert err.status_code == code
    assert err.response_code == code
    assert str(code) in str(err)
    assert not hasattr(err, "response_text")
    _assert_no_secret_leak(err, caplog)
    assert caplog.records == []


def test_constructor_validation_rejects_invalid_types_and_negatives():
    with pytest.raises(TypeError):
        errors.UnexpectedResponseCodeError(True)
    with pytest.raises(TypeError):
        errors.UnexpectedResponseCodeError("401")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        errors.BadCredentials(401, retries_left=True)
    with pytest.raises(ValueError):
        errors.BadCredentials(401, retries_left=-1)
    with pytest.raises(TypeError):
        errors.LockedOut(401, retry_after=False)
    with pytest.raises(ValueError):
        errors.LockedOut(401, retry_after=-5)
    with pytest.raises(TypeError):
        errors.classify_response(True, b"")
    with pytest.raises(TypeError):
        errors.classify_response(200, "not-bytes")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "status_code,body,login",
    [
        (200, b"", False),
        (200, b"", True),
        (204, b"", False),
        (200, b'{"statusCode": 1, "statusString": "OK", "subStatusCode": "ok"}', False),
        (200, b'{"statusCode": "1", "statusString": "OK"}', False),
        (200, b'{"ResponseStatus": {"statusCode": 1, "statusString": "OK", "subStatusCode": "ok"}}', False),
        (
            200,
            f'<ResponseStatus xmlns="{ISAPI_NS}"><statusCode>1</statusCode><statusString>OK</statusString></ResponseStatus>'.encode(),
            False,
        ),
        (
            200,
            f"""<SessionLogin version="2.0" xmlns="{ISAPI_NS}">
                <statusValue>200</statusValue>
                <statusString>OK</statusString>
                <sessionID>{SECRET}</sessionID>
                <lockStatus>unlock</lockStatus>
                <unlockTime>0</unlockTime>
                <retryLoginTime>7</retryLoginTime>
            </SessionLogin>""".encode(),
            True,
        ),
        (
            200,
            f"""<SessionLoginCap version="2.0" xmlns="{ISAPI_NS}">
                <sessionID>116c191b</sessionID>
                <challenge>f0a902b1</challenge>
                <iterations>100</iterations>
                <isIrreversible>true</isIrreversible>
                <sessionIDVersion>2.1</sessionIDVersion>
                <salt>22CF</salt>
                <salt2>7BEB</salt2>
            </SessionLoginCap>""".encode(),
            True,
        ),
        (200, b'{"SubSysList": [{"SubSys": {"id": 1, "arming": "disarm"}}]}', False),
        # Nested inventory containing error-like keys or strings must NOT trigger errors.
        (
            200,
            json.dumps(
                {
                    "ZoneList": [
                        {
                            "Zone": {
                                "id": 1,
                                "name": "userLocked lowPrivilege notSupport",
                                "statusCode": 4,
                                "subStatusCode": "userLocked",
                                "lockStatus": "lock",
                                "unlockTime": 1800,
                            }
                        }
                    ]
                }
            ).encode(),
            False,
        ),
        (
            200,
            f"""<CMSearchResult xmlns="{ALT_NS}">
                <responseStatus>true</responseStatus>
                <responseStatusStrg>OK</responseStatusStrg>
                <matchList>
                    <searchMatchItem>
                        <logDescriptor>
                            <additionInformation>userLocked lowPrivilege notSupport</additionInformation>
                            <lockStatus>lock</lockStatus>
                            <statusCode>4</statusCode>
                        </logDescriptor>
                    </searchMatchItem>
                </matchList>
            </CMSearchResult>""".encode(),
            False,
        ),
        # Top-level statusCode without explicit subStatusCode or statusString is preserved.
        (200, b'{"statusCode": 4, "ZoneList": []}', False),
        (200, b'{"statusCode": 4, "statusString": "   "}', False),
        # Arbitrary top-level object with door lockStatus on ordinary 2xx request is preserved.
        (200, b'{"id": 1, "name": "Front Door", "lockStatus": "locked"}', False),
        # Arbitrary plain text on 2xx is never matched.
        (200, b"userLocked ipLocked lowPrivilege notSupport badUserNameOrPassword", False),
        # Valid JSON array on 2xx is preserved.
        (200, b'[{"statusCode": 4, "subStatusCode": "userLocked"}]', False),
    ],
)
def test_preserves_ordinary_2xx_and_success_envelopes(status_code, body, login, caplog):
    caplog.set_level(logging.DEBUG)
    assert errors.classify_response(status_code, body, login=login) is None
    assert caplog.records == []


@pytest.mark.parametrize(
    "status_code,body,login,expected_retry_after",
    [
        (
            401,
            f"""<ResponseStatus xmlns="{ISAPI_NS}">
                <statusCode>4</statusCode>
                <statusString>Invalid Operation</statusString>
                <subStatusCode>userLocked</subStatusCode>
                <unlockTime>1800</unlockTime>
                <requestURL>/secret/{SECRET}</requestURL>
            </ResponseStatus>""".encode(),
            False,
            1800,
        ),
        (
            401,
            f"""<ResponseStatus xmlns="{ALT_NS}">
                <statusCode>4</statusCode>
                <subStatusCode>ipLocked</subStatusCode>
                <resLockTime>900</resLockTime>
                <errorMsg>{SECRET}</errorMsg>
            </ResponseStatus>""".encode(),
            True,
            900,
        ),
        (
            401,
            f"""<SessionLogin xmlns="{ISAPI_NS}">
                <statusValue>401</statusValue>
                <statusString>Unauthorized</statusString>
                <retryLoginTime>0</retryLoginTime>
                <lockStatus>lock</lockStatus>
                <unlockTime>1200</unlockTime>
            </SessionLogin>""".encode(),
            True,
            1200,
        ),
        (
            200,
            f"""<userCheck xmlns="{ISAPI_NS}">
                <statusValue>401</statusValue>
                <statusString>Unauthorized</statusString>
                <lockStatus>locked</lockStatus>
                <resLockTime>600</resLockTime>
            </userCheck>""".encode(),
            True,
            600,
        ),
        (
            403,
            b'{"ResponseStatus": {"statusCode": 4, "subStatusCode": "userLocked", "unlockTime": 300}}',
            False,
            300,
        ),
        (
            200,
            b'{"statusCode": 4, "statusString": "Invalid Operation", "subStatusCode": "ipLocked", "resLockTime": "450"}',
            False,
            450,
        ),
        (
            401,
            b'{"SessionLogin": {"statusValue": 401, "lockStatus": "lock", "unlockTime": 0, "resLockTime": 750}}',
            True,
            750,
        ),
        (
            200,
            b'{"lockStatus": "lock", "unlockTime": 1800}',
            False,
            1800,
        ),
        (
            401,
            b'{"lockStatus": true, "remainLockTime": 120}',
            False,
            120,
        ),
        (
            200,
            b'{"lockStatus": "lock"}',
            True,
            None,
        ),
    ],
)
def test_lockout_mapped_ahead_of_401_and_403(status_code, body, login, expected_retry_after, caplog):
    caplog.set_level(logging.DEBUG)
    err = errors.classify_response(status_code, body, login=login)
    assert isinstance(err, errors.LockedOut)
    assert isinstance(err, errors.AuthenticationError)
    assert err.status_code == status_code
    assert err.response_code == status_code
    assert err.retry_after == expected_retry_after
    _assert_no_secret_leak(err, caplog)
    assert caplog.records == []


@pytest.mark.parametrize(
    "raw_value,expected",
    [
        ("0", 0),
        ("1800", 1800),
        ("86400", 86400),
        ("86401", None),
        ("999999999999", None),
        ("-1", None),
        ("+60", None),
        ("60s", None),
        ("\u0663\u0660", None),  # Arabic-Indic digits
        (SECRET, None),
    ],
)
def test_unlock_time_safe_bounded_int(raw_value, expected):
    body = f"<ResponseStatus><statusCode>4</statusCode><subStatusCode>userLocked</subStatusCode><unlockTime>{raw_value}</unlockTime></ResponseStatus>".encode()
    err = errors.classify_response(401, body, login=True)
    assert isinstance(err, errors.LockedOut)
    assert err.retry_after == expected
    _assert_no_secret_leak(err)


@pytest.mark.parametrize(
    "json_value,expected",
    [
        (0, 0),
        (5, 5),
        (100, 100),
        (101, None),
        (-1, None),
        (True, None),
        (False, None),
        (3.5, None),
        ("4", 4),
        ("4;secret", None),
        (SECRET, None),
    ],
)
def test_retry_login_time_safe_bounded_int(json_value, expected):
    body = json.dumps({"statusValue": 401, "retryLoginTime": json_value, "lockStatus": "unlock"}).encode()
    err = errors.classify_response(401, body, login=True)
    assert isinstance(err, errors.BadCredentials)
    assert err.retries_left == expected
    _assert_no_secret_leak(err)


def test_ordinary_401_session_expiry_is_not_bad_credentials():
    # Bare 401 outside login -> SessionExpired.
    err = errors.classify_response(401, b"")
    assert type(err) is errors.SessionExpired
    assert err.status_code == 401

    # Arbitrary non-ISAPI 401 text outside login -> SessionExpired (never matches raw text).
    err = errors.classify_response(401, b"userLocked badUserNameOrPassword Unauthorized")
    assert type(err) is errors.SessionExpired

    # Typical ISAPI 401 expired-session envelopes outside login -> SessionExpired.
    for sub in ("badAuthorization", "notLogin", "sessionExpired", "invalidSession", "invalidOperation"):
        body = json.dumps(
            {
                "statusCode": 4,
                "statusString": "Invalid Operation",
                "subStatusCode": sub,
                "errorMsg": SECRET,
            }
        ).encode()
        err = errors.classify_response(401, body, login=False)
        assert type(err) is errors.SessionExpired, f"unexpected {type(err)} for {sub}"
        _assert_no_secret_leak(err)


def test_login_401_and_explicit_bad_credentials():
    # Bare 401 during login -> BadCredentials.
    err = errors.classify_response(401, b"", login=True)
    assert type(err) is errors.BadCredentials
    assert err.retries_left is None

    # 401 with badAuthorization during login -> BadCredentials.
    body = b'<ResponseStatus><statusCode>4</statusCode><subStatusCode>badAuthorization</subStatusCode></ResponseStatus>'
    err = errors.classify_response(401, body, login=True)
    assert type(err) is errors.BadCredentials

    # SessionLogin with retryLoginTime on 200 and 401.
    xml_body = f"""<SessionLogin xmlns="{ISAPI_NS}">
        <statusValue>401</statusValue>
        <statusString>Unauthorized</statusString>
        <retryLoginTime>4</retryLoginTime>
        <lockStatus>unlock</lockStatus>
        <unlockTime>0</unlockTime>
    </SessionLogin>""".encode()
    for code in (200, 401):
        err = errors.classify_response(code, xml_body, login=True)
        assert type(err) is errors.BadCredentials
        assert err.status_code == code
        assert err.retries_left == 4

    # retryTimes variant.
    err = errors.classify_response(
        401,
        b'<userCheck><statusValue>401</statusValue><retryTimes>2</retryTimes></userCheck>',
        login=True,
    )
    assert type(err) is errors.BadCredentials
    assert err.retries_left == 2

    # Empty <sessionID/> with retryLoginTime during login still classifies as BadCredentials.
    err = errors.classify_response(
        200,
        b"<SessionLogin><sessionID></sessionID><retryLoginTime>3</retryLoginTime></SessionLogin>",
        login=True,
    )
    assert type(err) is errors.BadCredentials
    assert err.retries_left == 3

    # Explicit bad credentials subStatusCode even when login=False or HTTP 200.
    for sub in ("badUserNameOrPassword", "wrongPassword", "invalidPassword", "badCredentials"):
        body = json.dumps({"statusCode": 4, "subStatusCode": sub}).encode()
        err = errors.classify_response(200, body, login=False)
        assert type(err) is errors.BadCredentials
        assert err.status_code == 200


@pytest.mark.parametrize(
    "status_code,body,expected_cls",
    [
        (403, b"", errors.Forbidden),
        (
            200,
            b'{"statusCode": 4, "statusString": "Invalid Operation", "subStatusCode": "lowPrivilege"}',
            errors.Forbidden,
        ),
        (
            401,
            b'<ResponseStatus><statusCode>4</statusCode><subStatusCode>lowPrivilege</subStatusCode></ResponseStatus>',
            errors.Forbidden,
        ),
        (404, b"", errors.Unsupported),
        (405, b"", errors.Unsupported),
        (501, b"", errors.Unsupported),
        (
            200,
            b'{"ResponseStatus": {"statusCode": 4, "statusString": "Invalid Operation", "subStatusCode": "notSupport"}}',
            errors.Unsupported,
        ),
        (
            400,
            b'<ResponseStatus><statusCode>4</statusCode><subStatusCode>notSupport</subStatusCode></ResponseStatus>',
            errors.Unsupported,
        ),
        (
            403,
            b'{"statusCode": 4, "subStatusCode": "notSupport"}',
            errors.Unsupported,
        ),
        (400, b"", errors.DeviceRejected),
        (500, b"", errors.DeviceRejected),
        (503, b"", errors.DeviceRejected),
        (302, b"", errors.DeviceRejected),
        (
            200,
            b'{"statusCode": 6, "statusString": "Invalid XML Content", "subStatusCode": "badXmlContent"}',
            errors.DeviceRejected,
        ),
        (
            200,
            b'{"statusCode": 2, "statusString": "Device Busy"}',
            errors.DeviceRejected,
        ),
        (
            200,
            b'<ResponseStatus><statusCode>5</statusCode><statusString>Invalid XML Format</statusString></ResponseStatus>',
            errors.DeviceRejected,
        ),
        (
            200,
            b'{"ResponseStatus": {"statusCode": 3}}',
            errors.DeviceRejected,
        ),
    ],
)
def test_forbidden_unsupported_and_device_rejected(status_code, body, expected_cls):
    err = errors.classify_response(status_code, body)
    assert type(err) is expected_cls
    assert err.status_code == status_code
    assert err.response_code == status_code
    assert err.__cause__ is None
    assert err.__context__ is None


def test_xml_dtd_and_billion_laughs_are_rejected_without_expansion():
    billion_laughs = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE lolz ['
        b'<!ENTITY lol "lol">'
        b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        b'<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">'
        b'<!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">'
        b'<!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">'
        b'<!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">'
        b'<!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">'
        b'<!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">'
        b'<!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">'
        b']>'
        b'<ResponseStatus><statusCode>4</statusCode><subStatusCode>userLocked</subStatusCode><errorMsg>&lol9;</errorMsg></ResponseStatus>'
    )
    # On 200: DTD envelope is rejected, not expanded, returns None.
    assert errors.classify_response(200, billion_laughs) is None

    # On 401: DTD envelope is rejected, falls back cleanly to HTTP 401 SessionExpired.
    err = errors.classify_response(401, billion_laughs)
    assert type(err) is errors.SessionExpired
    _assert_no_secret_leak(err)

    # XXE attempt is also rejected before entity resolution.
    xxe = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE ResponseStatus [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b'<ResponseStatus><statusCode>4</statusCode><subStatusCode>&xxe;</subStatusCode></ResponseStatus>'
    )
    assert errors.classify_response(200, xxe) is None


def test_deep_nesting_and_malformed_inputs_do_not_recurse_or_leak():
    deep_json_list = (b"[" * 5000) + (b"]" * 5000)
    assert errors.classify_response(200, deep_json_list) is None
    err = errors.classify_response(500, deep_json_list)
    assert type(err) is errors.DeviceRejected
    _assert_no_secret_leak(err)

    deep_json_obj = (b'{"a":' * 5000) + b"1" + (b"}" * 5000)
    assert errors.classify_response(200, deep_json_obj) is None
    err = errors.classify_response(401, deep_json_obj)
    assert type(err) is errors.SessionExpired
    _assert_no_secret_leak(err)

    deep_xml = b"<ResponseStatus>" + (b"<a>" * 2000) + b"x" + (b"</a>" * 2000) + b"</ResponseStatus>"
    assert errors.classify_response(200, deep_xml) is None
    err = errors.classify_response(401, deep_xml)
    assert type(err) is errors.SessionExpired
    _assert_no_secret_leak(err)

    # JSON NaN / Infinity rejected safely.
    assert errors.classify_response(200, b'{"statusCode": NaN, "statusString": "Invalid"}') is None

    # Invalid UTF-8 bytes handled safely.
    err = errors.classify_response(401, b'{"statusCode": \xff\xfe}' + SECRET.encode())
    assert type(err) is errors.SessionExpired
    _assert_no_secret_leak(err)

    # Bogus XML encoding declaration does not leak encoding name.
    bad_enc = f'<?xml version="1.0" encoding="BADENC_{SECRET}"?><ResponseStatus><statusCode>4</statusCode></ResponseStatus>'.encode()
    assert errors.classify_response(200, bad_enc) is None
    err = errors.classify_response(403, bad_enc)
    assert type(err) is errors.Forbidden
    _assert_no_secret_leak(err)

    # Mixed child tag inside scalar field disqualifies it rather than concatenating.
    mixed = b"<ResponseStatus><statusCode>4</statusCode><subStatusCode>user<x/>Locked</subStatusCode></ResponseStatus>"
    err = errors.classify_response(401, mixed)
    assert type(err) is errors.SessionExpired


def test_oversized_bodies_are_bounded_without_parsing():
    padding = b" " * (errors._MAX_CLASSIFY_BYTES + 1024)
    oversized_200 = b'{"statusCode": 4, "subStatusCode": "userLocked"}' + padding
    assert errors.classify_response(200, oversized_200) is None

    oversized_401 = b'{"statusCode": 4, "subStatusCode": "userLocked"}' + padding
    err = errors.classify_response(401, oversized_401)
    assert type(err) is errors.SessionExpired
    assert err.status_code == 401


def test_utf8_bom_and_bytearray_memoryview_bodies():
    bom_json = b'\xef\xbb\xbf{"statusCode": 4, "statusString": "Invalid Operation", "subStatusCode": "lowPrivilege"}'
    assert type(errors.classify_response(200, bom_json)) is errors.Forbidden
    assert type(errors.classify_response(200, bytearray(bom_json))) is errors.Forbidden
    assert type(errors.classify_response(200, memoryview(bom_json))) is errors.Forbidden

    bom_xml = b'\xef\xbb\xbf<ResponseStatus><statusCode>4</statusCode><subStatusCode>notSupport</subStatusCode></ResponseStatus>'
    assert type(errors.classify_response(200, bom_xml)) is errors.Unsupported
