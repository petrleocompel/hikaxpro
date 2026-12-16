"""Typed exceptions and bounded ISAPI response classification for hikaxpro."""

import json
import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
from xml.parsers import expat

__all__ = [
    "HikAxProError",
    "Unreachable",
    "RequestTimeout",
    "IncorrectResponseContentError",
    "LogSearchError",
    "UnexpectedResponseCodeError",
    "AuthenticationError",
    "BadCredentials",
    "LockedOut",
    "SessionExpired",
    "Forbidden",
    "Unsupported",
    "DeviceRejected",
    "classify_response",
]

# Hard bounds for untrusted response classification.
_MAX_CLASSIFY_BYTES = 65_536
_MAX_JSON_DEPTH = 16
_MAX_XML_DEPTH = 16
_MAX_XML_ELEMENTS = 128
_MAX_FIELD_CHARS = 128
_MAX_TOKEN_CHARS = 64

_MAX_RETRIES_LEFT = 100
_MAX_RETRY_AFTER_SECONDS = 86_400

_ASCII_UINT_RE = re.compile(r"[0-9]{1,10}", re.ASCII)

_XML_RESPONSE_STATUS_ROOT = "ResponseStatus"
_XML_LOGIN_ROOTS: FrozenSet[str] = frozenset(
    {
        "SessionLogin",
        "userCheck",
        "UserCheck",
        "SessionUserCheck",
        "SessionLoginCap",
    }
)
_XML_ENVELOPE_ROOTS: FrozenSet[str] = frozenset({_XML_RESPONSE_STATUS_ROOT}) | _XML_LOGIN_ROOTS

_JSON_LOGIN_WRAPPERS: Tuple[str, ...] = (
    "SessionLogin",
    "userCheck",
    "UserCheck",
    "SessionUserCheck",
    "SessionLoginCap",
)

_RELEVANT_XML_FIELDS: FrozenSet[str] = frozenset(
    {
        "statusCode",
        "statusString",
        "subStatusCode",
        "statusValue",
        "lockStatus",
        "retryLoginTime",
        "retryTimes",
        "unlockTime",
        "resLockTime",
        "remainLockTime",
    }
)

_LOOSE_TOP_LEVEL_KEYS: FrozenSet[str] = frozenset(
    {
        "lockStatus",
        "unlockTime",
        "resLockTime",
        "remainLockTime",
        "retryLoginTime",
        "retryTimes",
        "statusValue",
        "subStatusCode",
    }
)

_STRICT_LOCK_COMPANION_KEYS: FrozenSet[str] = frozenset(
    {
        "unlockTime",
        "resLockTime",
        "remainLockTime",
        "retryLoginTime",
        "retryTimes",
        "statusValue",
        "subStatusCode",
    }
)

_STRICT_STATUS_VALUE_COMPANION_KEYS: FrozenSet[str] = frozenset(
    {
        "statusString",
        "subStatusCode",
        "lockStatus",
        "retryLoginTime",
        "retryTimes",
        "unlockTime",
        "resLockTime",
        "remainLockTime",
    }
)

_LOCKED_STATUS_VALUES: FrozenSet[str] = frozenset(
    {
        "lock",
        "locked",
        "true",
        "1",
        "userlocked",
        "iplocked",
        "userlock",
        "iplock",
    }
)

_LOCKED_SUB_STATUS_CODES: FrozenSet[str] = frozenset(
    {
        "userlocked",
        "userlock",
        "iplocked",
        "iplock",
        "locked",
        "lock",
        "accountlocked",
        "loginlocked",
        "userlockout",
        "iplockout",
    }
)

_LOCKED_STATUS_STRINGS: FrozenSet[str] = frozenset(
    {
        "user locked",
        "ip locked",
        "account locked",
        "login locked",
        "locked",
    }
)

_FORBIDDEN_SUB_STATUS_CODES: FrozenSet[str] = frozenset(
    {
        "lowprivilege",
        "nopermission",
        "permissiondenied",
        "accessdenied",
        "forbidden",
        "insufficientprivilege",
        "insufficientprivileges",
    }
)

_UNSUPPORTED_SUB_STATUS_CODES: FrozenSet[str] = frozenset(
    {
        "notsupport",
        "notsupported",
        "unsupported",
        "methodnotallowed",
        "notimplemented",
    }
)

_BAD_CREDENTIALS_SUB_STATUS_CODES: FrozenSet[str] = frozenset(
    {
        "badusernameorpassword",
        "invalidusernameorpassword",
        "usernameorpassworderror",
        "wrongpassword",
        "badpassword",
        "invalidpassword",
        "passworderror",
        "invalidcredentials",
        "badcredentials",
        "usernotexist",
        "invaliduser",
        "invalidusername",
        "baduser",
        "invalidaccount",
        "incorrectpassword",
        "passwordincorrect",
    }
)

_SESSION_EXPIRED_SUB_STATUS_CODES: FrozenSet[str] = frozenset(
    {
        "notlogin",
        "nologin",
        "sessionexpired",
        "invalidsession",
        "sessioninvalid",
        "sessiontimeout",
        "relogin",
        "needlogin",
        "notauthenticated",
    }
)

# Ambiguous auth subStatusCodes: during login these mean bad credentials,
# while on an ordinary authenticated request they mean session expiry.
_AUTH_AMBIGUOUS_SUB_STATUS_CODES: FrozenSet[str] = frozenset(
    {
        "badauthorization",
        "unauthorized",
    }
)

_OK_SUB_STATUS_CODES: FrozenSet[str] = frozenset({"ok", "success"})
_OK_STATUS_STRINGS: FrozenSet[str] = frozenset({"ok", "success"})

_FAILURE_STATUS_STRINGS: FrozenSet[str] = frozenset(
    {
        "device busy",
        "device error",
        "invalid operation",
        "invalid xml format",
        "invalid xml content",
        "reboot required",
        "bad request",
        "internal server error",
    }
)


def _coerce_status_code(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("status_code must be an integer")
    return int(value)


def _coerce_optional_non_negative_int(value: Any, name: str) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer or None")
    if value < 0:
        raise ValueError(f"{name} must be non-negative")
    return int(value)


class HikAxProError(Exception):
    """Base exception for hikaxpro failures."""


class Unreachable(HikAxProError):
    """The panel could not be reached."""

    def __init__(self, message: str = "Device is unreachable.") -> None:
        super().__init__(message)


class RequestTimeout(Unreachable):
    """A request to the panel timed out."""

    def __init__(self, message: str = "Request timed out.") -> None:
        super().__init__(message)


class IncorrectResponseContentError(HikAxProError):
    """Response content was not in expected form."""

    def __init__(self, message: str = "Response content is not in expected form.") -> None:
        super().__init__(message)


class LogSearchError(HikAxProError):
    """Log search failed or the body was not a usable CMSearchResult.

    The message is a short status phrase. It does not include the response body,
    because log pages can contain operator names, addresses and other personal data.
    """


class UnexpectedResponseCodeError(HikAxProError):
    """Unexpected HTTP or ISAPI failure response.

    Accepts the legacy ``(response_code, response_text=None)`` signature while
    discarding ``response_text`` so raw panel responses are never retained or
    leaked through exception messages or attributes.
    """

    def __init__(
        self,
        response_code: int,
        response_text: Optional[Any] = None,
    ) -> None:
        del response_text
        code = _coerce_status_code(response_code)
        self.status_code: int = code
        self.response_code: int = code
        super().__init__(self._format_message())

    def _format_message(self) -> str:
        return f"Unexpected response status code {self.status_code}"


class AuthenticationError(UnexpectedResponseCodeError):
    """Authentication or session failure."""

    def __init__(
        self,
        response_code: int = 401,
        response_text: Optional[Any] = None,
    ) -> None:
        super().__init__(response_code, response_text)

    def _format_message(self) -> str:
        return f"Authentication failed (HTTP {self.status_code})"


class BadCredentials(AuthenticationError):
    """The panel rejected the supplied credentials."""

    def __init__(
        self,
        response_code: int = 401,
        response_text: Optional[Any] = None,
        *,
        retries_left: Optional[int] = None,
    ) -> None:
        self.retries_left: Optional[int] = _coerce_optional_non_negative_int(
            retries_left, "retries_left"
        )
        super().__init__(response_code, response_text)

    def _format_message(self) -> str:
        if self.retries_left is not None:
            noun = "retry" if self.retries_left == 1 else "retries"
            return f"Invalid credentials (HTTP {self.status_code}, {self.retries_left} {noun} left)"
        return f"Invalid credentials (HTTP {self.status_code})"


class LockedOut(AuthenticationError):
    """The panel locked the user account or client IP."""

    def __init__(
        self,
        response_code: int = 401,
        response_text: Optional[Any] = None,
        *,
        retry_after: Optional[int] = None,
    ) -> None:
        self.retry_after: Optional[int] = _coerce_optional_non_negative_int(
            retry_after, "retry_after"
        )
        super().__init__(response_code, response_text)

    def _format_message(self) -> str:
        if self.retry_after is not None:
            return (
                f"Account or client locked out (HTTP {self.status_code}, "
                f"retry after {self.retry_after}s)"
            )
        return f"Account or client locked out (HTTP {self.status_code})"


class SessionExpired(AuthenticationError):
    """The active panel session is no longer valid."""

    def _format_message(self) -> str:
        return f"Session expired (HTTP {self.status_code})"


class Forbidden(UnexpectedResponseCodeError):
    """The authenticated user lacks privileges for the requested operation."""

    def __init__(
        self,
        response_code: int = 403,
        response_text: Optional[Any] = None,
    ) -> None:
        super().__init__(response_code, response_text)

    def _format_message(self) -> str:
        return f"Access forbidden (HTTP {self.status_code})"


class Unsupported(UnexpectedResponseCodeError):
    """The endpoint or operation is not supported by this panel."""

    def __init__(
        self,
        response_code: int = 404,
        response_text: Optional[Any] = None,
    ) -> None:
        super().__init__(response_code, response_text)

    def _format_message(self) -> str:
        return f"Endpoint or operation unsupported (HTTP {self.status_code})"


class DeviceRejected(UnexpectedResponseCodeError):
    """The panel rejected the request with a non-2xx or ISAPI error status."""

    def __init__(
        self,
        response_code: int = 400,
        response_text: Optional[Any] = None,
    ) -> None:
        super().__init__(response_code, response_text)

    def _format_message(self) -> str:
        return f"Device rejected request (HTTP {self.status_code})"


class _ParseAbort(Exception):
    """Internal control-flow signal for bounded parsing; never escapes."""


class _Envelope:
    __slots__ = (
        "kind",
        "status_code",
        "status_value",
        "sub_status",
        "status_string",
        "is_locked",
        "retries_left",
        "retry_after",
        "has_session_id",
    )

    def __init__(
        self,
        *,
        kind: str,
        status_code: Optional[int],
        status_value: Optional[int],
        sub_status: Optional[str],
        status_string: Optional[str],
        is_locked: bool,
        retries_left: Optional[int],
        retry_after: Optional[int],
        has_session_id: bool,
    ) -> None:
        self.kind = kind
        self.status_code = status_code
        self.status_value = status_value
        self.sub_status = sub_status
        self.status_string = status_string
        self.is_locked = is_locked
        self.retries_left = retries_left
        self.retry_after = retry_after
        self.has_session_id = has_session_id


def _parse_bounded_int(value: Any, min_value: int, max_value: int) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value) if min_value <= value <= max_value else None
    if isinstance(value, str):
        text = value.strip()
        if not text or len(text) > 10 or _ASCII_UINT_RE.fullmatch(text) is None:
            return None
        parsed = int(text)
        return parsed if min_value <= parsed <= max_value else None
    return None


def _norm_code(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > _MAX_TOKEN_CHARS:
        return None
    return text.lower()


def _norm_phrase(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > _MAX_TOKEN_CHARS:
        return None
    return " ".join(text.lower().split())


def _is_non_empty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_locked_value(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    token = _norm_code(value)
    return token in _LOCKED_STATUS_VALUES if token is not None else False


def _extract_retry_after(fields: Dict[str, Any]) -> Optional[int]:
    zero_fallback: Optional[int] = None
    for key in ("resLockTime", "remainLockTime", "unlockTime"):
        parsed = _parse_bounded_int(fields.get(key), 0, _MAX_RETRY_AFTER_SECONDS)
        if parsed is None:
            continue
        if parsed > 0:
            return parsed
        if zero_fallback is None:
            zero_fallback = parsed
    return zero_fallback


def _extract_retries_left(fields: Dict[str, Any]) -> Optional[int]:
    for key in ("retryLoginTime", "retryTimes"):
        parsed = _parse_bounded_int(fields.get(key), 0, _MAX_RETRIES_LEFT)
        if parsed is not None:
            return parsed
    return None


def _build_envelope(kind: str, fields: Dict[str, Any], *, has_session_id: bool = False) -> _Envelope:
    status_code = _parse_bounded_int(fields.get("statusCode"), 0, 999)
    status_value = _parse_bounded_int(fields.get("statusValue"), 100, 599)
    sub_status = _norm_code(fields.get("subStatusCode"))
    status_string = _norm_phrase(fields.get("statusString"))

    is_locked = (
        _is_locked_value(fields.get("lockStatus"))
        or (sub_status in _LOCKED_SUB_STATUS_CODES if sub_status is not None else False)
        or (status_string in _LOCKED_STATUS_STRINGS if status_string is not None else False)
    )
    retries_left = _extract_retries_left(fields)
    retry_after = _extract_retry_after(fields) if is_locked else None

    if not has_session_id:
        session_val = fields.get("sessionID")
        has_session_id = isinstance(session_val, str) and bool(session_val.strip())

    return _Envelope(
        kind=kind,
        status_code=status_code,
        status_value=status_value,
        sub_status=sub_status,
        status_string=status_string,
        is_locked=is_locked,
        retries_left=retries_left,
        retry_after=retry_after,
        has_session_id=has_session_id,
    )


def _json_depth_within_limit(text: str, max_depth: int) -> bool:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                return False
        elif ch == "}" or ch == "]":
            depth -= 1
            if depth < 0:
                return False
    return not in_string and depth == 0


def _reject_json_constant(_value: str) -> Any:
    raise ValueError("invalid JSON constant")


def _parse_json_envelope(raw: bytes, *, allow_loose_top_level: bool) -> Optional[_Envelope]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if not _json_depth_within_limit(text, _MAX_JSON_DEPTH):
        return None

    try:
        data = json.loads(text, parse_constant=_reject_json_constant)
    except (ValueError, RecursionError, LookupError):
        return None

    if not isinstance(data, dict):
        return None

    # 1. Explicit ResponseStatus wrapper
    wrapped_rs = data.get("ResponseStatus")
    if isinstance(wrapped_rs, dict):
        return _build_envelope("response_status", wrapped_rs)

    # 2. Explicit login wrapper (SessionLogin / userCheck / SessionUserCheck / SessionLoginCap)
    for wrapper_key in _JSON_LOGIN_WRAPPERS:
        wrapped_login = data.get(wrapper_key)
        if isinstance(wrapped_login, dict):
            return _build_envelope("login_envelope", wrapped_login)

    # 3. Top-level statusCode with explicit subStatusCode or statusString
    if (
        _parse_bounded_int(data.get("statusCode"), 0, 999) is not None
        and (_is_non_empty_text(data.get("subStatusCode")) or _is_non_empty_text(data.get("statusString")))
    ):
        return _build_envelope("status_fields", data)

    # 4. Top-level login lock/refusal fields
    if allow_loose_top_level:
        if any(key in data for key in _LOOSE_TOP_LEVEL_KEYS):
            return _build_envelope("login_envelope", data)
        return None

    # On 2xx non-login responses, only match top-level login lock/refusal fields
    # when paired with explicit login/status refusal fields.
    if (
        "lockStatus" in data
        and any(key in data for key in _STRICT_LOCK_COMPANION_KEYS)
    ):
        return _build_envelope("login_envelope", data)

    if (
        _parse_bounded_int(data.get("statusValue"), 100, 599) is not None
        and any(key in data for key in _STRICT_STATUS_VALUE_COMPANION_KEYS)
    ):
        return _build_envelope("login_envelope", data)

    return None


def _xml_local_name(name: str) -> str:
    if " " in name:
        return name.rsplit(" ", 1)[1]
    return name


def _parse_xml_envelope(raw: bytes) -> Optional[_Envelope]:
    parser = expat.ParserCreate(namespace_separator=" ")
    parser.buffer_text = True

    root_name: Optional[str] = None
    depth = 0
    elements = 0
    current_field: Optional[str] = None
    current_chunks: List[str] = []
    current_len = 0
    current_valid = False
    in_session_id = False
    fields: Dict[str, str] = {}
    has_session_id = False

    def _forbid_dtd(*_args: Any) -> None:
        raise _ParseAbort()

    def _forbid_external_entity(*_args: Any) -> int:
        raise _ParseAbort()

    def _start_element(name: str, _attrs: Dict[str, str]) -> None:
        nonlocal root_name, depth, elements, current_field, current_chunks, current_len, current_valid, in_session_id
        elements += 1
        depth += 1
        if elements > _MAX_XML_ELEMENTS or depth > _MAX_XML_DEPTH:
            raise _ParseAbort()

        local = _xml_local_name(name)
        if depth == 1:
            if local not in _XML_ENVELOPE_ROOTS:
                raise _ParseAbort()
            root_name = local
            return

        if depth == 2:
            if local == "sessionID":
                in_session_id = True
                current_field = None
                current_valid = False
                return
            in_session_id = False
            if local in _RELEVANT_XML_FIELDS and local not in fields:
                current_field = local
                current_chunks = []
                current_len = 0
                current_valid = True
            else:
                current_field = None
                current_valid = False
            return

        # Any nested element inside a tracked depth-2 field disqualifies it as a scalar field.
        if current_field is not None:
            current_valid = False
            current_chunks = []

    def _char_data(data: str) -> None:
        nonlocal current_len, current_valid, current_chunks, has_session_id
        if depth != 2:
            return
        if in_session_id:
            if not has_session_id and data.strip():
                has_session_id = True
            return
        if current_field is None or not current_valid:
            return
        current_len += len(data)
        if current_len > _MAX_FIELD_CHARS:
            current_valid = False
            current_chunks = []
            return
        current_chunks.append(data)

    def _end_element(_name: str) -> None:
        nonlocal depth, current_field, current_chunks, current_len, current_valid, in_session_id
        if depth == 2:
            if current_field is not None:
                if current_valid:
                    fields[current_field] = "".join(current_chunks)
                current_field = None
                current_chunks = []
                current_len = 0
                current_valid = False
            in_session_id = False
        depth -= 1

    parser.StartDoctypeDeclHandler = _forbid_dtd
    parser.EntityDeclHandler = _forbid_dtd
    parser.UnparsedEntityDeclHandler = _forbid_dtd
    parser.NotationDeclHandler = _forbid_dtd
    parser.ExternalEntityRefHandler = _forbid_external_entity
    parser.StartElementHandler = _start_element
    parser.CharacterDataHandler = _char_data
    parser.EndElementHandler = _end_element

    try:
        parser.Parse(raw, True)
    except (expat.ExpatError, LookupError, ValueError, _ParseAbort):
        return None

    if root_name is None:
        return None

    kind = "response_status" if root_name == _XML_RESPONSE_STATUS_ROOT else "login_envelope"
    return _build_envelope(kind, fields, has_session_id=has_session_id)


def _normalize_body(body: Any) -> Optional[bytes]:
    if body is None:
        return b""
    if isinstance(body, bytes):
        if len(body) > _MAX_CLASSIFY_BYTES:
            return None
        return body
    if isinstance(body, bytearray):
        if len(body) > _MAX_CLASSIFY_BYTES:
            return None
        return bytes(body)
    if isinstance(body, memoryview):
        if body.nbytes > _MAX_CLASSIFY_BYTES:
            return None
        return bytes(body)
    raise TypeError("body must be bytes")


def _parse_envelope(body: Any, *, allow_loose_top_level: bool) -> Optional[_Envelope]:
    raw = _normalize_body(body)
    if not raw:
        return None

    # Detect UTF-16 BOM for XML before UTF-8 BOM stripping.
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return _parse_xml_envelope(raw)

    trimmed = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
    stripped = trimmed.lstrip(b" \t\r\n")
    if not stripped:
        return None

    first = stripped[0]
    if first == 0x7B:  # '{'
        return _parse_json_envelope(stripped, allow_loose_top_level=allow_loose_top_level)
    if first == 0x3C:  # '<'
        return _parse_xml_envelope(trimmed)
    return None


def classify_response(
    status_code: int,
    body: bytes,
    *,
    login: bool = False,
) -> Optional[HikAxProError]:
    """Classify an HTTP status code and response body into a typed error or None.

    Returns ``None`` for ordinary 2xx responses and explicit ISAPI success
    envelopes (such as ``statusCode == 1`` or ``statusValue == 200``).
    """
    code = _coerce_status_code(status_code)
    is_2xx = 200 <= code < 300
    env = _parse_envelope(body, allow_loose_top_level=(login or not is_2xx))

    # 1. Explicit lockout takes precedence over 401/403 and bad credentials.
    if env is not None and env.is_locked:
        return LockedOut(code, retry_after=env.retry_after)

    # 2. Explicit privilege denial.
    if env is not None and env.sub_status in _FORBIDDEN_SUB_STATUS_CODES:
        return Forbidden(code)

    # 3. Explicit unsupported endpoint / operation.
    if env is not None and env.sub_status in _UNSUPPORTED_SUB_STATUS_CODES:
        return Unsupported(code)

    env_is_explicit_success = False
    if env is not None:
        if env.status_code == 1 and (env.status_value is None or 200 <= env.status_value < 300):
            env_is_explicit_success = True
        elif env.status_value is not None and 200 <= env.status_value < 300 and env.status_code is None:
            env_is_explicit_success = True

    # 4. Explicit bad credentials (or retry countdown on a non-success response).
    if env is not None:
        if env.sub_status in _BAD_CREDENTIALS_SUB_STATUS_CODES:
            return BadCredentials(code, retries_left=env.retries_left)
        if env.retries_left is not None and not env_is_explicit_success:
            if (
                not is_2xx
                or (env.status_value is not None and not (200 <= env.status_value < 300))
                or (env.status_code is not None and env.status_code != 1)
                or (env.status_string is not None and env.status_string not in _OK_STATUS_STRINGS)
                or (login and not env.has_session_id)
            ):
                return BadCredentials(code, retries_left=env.retries_left)

    # 5. Explicit session expiry or envelope-level auth/status refusal.
    if env is not None and not env_is_explicit_success:
        if env.sub_status in _SESSION_EXPIRED_SUB_STATUS_CODES:
            if login and code == 401:
                return BadCredentials(code, retries_left=env.retries_left)
            return SessionExpired(code)
        if env.sub_status in _AUTH_AMBIGUOUS_SUB_STATUS_CODES:
            if login:
                return BadCredentials(code, retries_left=env.retries_left)
            return SessionExpired(code)
        if env.status_value == 401 or env.status_string == "unauthorized":
            if login:
                return BadCredentials(code, retries_left=env.retries_left)
            return SessionExpired(code)
        if env.status_value == 403 or env.status_string == "forbidden":
            return Forbidden(code)
        if env.status_value in (404, 405, 501):
            return Unsupported(code)

    # 6. HTTP status fallbacks for non-2xx responses.
    if code == 401:
        if login:
            return BadCredentials(code, retries_left=env.retries_left if env is not None else None)
        return SessionExpired(code)
    if code == 403:
        return Forbidden(code)
    if code in (404, 405, 501):
        return Unsupported(code)
    if not is_2xx:
        return DeviceRejected(code)

    # 7. HTTP 2xx with a recognized explicit ISAPI failure envelope.
    if env is not None and not env_is_explicit_success:
        if env.status_code is not None and env.status_code != 1:
            return DeviceRejected(code)
        if env.status_value is not None and not (200 <= env.status_value < 300):
            return DeviceRejected(code)
        if (
            env.kind == "response_status"
            and env.status_string is not None
            and env.status_string in _FAILURE_STATUS_STRINGS
        ):
            return DeviceRejected(code)
        if (
            env.kind == "response_status"
            and env.sub_status is not None
            and env.sub_status not in _OK_SUB_STATUS_CODES
        ):
            return DeviceRejected(code)

    return None
