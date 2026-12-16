import logging
import math
import re
import urllib.parse
from datetime import datetime
from functools import partial
from typing import Final, Optional, Union
from xml.etree import ElementTree

import requests

import consts
from errors import errors
from helpers import logSearch, sha256, xmlBuilder
from helpers.panel_reads import PanelReadsMixin
from models import SessionLogin, SessionLoginCap


_LOGGER = logging.getLogger(__name__)

USER_LEVEL_INSTALLER: Final = 0
USER_LEVEL_ADMIN_OPERATOR: Final = 1
MAX_AUTH_RETRIES: Final = 1


class HikAxPro(PanelReadsMixin):
    """Synchronous Hikvision AX Pro client. Use one client per panel."""

    host: str
    username: str
    password: str
    _cookie: Optional[str] = None
    user_level: Optional[int] = None

    def __init__(self, host: str, username: str, password: str,
                 user_level: Optional[int] = None, *, timeout: float = 10.0):
        if (type(timeout) not in (int, float) or not 0 < timeout
                or not math.isfinite(timeout)):
            raise ValueError("timeout must be a finite positive number")
        self.host = host
        self.username = username
        self.password = password
        self.user_level = user_level
        self.timeout = float(timeout)
        self._refusal = None

    def _send(self, method, url, *, headers=None, data=None, is_json=False):
        """Keep transport exceptions (which can carry credentials) out of tracebacks."""
        if method not in (consts.Method.GET, consts.Method.POST, consts.Method.PUT):
            raise ValueError("Unsupported request method")
        if not url.startswith(f"http://{self.host}/"):
            raise ValueError("Expected an absolute panel URL")
        kwargs = {"headers": headers, "timeout": self.timeout, "allow_redirects": False}
        if method != consts.Method.GET:
            kwargs["json" if is_json else "data"] = data
        try:
            return requests.request(method, url, **kwargs)
        except (requests.Timeout, TimeoutError):
            failure = errors.RequestTimeout()
        except (requests.RequestException, OSError):
            failure = errors.Unreachable()
        raise failure

    def get_session_params(self):
        username = urllib.parse.quote(self.username, safe="")
        headers = {} if self.user_level is None else {"X-Userlevel": str(self.user_level)}
        endpoint = f"http://{self.host}{consts.Endpoints.Session_Capabilities}{username}"
        response = self._send(consts.Method.GET, endpoint, headers=headers)
        error = errors.classify_response(response.status_code, response.content, login=True)
        if error is not None:
            raise error
        return self.parse_session_response(response.content)

    @staticmethod
    def set_logging_level(level: Union[int, str]):
        _LOGGER.setLevel(level)

    @staticmethod
    def _session_fields(xml_data, expected_root):
        try:
            if isinstance(xml_data, bytes):
                xml_data = xml_data.decode("utf-8-sig")
            if (not isinstance(xml_data, str) or len(xml_data) > 65536
                    or "<!DOCTYPE" in xml_data or "\x00" in xml_data):
                raise errors.IncorrectResponseContentError()
            root = ElementTree.fromstring(xml_data)
        except (ElementTree.ParseError, ValueError, LookupError, TypeError):
            pass
        else:
            if root.tag.split("}")[-1] == expected_root:
                return {child.tag.split("}")[-1]: child.text for child in root}
        raise errors.IncorrectResponseContentError()

    @staticmethod
    def parse_session_response(xml_data):
        fields = HikAxPro._session_fields(xml_data, "SessionLoginCap")
        irreversible = fields.get("isIrreversible", "false")
        version = fields.get("sessionIDVersion")
        iterations = fields.get("iterations") or ""
        if (not fields.get("sessionID") or not fields.get("challenge")
                or irreversible not in ("true", "false")
                or not re.fullmatch(r"[0-9]{1,6}", iterations)
                or not 1 <= int(iterations) <= 100000
                or (irreversible == "true" and (
                    not fields.get("salt") or (version != "2" and not fields.get("salt2"))
                ))):
            raise errors.IncorrectResponseContentError()
        return SessionLoginCap.SessionLoginCap(
            session_id=fields["sessionID"], session_id_version=version,
            challenge=fields["challenge"], salt=fields.get("salt"), salt2=fields.get("salt2"),
            is_irreversible=irreversible == "true", iterations=int(iterations),
        )

    def encode_password(self, session_cap: SessionLoginCap.SessionLoginCap):
        if session_cap.session_id_version == "2" and session_cap.is_irreversible:
            result = sha256.sha256(f"{self.username}{session_cap.salt}{self.password}")
            result = sha256.sha256(f"{result}{session_cap.challenge}")

            for i in range(2, session_cap.iterations):
                result = sha256.sha256(result)
        elif session_cap.is_irreversible:
            result = sha256.sha256(f"{self.username}{session_cap.salt}{self.password}")
            result = sha256.sha256(f"{self.username}{session_cap.salt2}{result}")
            result = sha256.sha256(f"{result}{session_cap.challenge}")

            for i in range(2, session_cap.iterations):
                result = sha256.sha256(result)
        else:
            result = f"{sha256.sha256(self.password)}{session_cap.challenge}"

            for i in range(1, session_cap.iterations):
                result = sha256.sha256(result)

        return result

    def _remember_refusal(self, error):
        # Retain only the type and bounded counters. An exception object would
        # keep its traceback, including the login request and session cookie.
        self._cookie = None
        details = {}
        if isinstance(error, errors.BadCredentials):
            details["retries_left"] = error.retries_left
        elif isinstance(error, errors.LockedOut):
            details["retry_after"] = error.retry_after
        self._refusal = partial(type(error), error.status_code, **details)

    def connect_or_raise(self) -> bool:
        """Authenticate explicitly. A refused login stops automatic login attempts."""
        self._cookie = None
        try:
            params = self.get_session_params()
            xml = xmlBuilder.serialize_object(SessionLogin.SessionLogin(
                params.session_id, self.username, self.encode_password(params),
                params.session_id_version,
            ))
            endpoint = f"http://{self.host}{consts.Endpoints.Session_Login}"
            response = self._send(
                consts.Method.POST, f"{endpoint}?timeStamp={int(datetime.now().timestamp())}",
                data=xml.encode("utf-8"),
            )
            error = errors.classify_response(response.status_code, response.content, login=True)
            if error is not None:
                raise error
        except (errors.AuthenticationError, errors.Forbidden) as error:
            self._remember_refusal(error)
            raise

        cookie = response.headers.get("Set-Cookie", "").split(";", 1)[0].strip()
        if not cookie:
            session_id = self._session_fields(response.content, "SessionLogin").get("sessionID")
            if session_id:
                cookie = "WebSession=" + session_id
        if not re.fullmatch(r"WebSession[A-Za-z0-9_-]*=[!-:<-~]+", cookie):
            raise errors.IncorrectResponseContentError()
        self._cookie = cookie
        self._refusal = None
        return True

    def connect(self) -> bool:
        """Boolean login compatibility API. Use connect_or_raise for diagnostics."""
        try:
            return self.connect_or_raise()
        except errors.HikAxProError:
            return False

    def logout(self) -> bool:
        endpoint = self.build_url(f"http://{self.host}{consts.Endpoints.Session_Logout}", True)
        try:
            self._request(endpoint, consts.Method.PUT, checked=True, renew=False)
        finally:
            self._cookie = None
        return True

    def is_logged_in(self):
        return bool(self._cookie)

    @staticmethod
    def build_url(endpoint: str, is_json: bool = False):
        param_prefix = "&" if "?" in endpoint else "?"
        return f"{endpoint}{param_prefix}format=json" if is_json else endpoint

    def _base_json_request(self, url: str, method: consts.Method = consts.Method.GET, data=None):
        endpoint = self.build_url(url, True)
        response = self.request_checked(endpoint, method, data=data, is_json=True)
        try:
            body = response.json()
        except (ValueError, RecursionError, LookupError):
            pass
        else:
            if isinstance(body, dict):
                return body
        raise errors.IncorrectResponseContentError()

    def arm_home(self, sub_id: Optional[int] = None, code: Optional[str] = None):
        sid = "0xffffffff" if sub_id is None else str(sub_id)
        data = None
        if code is not None:
            data = {"Operate": {"moduleOperateCode": code}}
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.Alarm_ArmHome.replace('{}', sid)}",
                                       method=consts.Method.PUT, data=data)

    def arm_away(self, sub_id: Optional[int] = None, code: Optional[str] = None):
        sid = "0xffffffff" if sub_id is None else str(sub_id)
        data = None
        if code is not None:
            data = {"Operate": {"moduleOperateCode": code}}
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.Alarm_ArmAway.replace('{}', sid)}",
                                       method=consts.Method.PUT, data=data)

    def disarm(self, sub_id: Optional[int] = None, code: Optional[str] = None):
        sid = "0xffffffff" if sub_id is None else str(sub_id)
        data = None
        if code is not None:
            data = {"Operate": {"moduleOperateCode": code}}
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.Alarm_Disarm.replace('{}', sid)}",
                                       method=consts.Method.PUT, data=data)

    def subsystem_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.SubSystemStatus}")

    def peripherals_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.PeripheralsStatus}")

    def zone_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.ZoneStatus}")

    def bypass_zone(self, zone_id):
        endpoint = f"http://{self.host}{consts.Endpoints.BypassZone}{zone_id}"
        self.request_checked(self.build_url(endpoint, True), consts.Method.PUT)
        return True

    def recover_bypass_zone(self, zone_id):
        endpoint = f"http://{self.host}{consts.Endpoints.RecoverBypassZone}{zone_id}"
        self.request_checked(self.build_url(endpoint, True), consts.Method.PUT)
        return True

    def get_interface_mac_address(self, interface_id):
        endpoint = f"http://{self.host}{consts.Endpoints.InterfaceInfo}"
        response = self.request_checked(endpoint, consts.Method.GET)
        mac = xmlBuilder.get_mac_address_of_interface(response.text, interface_id)
        if not mac:
            raise errors.IncorrectResponseContentError()
        return mac

    def get_area_arm_status(self, area_id):
        response = self._base_json_request(
            f"http://{self.host}{consts.Endpoints.AreaArmStatus}", consts.Method.POST,
            data={"SubSysList": [{"SubSys": {"id": area_id}}]},
        )
        try:
            status = response["ArmStatusList"][0]["ArmStatus"]["status"]
        except (KeyError, IndexError, TypeError):
            pass
        else:
            if isinstance(status, str) and status:
                return status
        raise errors.IncorrectResponseContentError()

    def host_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.HostStatus}")

    def siren_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.SirenStatus}")

    def keypad_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.KeypadStatus}")

    def repeater_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.RepeaterStatus}")

    def make_request(self, endpoint, method, data=None, is_json=False, extra_headers=None):
        """Return the raw response, including HTTP errors, for low-level callers."""
        return self._request(endpoint, method, data, is_json, extra_headers, checked=False)

    def request_checked(self, endpoint, method, data=None, is_json=False, extra_headers=None):
        """Return the response or raise a typed HTTP, ISAPI or transport error."""
        return self._request(endpoint, method, data, is_json, extra_headers, checked=True)

    def _request(self, endpoint, method, data=None, is_json=False, extra_headers=None,
                 *, checked, renew=True):
        if self._refusal is not None:
            raise self._refusal()
        for attempt in range(MAX_AUTH_RETRIES + 1):
            headers = requests.structures.CaseInsensitiveDict(extra_headers or {})
            headers["Cookie"] = self._cookie
            if self.user_level is not None:
                headers["X-Userlevel"] = str(self.user_level)
            response = self._send(method, endpoint, headers=headers, data=data, is_json=is_json)
            error = errors.classify_response(response.status_code, response.content)
            if isinstance(error, errors.SessionExpired):
                self._cookie = None
                # Retain the single HTTP 401 renewal for writes. A 2xx body
                # alone cannot establish that a state-changing call is safe to replay.
                if (renew and attempt < MAX_AUTH_RETRIES
                        and (method == consts.Method.GET or response.status_code == 401)):
                    if checked:
                        self.connect_or_raise()
                    elif not self.connect():
                        return response
                    continue
            elif isinstance(error, errors.AuthenticationError):
                self._remember_refusal(error)
            if checked and error is not None:
                raise error
            return response

    def log_search(
        self,
        start_time: Union[datetime, str],
        end_time: Union[datetime, str],
        *,
        search_result_position: int = 0,
        max_results: int = consts.LOG_SEARCH_DEFAULT_MAX_RESULTS,
        search_id: Optional[str] = None,
        major_type: Optional[str] = None,
        minor_type: Optional[str] = None,
    ):
        """Read one page of panel log history.

        Posts XML to /ISAPI/ContentMgmt/logSearch and returns that page only.
        When page.more is true, call again with the same search_id and
        page.next_search_position. This method does not poll.

        start_time and end_time are the panel wall clock. A naive datetime is
        sent as YYYY-MM-DDTHH:MM:SSZ, matching the web UI, which appends Z and
        does not convert time zones. Live panel verification is still outstanding.
        """
        logSearch.validate_page(search_result_position, max_results)
        start_text = logSearch.format_log_search_time(start_time)
        end_text = logSearch.format_log_search_time(end_time)
        if end_text < start_text:
            raise ValueError("end_time must not be earlier than start_time")
        request_id = logSearch.normalize_search_id(search_id)
        meta_id = logSearch.build_meta_id(major_type, minor_type)
        body = logSearch.build_log_search_body(
            request_id,
            meta_id,
            start_text,
            end_text,
            max_results,
            search_result_position,
        )
        endpoint = f"http://{self.host}{consts.Endpoints.LogSearch}"
        response = self.make_request(
            endpoint,
            consts.Method.POST,
            data=body,
            extra_headers={"Content-Type": "application/xml; charset=UTF-8"},
        )
        if response is None:
            raise errors.LogSearchError("log search request was not sent")
        if response.status_code != 200:
            raise errors.LogSearchError(
                f"log search failed ({logSearch.failure_detail(response.content, response.status_code)})"
            )
        page = logSearch.parse_log_search_response(
            response.content,
            request_id,
            search_result_position,
            max_results,
        )
        _LOGGER.debug(
            "log_search http=%s status=%s matches=%s continuation=%s",
            response.status_code,
            page.response_status,
            page.num_of_matches if page.num_of_matches is not None else len(page.items),
            page.response_status_strg,
        )
        return page
