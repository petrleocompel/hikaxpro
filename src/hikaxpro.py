from typing import Optional, Any, Union, Final

import requests
from xml.etree import ElementTree
import consts
from models import SessionLoginCap, SessionLogin
from helpers import sha256, xmlBuilder, logSearch
from errors import errors
from datetime import datetime
import logging
import urllib.parse


_LOGGER = logging.getLogger(__name__)

USER_LEVEL_INSTALLER: Final = 0
USER_LEVEL_ADMIN_OPERATOR: Final = 1
MAX_AUTH_RETRIES: Final = 1


class HikAxPro:
    """HikVisison Ax Pro Alarm panel coordinator."""

    host: str
    username: str
    password: str
    _cookie: Optional[str] = None
    user_level: Optional[int] = None

    def __init__(self, host: str, username: str, password: str, user_level: Optional[int] = None):
        self.host = host
        self.username = username
        self.password = password
        self.user_level = user_level

    def get_session_params(self):
        q_user = urllib.parse.quote(self.username)
        headers = {"X-Userlevel": str(self.user_level)}
        # q_password = urllib.parse.quote(self.password)
        # TODO needs basic auth ?
        # response = \
        #  requests.get(f"http://{q_user}:{q_password}@{self.host}{consts.Endpoints.Session_Capabilities}{q_user}")
        response = requests.get(f"http://{self.host}{consts.Endpoints.Session_Capabilities}{q_user}",
                                headers=headers)
        _LOGGER.debug("Session_Capabilities response")
        _LOGGER.debug("Status: %s", response.status_code)
        _LOGGER.debug("Content: %s", response.content)
        _LOGGER.debug("Text: %s", response.text)
        _LOGGER.debug("Headers: %s", response.headers)
        _LOGGER.debug("End Session_Capabilities response")
        if response.status_code == 200:
            try:
                session_cap = self.parse_session_response(response.text)
                return session_cap
            except:
                raise errors.IncorrectResponseContentError()
        else:
            return None

    @staticmethod
    def set_logging_level(level: Union[int, str]):
        _LOGGER.setLevel(level)

    @staticmethod
    def _root_get_value(root: ElementTree, ns: dict, key: str, default: Optional[Any] = None) -> Optional[Any]:
        item = root.find(key, ns)
        if item is not None:
            return item.text
        return default

    @staticmethod
    def parse_session_response(xml_data):
        _LOGGER.debug("Debug data %s", xml_data)
        root = ElementTree.fromstring(xml_data)
        namespaces = {'xmlns': consts.XML_SCHEMA}

        session_id = HikAxPro._root_get_value(root, namespaces, "xmlns:sessionID")
        challenge = HikAxPro._root_get_value(root, namespaces, "xmlns:challenge")
        salt = HikAxPro._root_get_value(root, namespaces, "xmlns:salt")
        salt2 = HikAxPro._root_get_value(root, namespaces, "xmlns:salt2")
        is_irreversible = True if HikAxPro._root_get_value(root, namespaces, "xmlns:isIrreversible", False) == 'true' else False
        iterations = HikAxPro._root_get_value(root, namespaces, "xmlns:iterations")
        session_id_version = HikAxPro._root_get_value(root, namespaces, "xmlns:sessionIDVersion", None)
        if iterations is not None:
            iterations = int(iterations)
        session_cap = SessionLoginCap.SessionLoginCap(
            session_id=session_id,
            session_id_version=session_id_version,
            challenge=challenge,
            salt=salt,
            salt2=salt2,
            is_irreversible=is_irreversible,
            iterations=iterations
        )
        return session_cap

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

    def connect(self):
        params = self.get_session_params()
        if params is None:
            _LOGGER.error("Failed to get session capabilities; cannot authenticate")
            self._cookie = None
            return False

        encoded_password = self.encode_password(params)

        xml = xmlBuilder.serialize_object(
            SessionLogin.SessionLogin(
                params.session_id,
                self.username,
                encoded_password,
                params.session_id_version
            )
        )

        dt = datetime.now()
        timestamp = datetime.timestamp(dt)
        session_login_url = f"http://{self.host}{consts.Endpoints.Session_Login}?timeStamp={int(timestamp)}"
        result = False
        try:
            login_response: requests.Response = requests.post(session_login_url, xml)
            _LOGGER.debug("Connect response")
            _LOGGER.debug("Status: %s", login_response.status_code)
            _LOGGER.debug("Content: %s", login_response.content)
            _LOGGER.debug("Text: %s", login_response.text)
            _LOGGER.debug("Headers: %s", login_response.headers)
            _LOGGER.debug("End connect response")
            if login_response.status_code == 200:
                cookie = login_response.headers.get("Set-Cookie")
                if cookie is None:
                    root = ElementTree.fromstring(login_response.text)
                    namespaces = {'xmlns': consts.XML_SCHEMA}
                    session_id = HikAxPro._root_get_value(root, namespaces, "xmlns:sessionID")
                    if session_id is not None:
                        cookie = "WebSession=" + session_id
                else:
                    cookie = cookie.split(";")[0]

                if cookie is None:
                    raise Exception("No cookie provided")

                self._cookie = cookie
                result = True
        except Exception as e:
            _LOGGER.error("Error in parsing response", exc_info=e)
            result = False
            self._cookie = None

        return result

    def logout(self):
        response = self._base_json_request(f"http://{self.host}{consts.Endpoints.Session_Logout}", method=consts.Method.PUT)
        if response.status_code != 200:
            raise errors.UnexpectedResponseCodeError(response.status_code, response.text)
        self._cookie = ''
        return response.status_code == 200

    def is_logged_in(self):
        return self._cookie is not None

    @staticmethod
    def build_url(endpoint: str, is_json: bool = False):
        param_prefix = "&" if "?" in endpoint else "?"
        return f"{endpoint}{param_prefix}format=json" if is_json else endpoint

    def _base_json_request(self, url: str, method: consts.Method = consts.Method.GET, data=None):
        endpoint = self.build_url(url, True)
        response = self.make_request(endpoint, method, is_json=True, data=data)

        if response.status_code != 200:
            raise errors.UnexpectedResponseCodeError(response.status_code, response.text)
        if response.status_code == 200:
            return response.json()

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
        endpoint = f"http://{self.host}{consts.Endpoints.ZoneStatus}"
        endpoint = self.build_url(endpoint, True)
        response = self.make_request(endpoint, consts.Method.GET)

        if response.status_code != 200:
            raise errors.UnexpectedResponseCodeError(response.status_code, response.text)

        return response.json()

    def bypass_zone(self, zone_id):
        endpoint = f"http://{self.host}{consts.Endpoints.BypassZone}{zone_id}"
        endpoint = self.build_url(endpoint, True)
        response = self.make_request(endpoint, consts.Method.PUT)

        if response.status_code != 200:
            raise errors.UnexpectedResponseCodeError(response.status_code, response.text)

        return response.status_code == 200

    def recover_bypass_zone(self, zone_id):
        endpoint = f"http://{self.host}{consts.Endpoints.RecoverBypassZone}{zone_id}"
        endpoint = self.build_url(endpoint, True)
        response = self.make_request(endpoint, consts.Method.PUT)

        return response.status_code == 200

    def get_interface_mac_address(self, interface_id):
        endpoint = f"http://{self.host}{consts.Endpoints.InterfaceInfo}"

        response = self.make_request(endpoint, consts.Method.GET)

        if response.status_code == 200:
            return xmlBuilder.get_mac_address_of_interface(response.text, interface_id)

        return ''

    def get_area_arm_status(self, area_id):
        endpoint = f"http://{self.host}{consts.Endpoints.AreaArmStatus}"
        endpoint = self.build_url(endpoint, True)

        data = {"SubSysList": [{"SubSys": {"id": area_id}}]}

        response = self.make_request(endpoint, consts.Method.POST, data=data, is_json=True)

        try:
            if response.status_code == 200:
                response_json = response.json()
                return response_json["ArmStatusList"][0]["ArmStatus"]["status"]
        except:
            return ''
        return ''

    def host_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.HostStatus}")

    def siren_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.SirenStatus}")

    def keypad_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.KeypadStatus}")

    def repeater_status(self):
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.RepeaterStatus}")

    def make_request(self, endpoint, method, data=None, is_json=False, extra_headers=None):
        response = None
        for attempt in range(MAX_AUTH_RETRIES + 1):
            headers = {}
            if extra_headers:
                headers.update(extra_headers)
            headers["Cookie"] = self._cookie
            if self.user_level is not None:
                headers["X-Userlevel"] = str(self.user_level)

            if method == consts.Method.GET:
                response = requests.get(endpoint, headers=headers)
            elif method == consts.Method.POST:
                if is_json:
                    response = requests.post(endpoint, json=data, headers=headers)
                else:
                    response = requests.post(endpoint, data=data, headers=headers)
            elif method == consts.Method.PUT:
                if is_json:
                    response = requests.put(endpoint, json=data, headers=headers)
                else:
                    response = requests.put(endpoint, data=data, headers=headers)
            else:
                return None

            if response.status_code != 401 or attempt >= MAX_AUTH_RETRIES:
                return response

            _LOGGER.warning(
                "Received 401 for %s; attempting re-authentication (%s/%s)",
                endpoint,
                attempt + 1,
                MAX_AUTH_RETRIES,
            )
            if not self.connect():
                _LOGGER.error("Re-authentication failed for %s", endpoint)
                return response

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
