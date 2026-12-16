import re
from typing import TYPE_CHECKING, Any, Dict, Optional
from xml.parsers import expat

import consts
from errors import errors

if TYPE_CHECKING:
    import requests

_DEVICE_INFO_ROOT_TAG = "DeviceInfo"
_MAX_DEVICE_INFO_BYTES = 1_048_576

OUTPUT_STATUS_DEFAULT_SEARCH_ID = "homeassistant"
OUTPUT_STATUS_DEFAULT_POSITION = 1
OUTPUT_STATUS_DEFAULT_MAX_RESULTS = 50
OUTPUT_STATUS_MAX_RESULTS = 50
OUTPUT_STATUS_MAX_POSITION = 10_000
OUTPUT_STATUS_DEFAULT_MODULE_TYPE = "localWired"

_SEARCH_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_MODULE_TYPE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


class _InvalidDeviceInfoXml(Exception):
    """Internal sentinel for rejected DeviceInfo XML payloads."""


def _validate_device_info_xml(xml_text: Any) -> str:
    """Validate well-formed, DTD-free XML whose root local tag is DeviceInfo."""
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise errors.IncorrectResponseContentError()
    if len(xml_text) > _MAX_DEVICE_INFO_BYTES:
        raise errors.IncorrectResponseContentError()
    try:
        if len(xml_text.encode("utf-8")) > _MAX_DEVICE_INFO_BYTES:
            raise errors.IncorrectResponseContentError()
    except UnicodeEncodeError:
        raise errors.IncorrectResponseContentError() from None

    root_local_tag: Optional[str] = None

    def _forbid_dtd(*_args: Any, **_kwargs: Any) -> None:
        raise _InvalidDeviceInfoXml()

    def _forbid_external_entity(*_args: Any, **_kwargs: Any) -> int:
        raise _InvalidDeviceInfoXml()

    def _on_start_element(name: str, _attrs: Dict[str, str]) -> None:
        nonlocal root_local_tag
        if root_local_tag is None:
            local_tag = name.rpartition("}")[2]
            if local_tag != _DEVICE_INFO_ROOT_TAG:
                raise _InvalidDeviceInfoXml()
            root_local_tag = local_tag

    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartElementHandler = _on_start_element
    parser.StartDoctypeDeclHandler = _forbid_dtd
    parser.EntityDeclHandler = _forbid_dtd
    parser.UnparsedEntityDeclHandler = _forbid_dtd
    parser.NotationDeclHandler = _forbid_dtd
    parser.ExternalEntityRefHandler = _forbid_external_entity
    if hasattr(parser, "SetParamEntityParsing"):
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    try:
        parser.Parse(xml_text, True)
    except (_InvalidDeviceInfoXml, expat.ExpatError, ValueError, TypeError):
        raise errors.IncorrectResponseContentError() from None

    if root_local_tag != _DEVICE_INFO_ROOT_TAG:
        raise errors.IncorrectResponseContentError()
    return xml_text


def _validate_output_status_params(
    search_result_position: int,
    max_results: int,
    search_id: str,
    module_type: str,
) -> None:
    """Validate bounded read-only pagination and search tokens without echoing inputs."""
    if isinstance(search_result_position, bool) or not isinstance(search_result_position, int):
        raise TypeError("search_result_position must be an integer")
    if search_result_position < 0 or search_result_position > OUTPUT_STATUS_MAX_POSITION:
        raise ValueError(
            f"search_result_position must be from 0 to {OUTPUT_STATUS_MAX_POSITION}"
        )
    if isinstance(max_results, bool) or not isinstance(max_results, int):
        raise TypeError("max_results must be an integer")
    if max_results < 1 or max_results > OUTPUT_STATUS_MAX_RESULTS:
        raise ValueError(f"max_results must be from 1 to {OUTPUT_STATUS_MAX_RESULTS}")
    if not isinstance(search_id, str):
        raise TypeError("search_id must be a string")
    if _SEARCH_ID_RE.fullmatch(search_id) is None:
        raise ValueError("search_id must be a non-empty token up to 64 characters")
    if not isinstance(module_type, str):
        raise TypeError("module_type must be a string")
    if _MODULE_TYPE_RE.fullmatch(module_type) is None:
        raise ValueError("module_type must be a valid module type token")


class PanelReadsMixin:
    """Read-only panel metadata, configuration, capability and status wrappers."""

    if TYPE_CHECKING:
        host: str

        def _base_json_request(
            self, url: str, method: str = consts.Method.GET, data: Any = None
        ) -> Any: ...

        def request_checked(
            self,
            endpoint: str,
            method: str,
            data: Any = None,
            is_json: bool = False,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> "requests.Response": ...

    def device_info(self) -> str:
        """Read and validate /ISAPI/System/deviceInfo XML text."""
        endpoint = f"http://{self.host}{consts.Endpoints.SystemDeviceInfo}"
        response = self.request_checked(endpoint, consts.Method.GET)
        return _validate_device_info_xml(getattr(response, "text", None))

    def zones_config(self) -> Dict[str, Any]:
        """Read /ISAPI/SecurityCP/Configuration/zones as raw JSON."""
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.ZonesConfig}")

    def outputs_config(self) -> Dict[str, Any]:
        """Read /ISAPI/SecurityCP/Configuration/outputs as raw JSON."""
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.OutputConfig}")

    def capabilities(self) -> Dict[str, Any]:
        """Read the panel's advertised SecurityCP features."""
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.Caps}")

    def status_capabilities(self) -> Dict[str, Any]:
        """Read supported status operations."""
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.StatusCap}")

    def configuration_capabilities(self) -> Dict[str, Any]:
        """Read supported configuration sections without modifying them."""
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.ConfCap}")

    def host_control_capabilities(self) -> Dict[str, Any]:
        """Read /ISAPI/SecurityCP/control/capabilities as raw JSON."""
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.HostCapabilities}")

    def ac_power_status(self) -> Dict[str, Any]:
        """Read /ISAPI/SecurityCP/status/acPowerStatus as raw JSON."""
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.ACPowerStatus}")

    def batteries_status(self) -> Dict[str, Any]:
        """Read /ISAPI/SecurityCP/status/batteries as raw JSON."""
        return self._base_json_request(f"http://{self.host}{consts.Endpoints.BatteriesStatus}")

    def output_status(
        self,
        *,
        search_result_position: int = OUTPUT_STATUS_DEFAULT_POSITION,
        max_results: int = OUTPUT_STATUS_DEFAULT_MAX_RESULTS,
        search_id: str = OUTPUT_STATUS_DEFAULT_SEARCH_ID,
        module_type: str = OUTPUT_STATUS_DEFAULT_MODULE_TYPE,
    ) -> Dict[str, Any]:
        """Read one page of output status via POST /ISAPI/SecurityCP/status/outputStatus."""
        _validate_output_status_params(
            search_result_position=search_result_position,
            max_results=max_results,
            search_id=search_id,
            module_type=module_type,
        )
        payload = {
            "OutputCond": {
                "searchID": search_id,
                "searchResultPosition": search_result_position,
                "maxResults": max_results,
                "moduleType": module_type,
            }
        }
        return self._base_json_request(
            f"http://{self.host}{consts.Endpoints.OutputStatus}",
            method=consts.Method.POST,
            data=payload,
        )
