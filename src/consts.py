class Endpoints:
    Session_Capabilities = "/ISAPI/Security/sessionLogin/capabilities?username="
    Session_Login = "/ISAPI/Security/sessionLogin"
    Session_Logout = "/ISAPI/Security/sessionLogout"
    Alarm_Disarm = "/ISAPI/SecurityCP/control/disarm/{}"
    Alarm_ArmAway = "/ISAPI/SecurityCP/control/arm/{}?ways=away"
    Alarm_ArmHome = "/ISAPI/SecurityCP/control/arm/{}?ways=stay"
    SubSystemStatus = "/ISAPI/SecurityCP/status/subSystems"
    AlertStream = "/ISAPI/Event/notification/alertStream"
    DetectorConfig = "/ISAPI/SecurityCP/BasicParam/DetectorCfg"
    DetectorConfigCap = "/ISAPI/SecurityCP/BasicParam/DetectorCfg/capabilities"
    Caps = "/ISAPI/SecurityCP/capabilities"
    CheckResultCap = "/ISAPI/SecurityCP/CheckResult/capabilities"
    CheckResult = "/ISAPI/SecurityCP/CheckResult"
    ConfCap = "/ISAPI/SecurityCP/Configuration/capabilities"
    ZonesConfig = "/ISAPI/SecurityCP/Configuration/zones"
    DeviceTime = "/ISAPI/SecurityCP/Configuration/deviceTime"
    EventRecordCap = "/ISAPI/SecurityCP/Configuration/eventRecord/channels/2/capabilities"
    EventRecord = "/ISAPI/SecurityCP/Configuration/eventRecord/channels/1"
    FaultCheck = "/ISAPI/SecurityCP/Configuration/faultCheckCfg"
    GlassBreakDetector = "/ISAPI/SecurityCP/Configuration/glassBreakDetector/zone/5"
    MagneticContact = "/ISAPI/SecurityCP/Configuration/magneticContact/zone/0"
    PublicSubSystem = "/ISAPI/SecurityCP/Configuration/publicSubSys"
    ZonesCap = "/ISAPI/SecurityCP/Configuration/zones/capabilities"
    Zones = "/ISAPI/SecurityCP/Configuration/zones/"
    ArmStatus = "/ISAPI/SecurityCP/status/armStatus"
    StatusCap = "/ISAPI/SecurityCP/status/capabilities"
    HostStatus = "/ISAPI/SecurityCP/status/host"  
    PeripheralsStatus = "/ISAPI/SecurityCP/status/exDevStatus"  
    ZoneStatus = "/ISAPI/SecurityCP/status/zones"
    BypassZone = "/ISAPI/SecurityCP/control/bypass/"
    RecoverBypassZone = "/ISAPI/SecurityCP/control/Recoverbypass/"
    InterfaceInfo = "/ISAPI/System/Network/interfaces"
    AreaArmStatus = "/ISAPI/SecurityCP/status/armStatus"
    SirenStatus = "/ISAPI/SecurityCP/status/sirenStatus"
    RepeaterStatus = "/ISAPI/SecurityCP/status/repeaterStatus"
    KeypadStatus = "/ISAPI/SecurityCP/status/keypadStatus"
    OutputStatus = "/ISAPI/SecurityCP/status/outputStatus"
    ACPowerStatus = "/ISAPI/SecurityCP/status/acPowerStatus"
    BatteriesStatus = "/ISAPI/SecurityCP/status/batteries"
    HostCapabilities = "/ISAPI/SecurityCP/control/capabilities"
    SystemDeviceInfo = "/ISAPI/System/deviceInfo"
    OutputConfig = "/ISAPI/SecurityCP/Configuration/outputs"
    SirensConfig = "/ISAPI/SecurityCP/Configuration/wirelessSiren"
    OutputControl = "/ISAPI/SecurityCP/control/outputs/{}"
    # Read-only log history. POST XML, no format=json query.
    LogSearch = "/ISAPI/ContentMgmt/logSearch"


class Method:
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"


XML_SERIALIZABLE_NAMES = ["SessionLogin", "userName", "password", "sessionID", "sessionIDVersion"]


XML_SCHEMA = "http://www.hikvision.com/ver20/XMLSchema"
# Log search request namespace used by the panel web UI.
ISAPI_XML_SCHEMA = "http://www.isapi.org/ver20/XMLSchema"
# XML_CMSearchDescription spells the offset tag this way. Keep the missing "i".
LOG_SEARCH_POSITION_TAG = "searchResultPostion"
LOG_SEARCH_META_ROOT = "log.hikvision.com"
LOG_SEARCH_DEFAULT_MAX_RESULTS = 40
LOG_SEARCH_MAX_RESULTS = 40
