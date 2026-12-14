# AX Pro ISAPI coverage and library plan

Start with the existing `host_status()` and `peripherals_status()` responses.
They already carry panel diagnostics and remote battery information. The first
consumer changes can ship against hikaxpro 2.3.1 without adding requests.

## Evidence and scope

| Sample | Model | Firmware | Hardware | Successful reads |
| --- | --- | --- | --- | --- |
| A | DS-PWA96-M-WE | V1.2.9 build 230711 | `0x1000` | 9 of 9 |
| B | DS-PWA96-M2H-WE | V1.2.9 build 230711 | `0x1000` | 9 of 9 |

The samples are summaries of authenticated browser GETs. They preserve field
names, types, selected model and detector identifiers and capability values.
Arrays collapse identical shapes. A nonempty array proves presence but gives
no reliable device count. Scalar placeholders such as `<boolean>` carry no live
value. Use synthetic values in tests. No other firmware or login role was
compared. Configuration and control operations were outside the capture.

The tables distinguish three sources of evidence.

- **A+B** means HTTP 200 and the named response structure on both panels.
- **Guide** means the Security Control SDK Developer Guide V6.1.5.X
  (20220311 HTML edition). Its URI pages specify methods and response names.
- **UI** means a route or call site in the supplied web client. The route
  registry is in `default~root-application_chunk.eb978459b1d446ce12f7.js`.
  Client code can cover other products. A registered URL alone establishes
  neither the HTTP method nor successful use on either sample.

The inventory covers the nine captured reads and the status routes found in
these sources. See [endpoint constants](../src/consts.py) and the
[Python client](../src/hikaxpro.py) at baseline `074914e`.

## Captured reads

Use `/ISAPI/SecurityCP/` before each relative path and `?format=json` after it.
The absolute device information path returns XML without this query.

| GET path | A+B root | Python 2.3.1 |
| --- | --- | --- |
| `/ISAPI/System/deviceInfo` | `DeviceInfo` | `SystemDeviceInfo` constant |
| `capabilities` | `SecurityCPCap` | `Caps` constant |
| `status/capabilities` | `HostStatusCap` | `StatusCap` constant |
| `Configuration/capabilities` | `HostConfigCap` | `ConfCap` constant |
| `control/capabilities` | `HostControlCap` | `HostCapabilities` constant |
| `status/host` | `AlarmHostStatus` | `host_status()` |
| `status/exDevStatus` | `ExDevStatus` | `peripherals_status()` |
| `status/zones` | `ZoneList` | `zone_status()` |
| `status/subSystems` | `SubSysList` | `subsystem_status()` |

### What the capabilities tell us

[All reported Boolean fields](capability-flags.csv) are keyed by their full
JSON path. The file contains 141 reported values for A and 142 for B. It keeps
`absent` distinct from `false`. A true flag declares a feature, which can still
depend on permissions, configuration and installed hardware.

| Field | A | B |
| --- | --- | --- |
| `SecurityCPCap.localAccessModuleType.@opt` | absent | `["localTransmitter"]` |
| `HostConfigCap.isSptLocalTransmitterDetectorReboot` | false | true |
| `HostConfigCap.isNotSptLocalTransmitterDetectorParallel` | absent | true |

These are all visible differences in the four summarized capability responses.
Preserve the negative wording of the third flag. The status and control
summaries match. Both declare 32 partitions, 96 wireless zones and 34 detector
model options. These describe capacity and options. Both report
`HostStatusCap.isSptRemoteStatus`, `isSptExDev`, `isSptAllHost` and
`isSptAllHostByCond`. Both omit `HostControlCap.isSptSirenCtrl` even though
`HostStatusCap.isSptSirenMod` is true. Keep status and control support separate.

### How much can one host read replace?

Under `AlarmHostStatus`, both samples have `HostStatus`, `CommuniStatus`,
`BatteryList`, `ExDevStatus`, `ZoneList`, `SubSysList` and an empty `IPCZoneList`.

| Comparison with direct read | Observation | Consequence |
| --- | --- | --- |
| `ExDevStatus` | Same summarized structure on A and B as each panel's direct response | First candidate for reuse. Check actual values and freshness before dropping a read. |
| `SubSysList[].SubSys` | Direct response adds `delayTime` on both | Keep the direct read for clients using delays. |
| `ZoneList[].Zone` | A's direct glass-break input includes `pulseNum` and `timeout` missing from the host copy. B's summaries match. | Preserve the direct zone API. |
| `BatteryList[].Battery` | Both include `id`, `status`, `percent`, `voltage` | Compare units and values with the standalone response before substitution. |
| `HostStatus.ACConnect` | Boolean on both | Compare with standalone AC status. The guide describes `ACPowerStatus.connect` as a string. |

The browser also uses a conditional POST to `status/host`. In chunk 6,
`getDevStatus` selects `hostStatus`, `battery` and `communiStatus` under
`AlarmHostStatusCond`. The guide documents this query. Neither sample contains
a POST. A filtered read may reduce payload size for diagnostics but cannot
supply omitted sections.

## Additional status routes to validate

All paths below are relative to `/ISAPI/SecurityCP/status/` and use JSON.
None of these method and path combinations was measured in A or B. Existing
methods or constants show client coverage only.

| Path | Method evidence | Current coverage or question |
| --- | --- | --- |
| `acPowerStatus` | Guide GET | HACS reads directly. Check `ACPowerStatus.connect` vs legacy shapes. |
| `batteries` | Guide GET | `BatteriesStatus` constant. Compare with host battery data. |
| `communication` | Guide GET, UI chunk 6 | Check if it adds useful fields to `CommuniStatus`. |
| `hostItself` | Guide GET | Compare standalone `HostStatus` with the nested object. |
| `remoteStatus` | UI chunk 13, `WSDK_GetDeviceConfig` | UI reads `RemoteList[].Remote.charge`. The aggregate already has it. |
| `cardReaderStatus` | Guide GET, UI chunk 4 | Obtain a populated example before adding typed fields. |
| `outputModStatus` | Guide GET | Output modules and individual outputs have different lists. |
| `transmitterStatus` | Guide `HostStatusCap` reference, UI chunk 22 | Verify separately from local wired channels. |
| `extensionModuleStatus` | Guide GET, UI chunk 22 | Look for `ExtensionList`, absent in A and B. |
| `keypadStatus`, `repeaterStatus`, `sirenStatus` | Guide GET | Existing `keypad_status()`, `repeater_status()`, `siren_status()`. |
| `sirenStatus/search` | UI chunk 2 explicitly uses POST | Separate search route. Verify paging before adding support. |
| `subSystems/search` | UI route `subSysStatusSearch` | Method and result shape still open. |
| `armStatus` | Guide POST | `get_area_arm_status()` returns a scalar. |
| `systemFault` | Guide POST | Verify the query contract before modeling results. |
| `outputStatus` | Guide POST, UI chunk 13 | `OutputStatus` constant. HACS has a search helper. |
| `host`, `zones` | Guide POST | Conditional queries differ from the captured GETs. |

## Event history and live updates

Both panels declare `SecurityCPCap.isSptLogSearch`. UI chunk 10 uses
`POST /ISAPI/ContentMgmt/logSearch` with XML `CMSearchDescription` and reads
`searchMatchItem` entries. The UI uses `log.hikvision.com` for the general
log query outside the receiver branch. The synchronous client exposes that
query through `log_search()`, which returns one page per call. The position
element is spelled `searchResultPostion` in both the UI and the guide's
`XML_CMSearchDescription`.

A separate read-only check on A returned HTTP 200 for a 24-hour query
with `maxResults=3`. All three entries had a time and a metadata ID, and
the response indicated `MORE`. The check stopped after one page. No entries
were retained. Time zone interpretation, continuation, filters and behavior
on B remain unverified on hardware. The client advances by the actual page
length to avoid skipping entries on short pages. The UI advances by its
configured page size.

The WebSocket code in the common bundle requires both
`deviceType == "NetworkReceiver"` and `isSupportAlarmInfoSearch` from the
configuration capabilities. The latter key is absent on both panels.
The UI alias `SecurityCPCap` here maps to `Configuration/capabilities`,
whereas the alias `securityCP` maps to the top-level `capabilities` route.
Keep the documented HTTP stream independent of the receiver's UI code.

## Offline firmware comparison

Both local HIA H13 EN STD V1.2.9 ZIP archives passed CRC checks. Each
contained a single `digicap.dav`. The identifiers below refer to that inner
file. They allow comparison of copies and do not authenticate the publisher.

| Archive build | Bytes | SHA-256 of digicap.dav |
| --- | ---: | --- |
| 231207 | 21,365,264 | `0e0b4240f3c1b0e6645c67b38ceff64b19003d7ddf36ea72c066b7a03b83b9a4` |
| 240621 | 21,561,872 | `8b1d100dca7a6057cf2e3e32662b158577bf703a1943f11e79cde8235aa5d140` |

Both packages differ from the installed build 230711. Neither inner file
opened as an archive with 7-Zip. A plain byte search found no readable
`infoWorker`, `alertStream`, `ISAPI/` or `Common/static` strings.
The packaging prevents conclusions about embedded routes or assets from
these checks. No image was installed or executed.

## Delivery order

1. **Capability reads.** Add separate methods for the four capability roots
   through the existing JSON request helper. Keep raw dictionaries and unknown
   keys. Let consumers request only what they use and cache per session or setup.
   Test exact URI casing, one format parameter, missing flags, false flags,
   non-200 responses and malformed bodies. Keep the existing status methods
   and their return shapes stable.
2. **Host data and optional reads.** Add synthetic tests for both host shapes,
   empty and missing lists and a partial conditional response. Keep the raw
   wrapper. Only add standalone helpers when the comparison above demonstrates
   missing information or a necessary fallback. Verify request count and
   response size independently.
3. **Peripherals.** Cover remotes first. Separate device IDs from list positions.
   Test local channels without a model, unknown device types and multiple
   variants in one response. Add examples for readers, transmitters and output
   modules once populated samples exist.
4. **Events.** Prioritize the HTTP stream at
   `/ISAPI/Event/notification/alertStream` in the general ISAPI guide §15.3.4.
   Verify event coverage, framing,
   cancellation and reconnect behavior before proposing a streaming API.
   Keep the synchronous polling interface available.

For each new observation, record the model, build, method, response root,
optional fields and evidence source. Keep private captures, identifiers,
network names, user associations and vendor bundles outside the repository.
The restricted device shell is unnecessary for these comparisons.
