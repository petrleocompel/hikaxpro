# Inspect a saved AX Pro alertStream response

Run this offline tool from the repository root with Python 3.9 or later.
It uses only the standard library. It reads a local file or standard input
and never connects to a panel.

```bash
python tools/alertstream_probe.py capture.http
python tools/alertstream_probe.py --json capture.http
python tools/alertstream_probe.py - < capture.http
python tools/test_alertstream_probe.py
```

Supply a saved HTTP response with headers, a multipart body starting at its
boundary, or a single XML or JSON document. The general ISAPI guide §15.3.4
describes a persistent multipart response to
`GET /ISAPI/Event/notification/alertStream` without a query string.
A single document can demonstrate a message shape but cannot show delivery
frequency or event coverage.

## How to read the summary

Check `http_status`, `truncated` and `notes` first. The tool skips the bodies
of HTTP errors. Body-only samples have no HTTP status. Each part receives
one classification. A reported event means that a recognized message type
was present. It does not prove a physical state change or identify its cause.

| Event type | State | Interpretation |
| --- | --- | --- |
| `videoloss` | `inactive` | Documented alertStream heartbeat |
| `heartBeat` | `active` | Matches the subscription heartbeat example. Counted separately by rule. |
| `videoloss` | `active` | Video loss event |
| `cidEvent` | Any | Previously observed on AX Pro over HTTP. The nested type `armAndDisarm` alone cannot distinguish the two transitions. |

Other heartbeat-like pairs remain inconclusive. The general ISAPI event list
includes `PIR`, but a label alone cannot establish that the panel reports
motion while disarmed. The tool distinguishes `cidEvent` and `CIDEvent`
container names. Casing alone does not identify a transport.

The [HTTP sample in HACS issue #143](https://github.com/petrleocompel/hikaxpro_hacs/issues/143#issuecomment-2539078982)
pairs an active `cidEvent` with `CIDEvent.type = zoneAlarmTamper` while armed.
The probe recognizes this nested token and shows the presence of fields
such as `zone`, `system`, `code`, `trigger` and `upload`. Their values remain
private. Repeated messages may describe one event. The label alone cannot
identify a specific cause, confirm disarmed motion or establish when an alarm
cleared. An inactive envelope without a nested type gives no such evidence.

The XML root must be `EventNotificationAlert` for classification.
The documented namespace hosts are `www.isapi.org` and `www.isapi.com`
with path `/ver20/XMLSchema`. The vendor namespace
`http://www.hikvision.com/ver20/XMLSchema` is labeled `vendor_hikvision`.
A JSON array with exactly one object uses that object's fields. Arrays with
multiple objects remain inconclusive to avoid pairing fields across records.

## Privacy

Keep captures outside Git and issue trackers. A capture can contain credentials,
identifiers, images and personal information. The summary includes counts,
sizes and selected protocol labels. The allowlists in
[the parser](../tools/alertstream_probe.py) limit the field paths, media
types, namespaces, versions and event labels shown. Unknown field names and
tokens are omitted. `withheld_field_names` and `withheld_tokens` record
omissions during parsing. Review a summary before sharing it because even
recognized message types can reveal activity.

## Limits and incomplete captures

| Resource | Limit |
| --- | --- |
| Input | 8 MiB |
| HTTP or multipart header block, including its terminator | 64 KiB |
| Parsed part | 1 MiB |
| Parts | 100 |
| XML or JSON walk depth | 6 |
| Array items walked | 20 |
| Reported field paths | 64 |

- A truncated capture can miss events or heartbeats. Interpret its counts
  as lower bounds. A missing closing boundary is common in a short sample.
- The parser accepts `multipart/mixed`, `multipart/form-data` and
  `multipart/x-mixed-replace`. With no part headers it inspects the body.
  Without a part length, boundary text inside a document can split it early.
  A fully captured oversized part with a declared length can be skipped
  while retaining later parts.
- A declared chunked transfer retains complete chunks before an interruption.
  The final zero chunk and any trailers need a terminating blank line.
  An invalid first chunk size prevents decoding. A declared response length
  limits the body and a short response is marked truncated.
- For multiple HTTP exchanges, the parser selects the last response when
  earlier messages have unambiguous lengths or complete chunk framing.
  If the last request has no response, the summary reports
  `http_response_missing`, marks the capture truncated and omits the
  earlier status.
  An apparent second exchange inside an unframed body can cause rejection
  with `http_exchange_unframed`. Save a single response when possible.
- XML with DTD or entity declarations is rejected. Unsupported encodings
  and malformed documents produce diagnostic notes. Deep JSON can reach
  the decoder limit (`json_depth_limited`) or the field walk limit
  (`field_depth_limited`), depending on the Python build.
