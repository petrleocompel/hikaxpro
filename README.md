# Hikvision AX Pro ISAPI Integration

Wrapper for hikvision ax pro alarm kit ISAPI commands.

## Installation

Use the package manager [pip](https://pip.pypa.io/en/stable/) to install hikaxpro.

```bash
pip install hikaxpro
```

## V3 beta usage

The following example targets the v3 prerelease. Install a local build with
`python -m pip install .` from this checkout. See the [migration guide](docs/V3.md)
for compatibility changes, supported reads and Home Assistant adoption.

```python
from hikaxpro import HikAxPro, errors

panel = HikAxPro("{host}", "{username}", "{password}", timeout=10)
try:
    panel.connect_or_raise()
    status = panel.host_status()
except errors.LockedOut as exc:
    print("Sign-in locked", exc.retry_after)
except errors.BadCredentials:
    print("Check the configured account")
except errors.Unreachable:
    print("Panel connection failed")
except errors.HikAxProError as exc:
    print(type(exc).__name__)
```

For boolean sign-in checks, `connect()` remains available. Use
`request_checked()` when a low-level caller needs typed HTTP and ISAPI errors.
Keep session data and raw responses out of logs.

## Log history

Use `log_search()` to read one page of log entries on demand. The client
sends an XML query to `POST /ISAPI/ContentMgmt/logSearch`. Regular status
updates make no log requests.

Pass the panel's local wall clock as naive datetimes with whole seconds
or strings like `2024-01-01 09:00:00`. The client appends `Z` as the web UI
does, without converting to UTC. The device's interpretation of time zones
still needs verification. Each request asks for 1 to 40 entries.

When `page.more` is true, reuse the time range and filters and supply
`search_id=page.search_id` and `search_result_position=page.next_search_position`.
The position advances by the number of entries received. An empty successful
`MORE` page raises `LogSearchError` to prevent an endless loop. Treat entries
as private. They may include operator names, addresses and free text.

One first-page request succeeded on a DS-PWA96-M-WE running V1.2.9 build
230711. Further pages and filters have only been tested with synthetic XML.

```python
from datetime import datetime
from hikaxpro import HikAxPro

panel = HikAxPro("{host}", "{username}", "{password}")
if not panel.connect():
    raise RuntimeError("Panel login failed")
page = panel.log_search(
    datetime(2024, 1, 1, 0, 0, 0),
    datetime(2024, 1, 1, 23, 59, 59),
    search_result_position=0,
    max_results=40,
)
```
