# connector-harness

connector-harness reads values from industrial controllers and returns one plain record per
address. It speaks Modbus TCP, EtherNet/IP (Logix), Siemens S7, OPC UA and ABB Robot Web
Services. It only reads. It has no function that writes, forces, downloads or changes a mode.

## Status

- Read-only by design.
- Tested in CI against local simulators and mocks only.
- Not yet tested against a real or virtual controller.
- Try it on your own hardware, and report what you see through the issue tracker.

Read [SAFETY.md](SAFETY.md) before you connect to any equipment.

## Install

The core package has no third-party dependencies. Each connector that needs a protocol
library has an extra:

| Connector | Module | Extra | Library |
|---|---|---|---|
| Modbus TCP | `connector_harness.modbus` | none (standard library) | - |
| EtherNet/IP (Logix) | `connector_harness.enip` | `enip` | pycomm3 |
| Siemens S7 | `connector_harness.s7` | `s7` | python-snap7 |
| OPC UA | `connector_harness.opcua` | `opcua` | asyncua |
| ABB Robot Web Services | `connector_harness.rws` | `rws` | httpx, defusedxml |

Install from the public repository at tag v0.1.3:

```
pip install "connector-harness[opcua] @ git+https://github.com/mpatel1962/FC-connector-harness@v0.1.3"
```

This package is not published on PyPI. A package of the same name on PyPI is not this
project.

To install with every dependency hash-checked instead, clone the repository at tag v0.1.3
and run, from its top directory:

```
pip install --require-hashes --no-deps -r requirements-build.txt
pip install --require-hashes --no-deps --no-build-isolation -r requirements-lock.txt
pip install --no-deps --no-build-isolation .
```

`requirements-lock.txt` pins the full dependency closure with hashes for CPython 3.11 on
Linux. On Python 3.11, asyncua needs wait-for2, which is published only as a source
archive, so pip builds it from source. The build tool, setuptools, is locked with its hash
in `requirements-build.txt`. It is installed first, and the later steps build without
isolation, so pip does not fetch another copy. The OPC UA extra was
tested on Python 3.11; asyncua 1.1.8 could not encode client requests on Python 3.14 in our
checks.

## Use

```python
from connector_harness import ModbusSettings
from connector_harness import modbus

settings = ModbusSettings(host="127.0.0.1", port=502, unit_id=1)
for record in modbus.read(settings, ["hr:0", "co:3", "hr:10:f32"]):
    print(record.address, record.state, record.value)
```

`addresses` holds 1 to 1000 entries; any other count raises `ConfigError`.

Every connector module has the same read function, `read(settings, addresses)`. It returns one record
per address, in the order given, including addresses it could not parse (an address longer
than 256 characters is `unsupported`). Each call opens its own connection and closes it on
every path before it returns; where a call uses a worker thread (EtherNet/IP and OPC UA for
the whole exchange, Siemens S7 for the connect), the worker is joined first. A failed read does not raise: it returns records. Only a
configuration error raises `ConfigError` (or `DependencyMissingError` when the extra is not
installed).

`host` is an IP address or a host name (Siemens S7 takes an IP address only). Host name lookup (DNS) is done by the operating
system and is not bounded by the timeouts below, so use IP addresses where you can.

## The reading record

| Field | Meaning |
|---|---|
| `schema_version` | `1` |
| `source_id` | Scheme, host, port and route of the target (never credentials); for ABB RWS the scheme names the protocol version, for example `rws10+http://192.0.2.10:80` or `rws20+https://192.0.2.10:443` |
| `address` | The address exactly as you gave it |
| `value` | `bool`, `int`, `float`, `str`, `bytes`, or `None` |
| `value_type` | `"bool"`, `"int"`, `"float"`, `"str"`, `"bytes"`, or `"null"` (only when `value` is `None`) |
| `state` | One of the six states below |
| `quality_raw` | The protocol's own quality code when it has one (OPC UA StatusCode), or for ABB RWS `"lstate=simulated"` / `"phstate=invalid"` (when both apply, `lstate` wins). A usable RWS signal with no resource `phstate` is `ok` with `"phstate=absent"`; no resource `lstate` is `failed_read` ("signal state not reported"), because simulation cannot be determined. Otherwise `None`. An unlisted signal name is `failed_read` ("malformed reply") if a list row repeats `name`; at the page cap it stays "signal list truncated". |
| `source_timestamp` | The device timestamp in UTC when the protocol has one (OPC UA), else `None` |
| `received_at` | Client clock, UTC, never before the reply arrived. It can be later for EtherNet/IP and ABB RWS. When no reply arrived, it is the time the record was built. |
| `force_state` | `"unknown"` or `"not_exposed"` |
| `error` | A short fixed message, or `None` |

States:

| State | Meaning | `value` |
|---|---|---|
| `ok` | The device returned a usable value | the value |
| `stale` | The value's source timestamp is older than your `max_age` | the value |
| `missing` | The device says the address does not exist | `None` |
| `failed_read` | Timeout, refused or closed connection, malformed reply, or a value that cannot be used (for example a bool that is not 0 or 1) | `None` |
| `bad_quality` | The server returned a quality that is not Good (OPC UA Bad or Uncertain), or an ABB RWS signal is simulated or its physical state is invalid | `None` |
| `unsupported` | The address is outside the grammar, or the data type is not supported | `None` |

A failed, missing or unsupported read is `None`, never `False` or `0`.

`stale` needs a `max_age` (seconds) in the settings and a source timestamp from the device.
Connectors whose protocol carries no source timestamp (Modbus, EtherNet/IP, S7, RWS) never
return `stale`; `max_age` applies only where a source timestamp exists.

`force_state` is `not_exposed` for Modbus, S7 and EtherNet/IP: this package does not read
force status from those controllers. It is `unknown` for OPC UA and RWS. A value read here
does not tell you whether the point is forced, or what the physical device is doing.

## Timeouts and polling

Defaults: connect timeout 3 s, read timeout 5 s. `None`, `0` and negative timeouts are
rejected. The bounds below have exceptions: the wait for a worker thread after its budget has no upper limit,
and ABB RWS total header time has no limit. An S7 TCP connect blocked in the operating system
holds the call until libsnap7 returns, and then gives `failed_read` (see the S7 row below).
Transport failures (a timeout or a closed
connection) and unparseable replies in the middle of a call make that address and every
later address in the same call `failed_read`.

How each connector bounds a call:

| Connector | Bound |
|---|---|
| Modbus TCP | connect within `connect_timeout`; each request (send and the whole reply) within `read_timeout` |
| EtherNet/IP | total budget `connect_timeout + 2 * read_timeout` per call (opening includes the tag-list upload), followed by the worker wait above |
| Siemens S7 | a plain TCP connect check within `connect_timeout`; the libsnap7 setup and connect with a budget of `connect_timeout + 2 * read_timeout + 1` s (after it, the client is disconnected and the worker thread is joined before the call returns; if disconnecting cannot interrupt libsnap7, for example a TCP connect blocked in the operating system, the call ends only when libsnap7 returns); then libsnap7 send/receive timeouts of `read_timeout` |
| OPC UA | connect within `connect_timeout`; each read within `read_timeout`; total budget `connect_timeout + read_timeout * N + 2` s per call, where N is the number of addresses that fit the grammar, followed by the worker wait above |
| ABB RWS | connect within `connect_timeout`; `read_timeout` limits each network wait while reply headers arrive, but total header time has no limit. A body received or parsed later than `connect_timeout + read_timeout` after the request start is `failed_read`; the call can wait one more `read_timeout`. Bodies are capped at 1 MiB. Requests start at least 50 ms apart per target in one process, including across calls and after logout. |

`poll_interval` is the minimum time between the starts of two reads on the same target.
The default is 5 s for EtherNet/IP and OPC UA, because each of their read calls opens a new
session on the device (and EtherNet/IP uploads the controller's tag list), and 1 s for the
other connectors. Below 0.1 s is rejected. Below 1 s needs `allow_fast_poll=True` and logs a
warning. The poll floor and the lock are per process: two processes do not share them.
Reads on one target in one process are serialised by one lock; host names are compared
without case and IP addresses in canonical form. A host name and an IP address of one device
are two separate targets.

## Address grammars

### Modbus TCP

```
co:<offset>[:bool]                       coil (function code 1)
di:<offset>[:bool]                       discrete input (function code 2)
hr:<offset>[:bool|u16|i16|u32|i32|f32]   holding register (function code 3), default u16
ir:<offset>[:bool|u16|i16|u32|i32|f32]   input register (function code 4), default u16
```

Offsets are 0-based protocol offsets: 0 to 65535 for 16-bit types and `bool`, 0 to 65534
for 32-bit types (a later offset is `unsupported`). 32-bit types read two registers, high
word first. `bool` on a register accepts only 0 or 1. Exception code 02 gives `missing`,
exception code 01 gives `unsupported`, other exception codes give `failed_read`. Only
function codes 1, 2, 3 and 4 are sent.

### EtherNet/IP (Logix)

`Tag`, `Tag.Member` or `Program:Name.Tag`. Array subscripts are not supported. BOOL gives
bool, integer types give int, REAL and LREAL give float, STRING gives str. Structures and
arrays are `unsupported`. A tag the controller does not have is `missing` (pycomm3's
"Tag doesn't exist", or CIP general status 0x05 or 0x04); other CIP errors are
`failed_read`. Opening a
connection runs pycomm3's own identity and tag-list read services, so the controller's tag
list is uploaded on each call; the package itself calls only `read`. To bound reads, the
connector sets the timeout of pycomm3's live socket through a pycomm3 1.2.16 internal; a
pinned test fails if a pycomm3 change moves it.

### Siemens S7

```
%IX<byte>.<bit>  %QX<byte>.<bit>  %MX<byte>.<bit>   bit (bool)
%IW<byte>  %QW<byte>  %MW<byte>                    word: u16 (default), i16, bool
%ID<byte>  %QD<byte>  %MD<byte>                    double word: u32 (default), i32, f32
DB<n>.DBX<byte>.<bit>  DB<n>.DBW<byte>  DB<n>.DBD<byte>
```

Add `:type` to choose a type, for example `DB1.DBD4:f32`. The bit is 0 to 7. The `host`
must be an IP address: libsnap7 does not resolve host names, so a host name is refused when
the settings are built. A data block
that does not exist gives `missing`. The client uses the `basic` connection type by default
(`op` on request) and calls only `read_area`. A private proxy around the snap7 client keeps
every device call in one place for review; it is not a security boundary against other code
running in the same process (see SECURITY.md). On S7-1200 and S7-1500 controllers this connector
needs PUT/GET access, and PUT/GET access also lets any client on the network write. Restrict
that access on the PLC side (for example with the controller's protection level and network
segmentation).

### OPC UA

A NodeId string: `ns=<n>;i=<number>`, `ns=<n>;s=<text>`, `ns=<n>;g=<guid>` or
`ns=<n>;b=<base64>`. Boolean, integer, Float/Double, String and ByteString scalars are read.
DateTime, structures, arrays and other types are `unsupported`. `BadNodeIdUnknown` gives
`missing`; any other status that is not Good gives `bad_quality`.

Security is on by default: policy `Aes128_Sha256_RsaOaep`, mode `SignAndEncrypt`. Accepted
policies are `Basic256Sha256`, `Aes128_Sha256_RsaOaep` and `Aes256_Sha256_RsaPss`.
`Basic128Rsa15` and `Basic256` are refused. You supply the server certificate to trust, the
client certificate, the client private key (a regular file with mode 0600, checked again
before each use) and the application URI that matches the client certificate. Policy `None`
and mode `None` need `allow_insecure=True`. A username and password need mode
`SignAndEncrypt`: they are refused with policy `None` and with mode `Sign`. Mode `Sign`
signs messages but does not encrypt values; it logs a warning. Use a read-only,
least-privilege account on the server. `connector_harness.opcua.create_client_certificate(directory,
application_uri)` can create a self-signed client certificate; it never runs by itself.
The symbolic-link refusal and the 0600 checks on key files use POSIX semantics; on
Windows only the regular-file check applies.

OPC UA source timestamps are UTC by the OPC UA specification. asyncua returns them as
naive datetimes, which this package labels UTC. A session and secure channel are requested
with a lifetime of max(10 s, 2 × (connect + read timeout)).

### ABB Robot Web Services

```
signal:<NAME>     I/O signal (DI/DO give bool, AI/AO give a finite float, GI/GO give int)
panel:ctrlstate   panel:opmode   panel:speedratio
rapid:execstate   rapid:cycle
```

You must choose the protocol version with `rws_version`; there is no auto-detection:

| `rws_version` | Controller | Transport | Authentication | Reply format |
|---|---|---|---|---|
| `"1.0"` | IRC5, RobotWare 6 | plain http on port 80 by default (needs `allow_insecure=True`), or https with `use_https=True` | Digest (default); Basic only over https | XHTML, parsed with defusedxml |
| `"2.0"` | OmniCore, RobotWare 7 | https only, port 443 by default (the port in ABB's samples) | Basic | HAL+JSON (`Accept: application/hal+json;v=2.0`) |

If your controller is an IRC5 with RobotWare 6.x, use `"1.0"`. If it is an OmniCore with
RobotWare 7.x, use `"2.0"`. `rws_version="1.0"` needs `allow_insecure=True` (plain http) or
`use_https=True`. The `host` is an IPv4 address or a host name; RWS does not accept IPv6
addresses, so an IPv6 host is refused.

Values: `panel:ctrlstate` is one of `init`, `motoron`, `motoroff`, `guardstop`,
`emergencystop`, `emergencystopreset`, `sysfail`; `panel:opmode` is one of `INIT`,
`AUTO_CH`, `MANF_CH`, `MANR`, `MANF`, `AUTO`, `UNDEF`. Another value is returned as text only
when it is a plain word of 1 to 32 letters or underscores; anything else is `failed_read`.
The same word rule applies to `rapid:execstate` and `rapid:cycle`. `panel:speedratio` must
be ASCII digits from 0 to 100. Every field is matched exactly as the controller sent it:
no spaces are removed and no case is changed, so `" 75"` is `failed_read`.

Signals: the signal list is read page by page by following only its `next` relations, at
most 20 pages per call. Every `next` relation on a page counts (XHTML `<a>` and `<link>`
with `rel` next in any case, or HAL `_links.next` as one link or a list). XHTML tag names
are matched without case, so `<A>`, `<LINK>`, `<LI>`, `<SPAN>` and `<BASE>` read like their
lowercase forms. Each must have a
link that stays on the scheme, host and port you configured and on the signal list path,
and all must point to the same page. If one does not, the list is refused and every signal
address in that call is `failed_read` ("signal list link refused"), even names already seen
on an earlier page. Each signal's own link must stay on that origin and under
`/rw/iosystem/signals/`. So configure the controller by the same address its links use (for
example, not through address translation that the controller does not know about). A name
that is not in a list that ended with no `next` relation is `missing`, except when a list
row repeats `name`: each name in that row and each requested name that no row holds is
`failed_read` ("malformed reply"), and other names are not affected by that row. When the
20-page limit is reached first, a name that no row holds is `failed_read` ("signal list
truncated"). Each requested signal
found in the list is then read from its own resource (one more request per signal) to get
its value, `lstate` and `phstate`. A simulated signal (`lstate` simulated) or one whose
physical state is invalid (`phstate` invalid) is `bad_quality` with no value: a simulated
signal is not a field reading. An `lstate` other than `simulated` or `not simulated`, or a
`phstate` other than `valid` or `invalid`, is `failed_read`. A signal that the controller
reports as not found (HTTP 400 for 1.0, 404 for 2.0) is `missing`; the same codes on the
list, panel or RAPID paths are `failed_read`. An XHTML reply deeper than 64 levels or with
more than 2000 list items on one page is `failed_read` ("malformed reply"). An AI/AO value
that is not a finite number (for example `"1e309"`) is `failed_read` ("unusable analog
value").

Sessions and load: each read call opens one session. Every request, including a Digest
challenge retry and the final logout, is sent at least 50 ms after the previous one (ABB asks
for at most 20 requests per second). The call ends with `GET /logout` when credentials were
used and the controller answered, unless the call stopped on a 401 or a 503. ABB documents
about 70 sessions per controller and 5 per client IP address; when the controller has no
free session it answers 503. The first 503 stops the call: that address and every later
address are `failed_read` with the same reason ("controller busy or session limit reached";
for 1.0, when a session cookie was already held before that reply, "not authorised"). HTTP
401 also stops the call: every later address is `failed_read` ("not authorised"). This
connector only polls:
it does not use RWS subscriptions or the RWS 2.0 signal search, because both are POST
requests.

Only GET requests are sent. HTTPS certificate checks are always on, with TLS 1.2 or newer;
there is no option to turn them off. The connector builds its own TLS context: it trusts
the CA bundle you give (`ca_bundle`), or else OpenSSL's compiled-in default locations. It
does not use SSL_CERT_FILE, SSL_CERT_DIR or SSLKEYLOGFILE (the key log file is set to none),
and httpx's own environment
settings (proxies, certificates) are off. An OmniCore controller usually has its own
certificate, so give its CA (or the certificate itself) as `ca_bundle`. Basic
authentication is refused over plain http. Use a read-only, least-privilege account.
Redirects are not followed. A body is parsed only on HTTP 200. Compressed replies are
refused. Every reply that is not HTTP 200 is closed before the next request. Transport
failures and unparseable bodies make every later address in the same call `failed_read`.
An unparseable body is one from which the parser yields no document (not well-formed XML,
not a JSON object, over the depth or item cap, DTD or entity refused). A reply that parses
but does not hold exactly one expected item or field fails only that address ("malformed
reply"); later addresses are still read. A body over 1 MiB or past the deadline gives its
own reason ("reply too large" or "timeout").
Session cookie values (`-http-session-`, `http-session`, `ABBCX`) and values that follow a
Cookie or Set-Cookie header name on the same or the next line are masked in log records.

## Credentials and network security

Pass credentials as settings fields. They are held as `Secret` values, are never printed by
`repr()`, and are removed from this package's log lines and error text and from the log
records of the protocol libraries it uses (pycomm3, snap7, asyncua, httpx, httpcore),
including cookies and authorization headers. Settings come only from the objects you pass
in.

Importing the package installs a process-wide logging hook: it wraps
`logging.Logger.handle`, so that log records from this package's logger and from the
protocol libraries' loggers have registered secrets masked before any filter or handler
sees them. Records from other loggers pass through unchanged.

The protocol libraries may also log their own error text under their own logger names
(`pycomm3`, `snap7`, `asyncua`, `httpx`). Records never carry that text; configure those
loggers as you need.

Some of that output names your devices. httpx logs each request URL (host, port and path) at
INFO; python-snap7 and asyncua log the target host at INFO. In production, set the `httpx`,
`httpcore`, `pycomm3`, `snap7` and `asyncua` loggers to WARNING or higher, for example
`logging.getLogger("httpx").setLevel(logging.WARNING)`.

Redaction masks each secret in the forms a library may print it: as given, URL-quoted,
inside a Python `repr` of a string or of its bytes, `unicode_escape`d, and JSON-escaped. A
secret (or one of those forms) of 8 or more characters is masked wherever it appears. A
shorter one is masked only where it stands as a whole token, not inside a longer word, so
that a short password does not mask ordinary words; use passwords of 8 or more characters.

Modbus TCP, EtherNet/IP and S7 are plaintext protocols with no authentication: anyone on
the network path can read or change the traffic. Keep these devices on a segmented control
network.

## Licence

connector-harness is licensed under the Apache License 2.0 (see LICENSE and NOTICE). The
optional protocol libraries are not part of this package and are not vendored or modified:
asyncua is LGPL; python-snap7 is MIT and bundles the native libsnap7 library, which is LGPL;
pycomm3, httpx and defusedxml have their own licences. You install them yourself through the
extras.

## Roadmap

These items are planned, without dates, and are not commitments.

- Planned: Fanuc robot (read-only)
- Planned: MQTT / Sparkplug B subscriber (read-only, subscribe only; publishes nothing, including NCMD, DCMD, NBIRTH, DBIRTH, DDATA, and STATE)
- Planned (v0.2): read-only MCP server over the harness (read tools only; the poll floor applies to agent calls)
