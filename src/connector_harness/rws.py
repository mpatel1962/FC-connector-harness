"""Read-only ABB Robot Web Services connector (GET only, polling only).

``RwsSettings.rws_version`` selects the protocol: ``"1.0"`` (IRC5, RobotWare 6) or
``"2.0"`` (OmniCore, RobotWare 7). There is no auto-detection.

Address grammar::

    signal:<NAME>        I/O signal, NAME is 1-64 characters of [A-Za-z0-9_]
    panel:ctrlstate      controller state (str)
    panel:opmode         operating mode (str)
    panel:speedratio     speed ratio in percent (int, 0-100)
    rapid:execstate      RAPID execution state (str)
    rapid:cycle          RAPID cycle mode (str)

Per version:

- 1.0 asks for the default XHTML form and parses it with defusedxml only. 2.0 sends
  ``Accept: application/hal+json;v=2.0`` and parses JSON only.
- Controller state is ``/rw/panel/ctrlstate`` (1.0) or ``/rw/panel/ctrl-state`` (2.0). The
  RAPID cycle field is ``cycle`` (1.0) or ``rapidexeccycle`` (2.0).
- A single signal that does not exist is HTTP 400 (1.0) or 404 (2.0): ``missing``. The same
  codes on the list, panel or RAPID paths are ``failed_read``.

Field values are matched raw: no field is stripped or case-folded before its value rule.

Signals: the signal list ``/rw/iosystem/signals`` is read page by page, following only
``next`` relations (``rel`` compared without case; XHTML ``<a>`` and ``<link>``, HAL
``_links.next`` as an object or a list). Every ``next`` relation on a page must have a
string link that stays on the configured scheme, host and port and on the signal list path,
and all of them must point to the same page; otherwise the list is refused and every signal
address in the call is ``failed_read`` ("signal list link refused"). At most 20 pages are
read, including the first. A name that is not in a list that ended with no ``next``
relation is ``missing``, except when a list row repeats ``name``: each name in that row
and every unlisted name is ``failed_read`` ("malformed reply"). Other names are unaffected.
When the 20-page cap is reached, an unlisted name stays ``failed_read`` ("signal list
truncated"). A list row repeating ``type`` fails its signal. For each requested signal found in the list, its own resource (the item's
``self`` link, same origin, under ``/rw/iosystem/signals/``) is read once. Values come from
``lvalue`` by signal type: DI/DO give bool (only "0" or "1"), AI/AO give a finite float
(an overflow such as "1e309" is ``failed_read`` "unusable analog value"), GI/GO give
int; any other type is ``unsupported``. A signal whose ``lstate`` is ``simulated`` or whose
``phstate`` is ``invalid`` is ``bad_quality`` with no value, and ``quality_raw`` holds
``"lstate=simulated"`` or ``"phstate=invalid"`` (``lstate`` wins when both apply): a
simulated signal is not a field reading. An ``lstate`` or ``phstate`` outside its documented
values is ``failed_read``. Value and state fields come only from the resource. Missing
``lvalue`` is ``failed_read`` ("malformed reply"); missing ``lstate`` is ``failed_read``
("signal state not reported"), because simulation cannot be determined. A usable value
with no ``phstate`` is ``ok`` with ``quality_raw="phstate=absent"``; a simulated signal
still has ``quality_raw="lstate=simulated"``. Type falls back to the list only when absent
from the resource; differing reported types fail. Repeated in-scope fields, or direct
value spans containing child elements, fail that address as "malformed reply".

Requests: GET only. The transport spaces every request at least 50 ms after the previous
one per target in this process, including across calls, a Digest challenge retry and ``/logout``. One session per call,
and a final ``GET /logout`` when credentials were used, the controller answered, and the
call did not stop on a 401 or a 503. Redirects are not followed. A body is parsed only on
HTTP 200; every other reply is closed before the next request. Each reply body is streamed
with a 1 MiB cap and must arrive, and be parsed, within ``connect_timeout + read_timeout``
of the request start. XHTML parsing reads only the direct ``span`` and ``a`` children of
each top-level ``li``, and refuses a document deeper than 64 levels or a page with more than
2000 items. 401 stops the call: every later address is ``failed_read`` "not authorised". The
first 503 stops the call: every later address carries the same reason. Transport failures
and unparseable bodies make every later address in the same call ``failed_read``. An
unparseable body is one from which the parser yields no document (not well-formed XML, not
a JSON object, over the depth or item cap, DTD or entity refused). A parsed document without
exactly one expected item or field is a shape mismatch: it fails only that address
("malformed reply") and later addresses are still read. A body that passes the size cap or
the deadline while it is read is ``failed_read`` with that limit's own reason ("reply too
large", "timeout", "compressed reply refused"), and later addresses are ``failed_read``.
XHTML tag names (``a``, ``link``, ``li``, ``span``, ``base``) are matched without case.

TLS: the connector builds its own context (TLS 1.2 or newer, certificate and host name
checks on, no key log file). It trusts ``ca_bundle`` when given, else OpenSSL's compiled-in
default locations; it does not use SSL_CERT_FILE, SSL_CERT_DIR or SSLKEYLOGFILE, and httpx's
own environment settings are off.
"""

from __future__ import annotations

import json
import math
import os
import re
import ssl
import time
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

from ._errors import ConfigError, DependencyMissingError
from ._record import ReadingRecord, make, utc_now
from ._redact import install_log_redaction
from ._settings import RwsSettings, host_key
from ._target import check_addresses, parse_all, target_session

FORCE_STATE = "unknown"
MAX_PAGES = 20
MAX_BODY_BYTES = 1 << 20
MAX_XML_DEPTH = 64
MAX_ITEMS_PER_PAGE = 2000
MIN_REQUEST_GAP = 0.05  # seconds between requests per target in this process

PATH_SIGNALS = "/rw/iosystem/signals"
PATH_OPMODE = "/rw/panel/opmode"
PATH_SPEEDRATIO = "/rw/panel/speedratio"
PATH_EXECUTION = "/rw/rapid/execution"
PATH_LOGOUT = "/logout"
PATH_CTRLSTATE = {"1.0": "/rw/panel/ctrlstate", "2.0": "/rw/panel/ctrl-state"}

SCALAR_PATHS = {
    version: {
        "ctrlstate": PATH_CTRLSTATE[version],
        "opmode": PATH_OPMODE,
        "speedratio": PATH_SPEEDRATIO,
        "execution": PATH_EXECUTION,
    }
    for version in ("1.0", "2.0")
}
READ_PATHS = {
    version: frozenset(paths.values()) | {PATH_SIGNALS} for version, paths in SCALAR_PATHS.items()
}
ACCEPT = {"1.0": "application/xhtml+xml", "2.0": "application/hal+json;v=2.0"}
CYCLE_FIELD = {"1.0": "cycle", "2.0": "rapidexeccycle"}

# Documented value sets. A value outside them is still returned (state ok) when it is a
# plain word of 1-32 letters or underscores; anything else is failed_read.
CTRLSTATE_VALUES = ("init", "motoron", "motoroff", "guardstop", "emergencystop", "emergencystopreset", "sysfail")
OPMODE_VALUES = ("INIT", "AUTO_CH", "MANF_CH", "MANR", "MANF", "AUTO", "UNDEF")
SIGNAL_TYPES = ("DI", "DO", "AI", "AO", "GI", "GO")
LSTATE_VALUES = ("simulated", "not simulated")
PHSTATE_VALUES = ("valid", "invalid")

REASON_BUSY = "controller busy or session limit reached"
REASON_NOT_AUTHORISED = "not authorised"

# Login is not a POST in this connector: the allow-list of POST URLs is empty.
LOGIN_POST_ALLOW_LIST: frozenset = frozenset()

_SIGNAL_RE = re.compile(r"^signal:([A-Za-z0-9_]{1,64})$")
_PERCENT_RE = re.compile(r"[0-9]{1,3}")
_WORD_RE = re.compile(r"[A-Za-z_]{1,32}")
_FLOAT_RE = re.compile(r"[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?")
_INT_RE = re.compile(r"[+-]?[0-9]{1,20}")
_LIST_QUERY_RE = re.compile(r"[A-Za-z0-9_=&.\-]{0,256}")
_SIGNAL_RESOURCE_RE = re.compile(r"/rw/iosystem/signals(/[A-Za-z0-9_\-]{1,64}){1,3}")
_SCALARS = {
    "panel:ctrlstate": ("ctrlstate", "pnl-ctrlstate", "ctrlstate"),
    "panel:opmode": ("opmode", "pnl-opmode", "opmode"),
    "panel:speedratio": ("speedratio", "pnl-speedratio", "speedratio"),
    "rapid:execstate": ("execution", "rap-execution", "ctrlexecstate"),
    "rapid:cycle": ("execution", "rap-execution", None),  # field per version: CYCLE_FIELD
}
_DEADLINE_KEY = "connector_harness.deadline"


def parse_address(text: str) -> Optional[tuple]:
    match = _SIGNAL_RE.match(text)
    if match:
        return ("signal", match.group(1))
    if text in _SCALARS:
        return ("scalar", text)
    return None


def allowed_target(version: str, target: str) -> bool:
    """True for the request targets this connector may send (path plus optional query)."""
    path, _, query = target.partition("?")
    if path == PATH_SIGNALS:
        return bool(_LIST_QUERY_RE.fullmatch(query))
    if query:
        return False
    if path in READ_PATHS[version]:
        return True
    return bool(_SIGNAL_RESOURCE_RE.fullmatch(path))


def _load():
    httpx = element_tree = None
    try:
        import httpx  # type: ignore[no-redef]
        from defusedxml import ElementTree as element_tree  # type: ignore[no-redef]
    except ImportError:
        httpx = element_tree = None
    if httpx is None or element_tree is None:
        raise DependencyMissingError("the rws connector needs the 'rws' extra (httpx, defusedxml)")
    install_log_redaction()  # idempotent; restores the hook if something replaced it
    return httpx, element_tree


class _Fail(Exception):
    def __init__(self, state: str, reason: str) -> None:
        super().__init__(reason)
        self.state = state
        self.reason = reason


class _BodyLimit(Exception):
    """Raised while streaming a reply body that is too large or too late."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Doc:
    """One parsed reply: items selected later by ``_type``, every ``next`` link, document base.

    ``next_links`` holds one entry per ``next`` relation found; an entry is the raw link
    value, or None when the relation has no usable string link.
    """

    def __init__(self, items: list, next_links: list, base: Optional[str]) -> None:
        self.items = items
        self.next_links = next_links
        self.base = base


class _Pacer:
    """At least MIN_REQUEST_GAP between request starts per target in this process."""

    def __init__(self) -> None:
        self._last: Optional[float] = None

    def wait(self) -> None:
        if self._last is not None:
            wait = self._last + MIN_REQUEST_GAP - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        self._last = time.monotonic()


# Accessed while target_session holds the target's lock; different targets never wait
# on each other's request pacing. The last logout remains part of the same history.
_PACERS: dict = {}


def _capped_transport(httpx: Any, inner: Any, request_budget: float, pacer: Optional[_Pacer] = None) -> Any:
    """Wrap a transport: GET only, paced at the wire, every reply body capped at 1 MiB and a
    deadline. Every request passes here, including a Digest challenge retry and /logout."""
    pacer = pacer if pacer is not None else _Pacer()

    class CappedStream(httpx.SyncByteStream):
        def __init__(self, response: Any, deadline: float) -> None:
            self._response = response
            self._deadline = deadline

        def __iter__(self):
            total = 0
            # A response built from in-memory bytes is already loaded; a network response
            # is streamed chunk by chunk.
            if self._response.is_stream_consumed:
                chunks = iter([self._response.content])
            else:
                chunks = self._response.iter_raw()
            for chunk in chunks:
                total += len(chunk)
                if total > MAX_BODY_BYTES:
                    raise _BodyLimit("reply too large")
                if time.monotonic() > self._deadline:
                    raise _BodyLimit("timeout")
                yield chunk

        def close(self) -> None:
            self._response.close()

    class CappedTransport(httpx.BaseTransport):
        def handle_request(self, request: Any) -> Any:
            if request.method != "GET":
                raise _BodyLimit("refused: only GET is sent")
            pacer.wait()
            deadline = time.monotonic() + request_budget
            response = inner.handle_request(request)
            encoding = response.headers.get("content-encoding", "identity").strip().lower()
            if encoding not in ("", "identity"):
                # A compressed body could expand far beyond the cap once decoded.
                response.close()
                raise _BodyLimit("compressed reply refused")
            extensions = dict(response.extensions)
            extensions[_DEADLINE_KEY] = deadline
            return httpx.Response(
                status_code=response.status_code,
                headers=response.headers,
                stream=CappedStream(response, deadline),
                extensions=extensions,
            )

        def close(self) -> None:
            inner.close()

    return CappedTransport()


class _Session:
    """The only object that talks HTTP. It sends GET on the allowed targets and nothing else.

    With the GET-only transport wrapper, this is a review aid, not a security boundary:
    any Python code in the same process can reach the client.
    """

    def __init__(self, client: Any, httpx: Any, element_tree: Any, settings: RwsSettings) -> None:
        self._client = client
        self._httpx = httpx
        self._et = element_tree
        self.version = settings.rws_version
        self.base_url = settings.base_url
        self._scheme = "https" if settings.use_https else "http"
        self._host = host_key(settings.host)
        self._port = settings.port
        self._budget = settings.connect_timeout + settings.read_timeout
        self.broken = False
        self.answered = False
        self.stop_reason: Optional[str] = None  # set by a 401 or a 503: the call stops

    def has_cookie(self) -> bool:
        try:
            return len(self._client.cookies) > 0
        except Exception:  # noqa: BLE001 - treated as no session cookie
            return False

    def _stop(self, reason: str) -> _Fail:
        self.stop_reason = reason
        self.broken = True
        return _Fail("failed_read", reason)

    def get(self, target: str, single: bool = False) -> _Doc:
        if not allowed_target(self.version, target):
            raise ConfigError("path is not a frozen read path")
        if self.stop_reason is not None:
            raise _Fail("failed_read", self.stop_reason)
        if self.broken:
            raise _Fail("failed_read", "connection unusable")
        httpx = self._httpx
        # Whether a session cookie is held is decided from the jar BEFORE this reply.
        had_cookie = self.has_cookie()
        fallback_deadline = time.monotonic() + self._budget + MIN_REQUEST_GAP
        response = None
        reason = "connection failed"
        try:
            response = self._client.get(target)
        except httpx.TimeoutException:
            reason = "timeout"
        except _BodyLimit as exc:
            reason = exc.reason
        except Exception:  # noqa: BLE001 - transport and protocol errors, no vendor text
            reason = "connection failed"
        if response is None:
            self.broken = True
            raise _Fail("failed_read", reason)
        self.answered = True
        status = response.status_code
        deadline = fallback_deadline
        body: Optional[bytes] = None
        limit: Optional[str] = None
        try:
            deadline = float(response.extensions.get(_DEADLINE_KEY, fallback_deadline))
            if status == 200:
                body = response.content or b""
        except _BodyLimit as exc:  # size cap, deadline or encoding hit while the body is read
            limit = exc.reason
            body = None
        except Exception:  # noqa: BLE001 - an unreadable body is a malformed reply
            body = None
        finally:
            # Close every reply (non-200 included) before the next request.
            try:
                response.close()
            except Exception:  # noqa: BLE001
                pass
        if limit is not None:
            # Raised outside the handler: same reason and same broken session as a limit
            # raised from client.get.
            self.broken = True
            raise _Fail("failed_read", limit)
        v1 = self.version == "1.0"
        if status == 200:
            doc = None if body is None else self._parse(body)
            if time.monotonic() > deadline:
                self.broken = True
                raise _Fail("failed_read", "timeout")
            if doc is None:
                self.broken = True
                raise _Fail("failed_read", "malformed reply")
            return doc
        if single and status == (400 if v1 else 404):
            raise _Fail("missing", "signal not found")
        if status == 401:
            raise self._stop(REASON_NOT_AUTHORISED)
        if status == 503:
            if v1 and had_cookie:
                raise self._stop(REASON_NOT_AUTHORISED)
            raise self._stop(REASON_BUSY)
        if status == 406 and not v1:
            raise _Fail("failed_read", "format not accepted")
        raise _Fail("failed_read", "http status %d" % status)

    def logout(self) -> None:
        try:
            response = self._client.get(PATH_LOGOUT)
            response.close()
        except Exception:  # noqa: BLE001 - best effort; the body and errors are ignored
            pass

    def resolve(self, doc: _Doc, href: object) -> Optional[str]:
        """Resolve a link from a reply. Returns ``path[?query]`` on the configured origin, or
        None when the link leaves that origin or cannot be parsed. Links are used raw (no
        whitespace is removed)."""
        if not isinstance(href, str) or not href or len(href) > 2048:
            return None
        parts = None
        try:
            base = self.base_url + "/"
            if isinstance(doc.base, str) and doc.base:
                base = urljoin(base, doc.base)
            parts = urlsplit(urljoin(base, href))
            port = parts.port
        except ValueError:
            parts = None
        if parts is None:
            return None
        scheme = (parts.scheme or "").lower()
        if scheme != self._scheme or "@" in parts.netloc or parts.hostname is None:
            return None
        if port is None:
            port = 443 if scheme == "https" else 80
        if host_key(parts.hostname) != self._host or port != self._port:
            return None
        return parts.path + ("?" + parts.query if parts.query else "")

    def _parse(self, body: bytes) -> Optional[_Doc]:
        if self.version == "2.0":
            return _json_doc(body)
        return _xml_doc(self._et, body)


def _types(item: dict) -> list:
    return str(item.get("_type") or "").lower().split()


def _hal_links(links: object, rel: str) -> Optional[list]:
    """Every link value of one HAL relation (key compared without case), or None when the
    relation is absent. A value that is not a string link becomes None in the list."""
    if not isinstance(links, dict):
        return None
    found = None
    for key, entry in links.items():
        if not isinstance(key, str) or key.lower() != rel:
            continue
        found = found if found is not None else []
        entries = entry if isinstance(entry, list) else [entry]
        if not entries:
            found.append(None)  # an empty relation is still a relation: refused
        for one in entries:
            href = one.get("href") if isinstance(one, dict) else None
            found.append(href if isinstance(href, str) else None)
    return found


def _single_href(links: object, rel: str) -> Optional[str]:
    values = _hal_links(links, rel)
    if values and len(values) == 1:
        return values[0]
    return None


class _Fields(dict):
    """Raw item fields with structural evidence kept outside the reply's key space."""

    def __init__(self, pairs=(), keep_first: bool = False) -> None:
        super().__init__()
        self.repeated: set = set()
        self.children: set = set()
        self.names: list = []
        for key, value in pairs:
            if key in self:
                self.repeated.add(key)
            if key == "name":
                self.names.append(value)
            if not keep_first or key not in self:
                self[key] = value


def _check_fields(item: _Fields, fields: tuple) -> None:
    if any(field in item.repeated or field in item.children for field in fields):
        raise _Fail("failed_read", "malformed reply")


def _json_doc(body: bytes) -> Optional[_Doc]:
    payload = None
    try:
        payload = json.loads(body.decode("utf-8"), object_pairs_hook=_Fields)
    except Exception:  # noqa: BLE001 - not JSON (also too deeply nested)
        payload = None
    if not isinstance(payload, dict):
        return None
    links = payload.get("_links")
    containers = []
    embedded = payload.get("_embedded")
    if isinstance(embedded, dict):
        containers.extend(value for value in embedded.values() if isinstance(value, list))
    if isinstance(payload.get("state"), list):
        containers.append(payload["state"])
    items = []
    for container in containers:
        for raw in container:
            if not isinstance(raw, dict):
                continue
            item = raw
            self_href = _single_href(raw.get("_links"), "self")
            if self_href is not None:
                item["_self"] = self_href
            items.append(item)
            if len(items) > MAX_ITEMS_PER_PAGE:
                return None
    return _Doc(items, _hal_links(links, "next") or [], _single_href(links, "base"))


def _rel_tokens(elem: Any) -> list:
    rel = elem.attrib.get("rel")
    return rel.lower().split() if isinstance(rel, str) else []


def _li_item(elem: Any) -> dict:
    """One list item: only the direct ``span`` and ``a`` children are read, values raw."""
    pairs = [("_type", elem.attrib.get("class") or ""), ("_title", elem.attrib.get("title") or "")]
    children = set()
    for child in elem:
        child_tag = _local(child.tag)
        if child_tag == "span":
            key = child.attrib.get("class") or ""
            if key:
                pairs.append((key, child.text if child.text is not None else ""))
                if len(child):
                    children.add(key)
        elif child_tag == "a" and "self" in _rel_tokens(child):
            pairs.append(("_self", child.attrib.get("href")))
    item = _Fields(pairs, keep_first=True)
    item.children = children
    return item


def _xml_doc(element_tree: Any, body: bytes) -> Optional[_Doc]:
    if not body.strip():
        return None
    root = None
    try:
        root = element_tree.fromstring(body)
    except Exception:  # noqa: BLE001 - defusedxml refuses entities and DTDs too
        root = None
    if root is None:
        return None
    base = None
    items = []
    next_links = []
    li_count = 0
    # Document-order walk with depth tracking: (element, depth, inside an li).
    stack = [(root, 1, False)]
    while stack:
        elem, depth, inside_li = stack.pop()
        if depth > MAX_XML_DEPTH:
            return None
        tag = _local(elem.tag)
        if tag == "base" and base is None:
            base = elem.attrib.get("href")
        if tag in ("a", "link") and "next" in _rel_tokens(elem):
            href = elem.attrib.get("href")
            next_links.append(href if isinstance(href, str) else None)
        if tag == "li":
            li_count += 1
            if li_count > MAX_ITEMS_PER_PAGE:
                return None
            if not inside_li:  # a nested li is not an item
                items.append(_li_item(elem))
        children = list(elem)
        stack.extend((child, depth + 1, inside_li or tag == "li") for child in reversed(children))
    return _Doc(items, next_links, base)


def _local(tag: object) -> str:
    """The local tag name, lowercased: XHTML tag names are matched without case."""
    tag = tag if isinstance(tag, str) else ""
    return tag.rsplit("}", 1)[-1].lower()


def _text(value: object) -> Optional[str]:
    """The raw field value: no whitespace is removed and no case is changed."""
    return value if isinstance(value, str) else None


def _scalar(doc: _Doc, address: str, version: str) -> tuple:
    _, item_type, field = _SCALARS[address]
    if field is None:
        field = CYCLE_FIELD[version]
    matches = [item for item in doc.items if item_type in _types(item)]
    if len(matches) != 1:
        raise _Fail("failed_read", "malformed reply")
    _check_fields(matches[0], (field,))
    text = _text(matches[0].get(field))
    if text is None:
        raise _Fail("failed_read", "malformed reply")
    if address == "panel:speedratio":
        if not _PERCENT_RE.fullmatch(text) or not 0 <= int(text) <= 100:
            raise _Fail("failed_read", "unusable speed ratio")
        return ("ok", int(text))
    if not _WORD_RE.fullmatch(text):
        raise _Fail("failed_read", "unusable state value")
    return ("ok", text)


def _signal_name(item: dict) -> str:
    name = _text(item.get("name"))
    if name:
        return name
    title = str(item.get("_title") or "")
    return title.rsplit("/", 1)[-1]


def _signal_value(item: dict) -> tuple:
    """Return (state, value, error, quality_raw) for one signal resource. Fields are raw."""
    signal_type = _text(item.get("type"))
    if signal_type not in SIGNAL_TYPES:
        return ("unsupported", None, "signal type is not supported", None)
    if item.get("lvalue") is None:
        return ("failed_read", None, "malformed reply", None)
    lstate = item.get("lstate")
    phstate = item.get("phstate")
    if lstate is None:
        return ("failed_read", None, "signal state not reported", None)
    if lstate is not None and lstate not in LSTATE_VALUES:
        return ("failed_read", None, "unusable signal state", None)
    if phstate is not None and phstate not in PHSTATE_VALUES:
        return ("failed_read", None, "unusable signal state", None)
    if lstate == "simulated":
        return ("bad_quality", None, "signal is simulated", "lstate=simulated")
    if phstate == "invalid":
        return ("bad_quality", None, "physical signal state is invalid", "phstate=invalid")
    text = _text(item.get("lvalue"))
    quality_raw = "phstate=absent" if phstate is None else None
    if signal_type in ("DI", "DO"):
        if text in ("0", "1"):
            return ("ok", text == "1", None, quality_raw)
        return ("failed_read", None, "unusable bool: signal value is not 0 or 1", None)
    if signal_type in ("AI", "AO"):
        if text is None or not _FLOAT_RE.fullmatch(text):
            return ("failed_read", None, "unusable analog value", None)
        value = float(text)
        if not math.isfinite(value):  # an exponent overflow such as "1e309" gives inf
            return ("failed_read", None, "unusable analog value", None)
        return ("ok", value, None, quality_raw)
    if text is None or not _INT_RE.fullmatch(text):
        return ("failed_read", None, "unusable group value", None)
    return ("ok", int(text), None, quality_raw)


def _tls_context(ca_bundle: Optional[str]) -> ssl.SSLContext:
    """TLS 1.2+, certificate and host name checks on, trust only the given or compiled-in CAs,
    and no TLS key log file."""
    context = None
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.keylog_filename = None
        if ca_bundle is not None:
            context.load_verify_locations(cafile=ca_bundle)
        else:
            paths = ssl.get_default_verify_paths()
            cafile = paths.openssl_cafile if paths.openssl_cafile and os.path.isfile(paths.openssl_cafile) else None
            capath = paths.openssl_capath if paths.openssl_capath and os.path.isdir(paths.openssl_capath) else None
            if cafile or capath:
                context.load_verify_locations(cafile=cafile, capath=capath)
    except Exception:  # noqa: BLE001 - reported below without the vendor text
        context = None
    if context is None:
        raise ConfigError("ca_bundle cannot be loaded")
    return context


def _build_client(httpx: Any, settings: RwsSettings) -> Any:
    transport_options: dict = {"trust_env": False}
    if settings.use_https:
        transport_options["verify"] = _tls_context(settings.ca_bundle)
    inner = httpx.HTTPTransport(**transport_options)
    auth = None
    if settings.username is not None and settings.password is not None:
        user, password = settings.username.reveal(), settings.password.reveal()
        auth = httpx.DigestAuth(user, password) if settings.auth_scheme == "digest" else httpx.BasicAuth(user, password)
    timeout = httpx.Timeout(
        connect=settings.connect_timeout,
        read=settings.read_timeout,
        write=settings.read_timeout,
        pool=settings.read_timeout,
    )
    return httpx.Client(
        base_url=settings.base_url,
        auth=auth,
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={"Accept": ACCEPT[settings.rws_version], "Accept-Encoding": "identity"},
        transport=_capped_transport(httpx, inner, settings.connect_timeout + settings.read_timeout,
                                    _PACERS.setdefault(settings.target_key, _Pacer())),
    )


class _Reader:
    """Per-call state: one session, cached replies, the signal list."""

    def __init__(self, session: _Session) -> None:
        self.session = session
        self._cache: dict = {}

    def _cached(self, key: Any, produce: Any) -> Any:
        if key not in self._cache:
            try:
                self._cache[key] = ("ok", produce())
            except _Fail as exc:
                self._cache[key] = ("fail", exc)
        kind, payload = self._cache[key]
        if kind == "fail":
            raise payload
        return payload

    def scalar(self, address: str) -> tuple:
        version = self.session.version
        path = SCALAR_PATHS[version][_SCALARS[address][0]]
        doc = self._cached(("get", path), lambda: self.session.get(path))
        state, value = _scalar(doc, address, version)
        return (state, value, None, None)

    def _next_page(self, doc: _Doc) -> Optional[str]:
        """The one page every ``next`` relation points to, or None when there is none.
        Raises when any relation is unusable or they disagree (fail closed)."""
        if not doc.next_links:
            return None
        session = self.session
        targets = set()
        for href in doc.next_links:
            following = session.resolve(doc, href)
            if (
                following is None
                or following.partition("?")[0] != PATH_SIGNALS
                or not allowed_target(session.version, following)
            ):
                raise _Fail("failed_read", "signal list link refused")
            targets.add(following)
        if len(targets) != 1:
            raise _Fail("failed_read", "signal list link refused")
        return targets.pop()

    def _signal_list(self) -> tuple:
        """Return (rows, complete). Each row carries ``_target``: its resolved self link."""
        session = self.session
        target = PATH_SIGNALS
        rows: list = []
        for _ in range(MAX_PAGES):
            doc = session.get(target)
            for item in doc.items:
                if "ios-signal-li" in _types(item):
                    row = item
                    row["_target"] = session.resolve(doc, item.get("_self"))
                    rows.append(row)
            following = self._next_page(doc)
            if following is None:
                return (rows, True)
            target = following
        return (rows, False)

    def signal(self, name: str) -> tuple:
        rows, complete = self._cached(("list",), self._signal_list)
        found = [row for row in rows if _signal_name(row) == name or
                 ("name" in row.repeated and name in row.names)]
        if any("name" in row.repeated or "type" in row.repeated for row in found):
            return ("failed_read", None, "malformed reply", None)
        if len(found) > 1:
            return ("failed_read", None, "signal name is ambiguous", None)
        if not found:
            if not complete:
                return ("failed_read", None, "signal list truncated", None)
            if any("name" in row.repeated for row in rows):
                return ("failed_read", None, "malformed reply", None)
            return ("missing", None, "signal name not found", None)
        row = found[0]
        target = row.get("_target")
        if (
            not isinstance(target, str)
            or "?" in target
            or not _SIGNAL_RESOURCE_RE.fullmatch(target)
            or target.rsplit("/", 1)[-1] != name
        ):
            return ("failed_read", None, "signal link refused", None)
        doc = self._cached(("get", target), lambda: self.session.get(target, single=True))
        resources = [item for item in doc.items if "ios-signal" in _types(item)]
        if len(resources) != 1:
            raise _Fail("failed_read", "malformed reply")
        resource = resources[0]
        _check_fields(resource, ("name", "type", "lvalue", "lstate", "phstate"))
        resource_name = _text(resource.get("name"))
        if resource_name is not None and resource_name != name:
            raise _Fail("failed_read", "malformed reply")
        resource_type, list_type = resource.get("type"), row.get("type")
        if resource_type is not None and list_type is not None and (
            type(resource_type) is not type(list_type) or resource_type != list_type
        ):
            raise _Fail("failed_read", "malformed reply")
        fields = dict(resource)
        if resource_type is None:
            fields["type"] = list_type
        return _signal_value(fields)


def read(settings: RwsSettings, addresses: list) -> list:
    """Read each address once. Returns one ReadingRecord per address, in input order."""
    if not isinstance(settings, RwsSettings):
        raise ConfigError("settings must be RwsSettings")
    items = parse_all(check_addresses(addresses), parse_address)
    httpx, element_tree = _load()
    source_id = settings.source_id
    results: list = [None] * len(items)

    def record(address: str, state: str, value: object = None, error: Optional[str] = None,
               quality_raw: Optional[str] = None) -> ReadingRecord:
        return make(
            source_id=source_id,
            address=address,
            state=state,
            value=value,
            error=error,
            quality_raw=quality_raw,
            force_state=FORCE_STATE,
            received_at=utc_now(),
            max_age=settings.max_age,
        )

    pending = []
    for index, (address, parsed) in enumerate(items):
        if parsed is None:
            results[index] = record(address, "unsupported", error="address is outside the grammar")
        else:
            pending.append(index)
    if not pending:
        return results

    with target_session(settings.target_key, settings.poll_interval):
        client = _build_client(httpx, settings)
        session = _Session(client, httpx, element_tree, settings)
        reader = _Reader(session)
        try:
            for index in pending:
                address, (kind, key) = items[index]
                if session.stop_reason is not None:
                    # A 401 or a 503 stopped the call: every later address, same reason.
                    results[index] = record(address, "failed_read", error=session.stop_reason)
                    continue
                if session.broken:
                    results[index] = record(address, "failed_read", error="connection unusable")
                    continue
                outcome = None
                guard = None
                try:
                    outcome = reader.scalar(key) if kind == "scalar" else reader.signal(key)
                except _Fail as exc:
                    outcome = (exc.state, None, exc.reason, None)
                except ConfigError as exc:  # a bug guard: raised below, outside the handler
                    guard = exc
                except Exception:  # noqa: BLE001 - any unexpected error is a malformed reply
                    session.broken = True
                    outcome = ("failed_read", None, "malformed reply", None)
                if guard is not None:
                    raise guard
                state, value, error, quality_raw = outcome
                results[index] = record(address, state, value, error, quality_raw)
        finally:
            if settings.username is not None and session.answered and session.stop_reason is None:
                session.logout()
            try:
                client.close()
            except Exception:  # noqa: BLE001 - closing must not raise to the caller
                pass
    return results


__all__ = ["read", "parse_address", "FORCE_STATE", "READ_PATHS", "LOGIN_POST_ALLOW_LIST"]
