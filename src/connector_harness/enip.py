"""Read-only EtherNet/IP (CIP) connector for Logix controllers (pycomm3, ``enip`` extra).

Address grammar: a controller tag ``Name`` or ``Name.Member``, or a program tag
``Program:Prog.Name``. Names start with a letter or underscore and hold letters, digits and
underscores. Array subscripts are not supported in this version.

Opening a connection runs pycomm3's own identity and tag-list read services, so the
controller's tag list is uploaded on every read call. This connector then calls only
``read``. It never reads force status: ``force_state`` is ``not_exposed``.

Types: BOOL gives bool; SINT, INT, DINT, LINT, USINT, UINT, UDINT, ULINT give int;
REAL and LREAL give float; STRING gives str. Structures, arrays and other types are
``unsupported``. A tag the controller does not have is ``missing``: pycomm3's own "Tag
doesn't exist" error, CIP general status 0x05 (destination unknown) or CIP general status
0x04 (request path syntax error, which a Logix controller returns for a tag name it does not
know). Every other CIP error is ``failed_read``.

Timeouts: pycomm3 1.2.16 has one socket timeout, read when it creates its socket in
``open()``. This connector sets it to ``connect_timeout`` before ``open()`` and then sets
the live socket's timeout to ``read_timeout`` through pycomm3's internal socket object
(``driver._sock.sock``); a pinned library-fact test fails if that internal changes. Each
call also has a hard total deadline of ``connect_timeout + 2 * read_timeout``: the work
runs in a worker thread, and when the deadline passes the socket is shut down and the
worker is joined before the call returns.
"""

from __future__ import annotations

import re
import socket
from typing import Any, Optional

from ._errors import ConfigError, DependencyMissingError
from ._record import ReadingRecord, make, utc_now
from ._redact import install_log_redaction
from ._settings import EnipSettings, url_host
from ._target import check_addresses, parse_all, run_bounded, target_session

FORCE_STATE = "not_exposed"

_GRAMMAR = re.compile(
    r"^(Program:[A-Za-z_][A-Za-z0-9_]*\.)?[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$"
)
_INT_TYPES = frozenset({"SINT", "INT", "DINT", "LINT", "USINT", "UINT", "UDINT", "ULINT"})
_FLOAT_TYPES = frozenset({"REAL", "LREAL"})
# Lower-case fragments of the pycomm3 1.2.16 texts for a tag the controller does not have:
# pycomm3's own "Tag doesn't exist" error, its CIP general status 0x05 text ("Destination
# unknown, class unsupported, ...") and its 0x04 text ("IOI syntax error. A syntax error was
# detected decoding the Request Path ..."). The pinned library-fact tests check these texts
# against the installed library.
_NOT_FOUND_MARKERS = (
    "doesn't exist",
    "destination unknown",
    "ioi syntax error",
)


def parse_address(text: str) -> Optional[str]:
    return text if _GRAMMAR.match(text) else None


def _load():
    lib = None
    try:
        import pycomm3 as lib  # type: ignore[no-redef]
    except ImportError:
        lib = None
    if lib is None:
        raise DependencyMissingError("the enip connector needs the 'enip' extra (pycomm3)")
    install_log_redaction()  # idempotent; restores the hook if something replaced it
    return lib


class _ReadOnlyDriver:
    """The only surface this module uses on a pycomm3 driver: open, close and read.

    This proxy keeps the code easy to review (one place lists every call). It is a review
    aid, not a security boundary: any Python code in the same process can reach the driver.
    """

    __slots__ = ("_driver",)

    def __init__(self, driver: Any) -> None:
        object.__setattr__(self, "_driver", driver)

    def open(self) -> Any:
        return self._driver.open()

    def close(self) -> Any:
        return self._driver.close()

    def read(self, *tags: str) -> Any:
        return self._driver.read(*tags)

    def __getattr__(self, name: str) -> Any:
        raise AttributeError("only open, close and read are available")

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("read-only driver proxy")


def _path(settings: EnipSettings) -> str:
    host = url_host(settings.host)
    if settings.port != 44818:
        host = f"{host}:{settings.port}"
    return f"{host}/{settings.slot}"


def _live_socket(raw: Any) -> Any:
    """pycomm3 1.2.16 internal: ``driver._sock`` is its Socket wrapper, ``.sock`` the socket."""
    wrapper = getattr(raw, "_sock", None)
    live = getattr(wrapper, "sock", None)
    if live is None or not callable(getattr(live, "settimeout", None)):
        return None
    return live


def _set_live_timeout(raw: Any, seconds: float) -> bool:
    live = _live_socket(raw)
    if live is None:
        return False
    try:
        live.settimeout(seconds)
        raw.socket_timeout = seconds
    except Exception:  # noqa: BLE001
        return False
    return True


def _shutdown(raw: Any) -> None:
    """Unblock a worker stuck in a socket call (used when the call deadline passes)."""
    live = _live_socket(raw)
    if live is not None:
        try:
            live.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _caused_by_timeout(exc: BaseException) -> bool:
    seen = 0
    current: Optional[BaseException] = exc
    while current is not None and seen < 8:
        if isinstance(current, (socket.timeout, TimeoutError)):
            return True
        current = current.__cause__ or current.__context__
        seen += 1
    return False


def _classify(tag: Any) -> tuple:
    """Return (state, value, error) for one pycomm3 Tag result."""
    error = getattr(tag, "error", None)
    if error:
        text = str(error).lower()
        if any(marker in text for marker in _NOT_FOUND_MARKERS):
            return ("missing", None, "tag not found")
        return ("failed_read", None, "cip error")
    type_name = getattr(tag, "type", None)
    value = getattr(tag, "value", None)
    if not isinstance(type_name, str):
        return ("unsupported", None, "data type is not supported")
    type_name = type_name.strip().upper()
    if "[" in type_name or isinstance(value, (list, tuple, dict)):
        return ("unsupported", None, "arrays and structures are not supported")
    if type_name == "BOOL":
        if type(value) is bool:
            return ("ok", value, None)
        if type(value) is int and value in (0, 1):
            return ("ok", value == 1, None)
        return ("failed_read", None, "unusable bool: value is not boolean or 0/1")
    if type_name in _INT_TYPES:
        if type(value) is int:
            return ("ok", value, None)
        return ("failed_read", None, "malformed reply")
    if type_name in _FLOAT_TYPES:
        if type(value) is float:
            return ("ok", value, None)
        if type(value) is int:
            return ("ok", float(value), None)
        return ("failed_read", None, "malformed reply")
    if type_name == "STRING":
        if type(value) is str:
            return ("ok", value, None)
        return ("failed_read", None, "malformed reply")
    return ("unsupported", None, "data type is not supported")


def _exchange(lib: Any, settings: EnipSettings, tags: list, holder: dict) -> tuple:
    """Open, read and close in the worker thread. Returns (reason, batch)."""
    raw = None
    try:
        raw = lib.LogixDriver(_path(settings))
    except Exception:  # noqa: BLE001 - reported without vendor text
        raw = None
    if raw is None:
        return ("connection failed", None)
    holder["raw"] = raw
    driver = _ReadOnlyDriver(raw)
    try:
        reason = None
        try:
            # Read by pycomm3 when open() creates its socket.
            raw.socket_timeout = settings.connect_timeout
        except Exception:  # noqa: BLE001
            reason = "connection failed"
        if reason is None:
            opened = None
            try:
                opened = driver.open()
            except Exception as exc:  # noqa: BLE001 - every connect failure becomes records
                reason = "timeout" if _caused_by_timeout(exc) else "connection failed"
            if reason is None and opened is False:
                reason = "connection failed"
        if reason is None and not _set_live_timeout(raw, settings.read_timeout):
            reason = "connection failed"
        if reason is not None:
            return (reason, None)
        batch = None
        try:
            batch = driver.read(*tags)
        except Exception as exc:  # noqa: BLE001
            reason = "timeout" if _caused_by_timeout(exc) else "connection failed"
        return (reason, batch)
    finally:
        try:
            driver.close()
        except Exception:  # noqa: BLE001 - closing must not raise to the caller
            pass


def read(settings: EnipSettings, addresses: list) -> list:
    """Read each address once. Returns one ReadingRecord per address, in input order."""
    if not isinstance(settings, EnipSettings):
        raise ConfigError("settings must be EnipSettings")
    items = parse_all(check_addresses(addresses), parse_address)
    lib = _load()
    source_id = settings.source_id
    results: list = [None] * len(items)

    def record(address: str, state: str, value: object = None, error: Optional[str] = None) -> ReadingRecord:
        return make(
            source_id=source_id,
            address=address,
            state=state,
            value=value,
            error=error,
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

    tags = [items[index][1] for index in pending]
    with target_session(settings.target_key, settings.poll_interval):
        holder: dict = {}
        budget = settings.connect_timeout + 2 * settings.read_timeout
        in_time, box = run_bounded(
            lambda: _exchange(lib, settings, tags, holder), budget, lambda: _shutdown(holder.get("raw"))
        )
    reason, batch = None, None
    if not in_time:
        reason = "timeout"
    elif "result" in box:
        reason, batch = box["result"]
    else:
        reason = "connection failed"
    if reason is None:
        if batch is not None and not isinstance(batch, list):
            batch = [batch]
        if batch is None or len(batch) != len(tags):
            reason = "malformed reply"
    if reason is not None:
        for index in pending:
            results[index] = record(items[index][0], "failed_read", error=reason)
        return results
    for index, tag in zip(pending, batch):
        try:
            state, value, error = _classify(tag)
        except Exception:  # noqa: BLE001
            state, value, error = "failed_read", None, "malformed reply"
        results[index] = record(items[index][0], state, value, error)
    return results


__all__ = ["read", "parse_address", "FORCE_STATE"]
