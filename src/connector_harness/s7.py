"""Read-only Siemens S7 connector (python-snap7, ``s7`` extra).

Address grammar (case-insensitive, optional ``:type`` suffix)::

    %IX<byte>.<bit>  %QX<byte>.<bit>  %MX<byte>.<bit>      bit, bool only
    %IW<byte>  %QW<byte>  %MW<byte>                       word: u16 (default), i16, bool
    %ID<byte>  %QD<byte>  %MD<byte>                       double word: u32 (default), i32, f32
    DB<n>.DBX<byte>.<bit>                                 data block bit, bool only
    DB<n>.DBW<byte>                                       data block word: u16, i16, bool
    DB<n>.DBD<byte>                                       data block double word: u32, i32, f32

A leading ``%`` before ``DB`` is accepted. The bit is 0-7, the data block number is 1-65535
and the byte offset is 0-65535. ``bool`` on a word accepts only 0 or 1. Values are
big-endian as stored in the controller.

The client sets the ``basic`` connection type (or ``op`` when asked) before it connects, and
calls only ``read_area``. ``force_state`` is ``not_exposed``.

Connect bound: libsnap7's PingTimeout is not a TCP connect timeout, so before handing the
target to libsnap7 this module opens (and closes) a plain TCP connection with
``connect_timeout``. A target that drops or never answers the connection attempt gives
``failed_read`` "timeout" within ``connect_timeout``. The libsnap7 setup and connect then
run in a worker thread with a hard budget of ``connect_timeout + 2 * read_timeout + 1`` s
(the TCP connect, then the ISO/COTP and S7 setup exchanges, each bounded by libsnap7's
receive timeout, plus 1 s of margin). When the budget passes, the client is disconnected,
every pending address is ``failed_read`` "timeout", and the worker is joined before the
call returns, so no worker thread ever outlives the call. libsnap7's own send and receive
timeouts are set to ``read_timeout``. The host must be an IP
address: libsnap7 does not resolve host names, so a host name is refused when the settings
are built.
"""

from __future__ import annotations

import re
import socket
import struct
from dataclasses import dataclass
from typing import Any, Optional

from ._errors import ConfigError, DependencyMissingError
from ._record import ReadingRecord, make, utc_now
from ._redact import install_log_redaction
from ._settings import S7Settings
from ._target import check_addresses, parse_all, run_bounded, target_session

FORCE_STATE = "not_exposed"

# libsnap7 parameter numbers and connection types (stable C library constants).
_PARAM_PING_TIMEOUT = 3
_PARAM_SEND_TIMEOUT = 4
_PARAM_RECV_TIMEOUT = 5
_CONNECTION_TYPES = {"op": 2, "basic": 3}

_BIT = re.compile(r"^%([IQM])X([0-9]{1,5})\.([0-7])(?::(bool))?$", re.IGNORECASE)
_WORD = re.compile(r"^%([IQM])W([0-9]{1,5})(?::(u16|i16|bool))?$", re.IGNORECASE)
_DWORD = re.compile(r"^%([IQM])D([0-9]{1,5})(?::(u32|i32|f32))?$", re.IGNORECASE)
_DB_BIT = re.compile(r"^%?DB([0-9]{1,5})\.DBX([0-9]{1,5})\.([0-7])(?::(bool))?$", re.IGNORECASE)
_DB_WORD = re.compile(r"^%?DB([0-9]{1,5})\.DBW([0-9]{1,5})(?::(u16|i16|bool))?$", re.IGNORECASE)
_DB_DWORD = re.compile(r"^%?DB([0-9]{1,5})\.DBD([0-9]{1,5})(?::(u32|i32|f32))?$", re.IGNORECASE)

_FORMATS = {"u16": ">H", "i16": ">h", "u32": ">I", "i32": ">i", "f32": ">f"}


@dataclass(frozen=True)
class _Address:
    area: str  # "I", "Q", "M" or "DB"
    db_number: int
    byte: int
    bit: Optional[int]
    size: int
    dtype: str


def parse_address(text: str) -> Optional[_Address]:
    """Return the parsed address, or None when it is outside the grammar."""
    for pattern, size, default in ((_BIT, 1, "bool"), (_WORD, 2, "u16"), (_DWORD, 4, "u32")):
        match = pattern.match(text)
        if match:
            byte = int(match.group(2))
            if byte + size - 1 > 65535:
                return None
            bit = int(match.group(3)) if size == 1 else None
            dtype = (match.group(4) if size == 1 else match.group(3)) or default
            return _Address(match.group(1).upper(), 0, byte, bit, size, dtype.lower())
    for pattern, size, default in ((_DB_BIT, 1, "bool"), (_DB_WORD, 2, "u16"), (_DB_DWORD, 4, "u32")):
        match = pattern.match(text)
        if match:
            db_number = int(match.group(1))
            byte = int(match.group(2))
            if not 1 <= db_number <= 65535 or byte + size - 1 > 65535:
                return None
            bit = int(match.group(3)) if size == 1 else None
            dtype = (match.group(4) if size == 1 else match.group(3)) or default
            return _Address("DB", db_number, byte, bit, size, dtype.lower())
    return None


def _load():
    lib = areas = None
    try:
        import snap7 as lib  # type: ignore[no-redef]
        import snap7.client  # noqa: F401
        from snap7.types import Areas as areas  # type: ignore[no-redef]
    except ImportError:
        lib = None
    if lib is None or areas is None:
        raise DependencyMissingError("the s7 connector needs the 's7' extra (python-snap7)")
    install_log_redaction()  # idempotent; restores the hook if something replaced it
    return lib, areas


def _precheck(settings: S7Settings) -> Optional[str]:
    """Open and close one plain TCP connection with ``connect_timeout``.

    Returns None when the target accepts the connection, else a fixed reason.
    """
    sock = None
    reason = None
    try:
        sock = socket.create_connection((settings.host, settings.port), timeout=settings.connect_timeout)
    except socket.timeout:
        reason = "timeout"
    except ConnectionRefusedError:
        reason = "connection refused"
    except OSError:
        reason = "connection failed"
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass
    return reason


class _ReadOnlyClient:
    """The only surface this module uses on a snap7 client: setup, connect, disconnect,
    read_area.

    This proxy keeps the code easy to review (one place lists every call). It is a review
    aid, not a security boundary: any Python code in the same process can reach the client,
    and an S7-1200/1500 with PUT/GET access enabled accepts writes from any client.
    """

    __slots__ = ("_client",)

    def __init__(self, client: Any) -> None:
        object.__setattr__(self, "_client", client)

    def setup(self, connection_type: int, connect_ms: int, read_ms: int) -> None:
        self._client.set_connection_type(connection_type)
        self._client.set_param(_PARAM_PING_TIMEOUT, connect_ms)
        self._client.set_param(_PARAM_SEND_TIMEOUT, read_ms)
        self._client.set_param(_PARAM_RECV_TIMEOUT, read_ms)

    def connect(self, host: str, rack: int, slot: int, port: int) -> None:
        self._client.connect(host, rack, slot, port)

    def disconnect(self) -> None:
        self._client.disconnect()

    def read_area(self, area: Any, db_number: int, start: int, size: int) -> Any:
        return self._client.read_area(area, db_number, start, size)

    def __getattr__(self, name: str) -> Any:
        raise AttributeError("only setup, connect, disconnect and read_area are available")

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("read-only client proxy")


def _text(exc: BaseException) -> str:
    try:
        return str(exc).lower()
    except Exception:  # noqa: BLE001
        return ""


def _connect_reason(exc: BaseException) -> str:
    text = _text(exc)
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "refused" in text:
        return "connection refused"
    return "connection failed"


def _connect_budget(settings: S7Settings) -> float:
    """The hard budget, in seconds, for the libsnap7 setup and connect."""
    return settings.connect_timeout + 2 * settings.read_timeout + 1.0


def _bounded_connect(client: _ReadOnlyClient, settings: S7Settings) -> Optional[str]:
    """Run the libsnap7 setup and connect in a worker with a hard budget.

    The budget is ``_connect_budget(settings)``: ``connect_timeout + 2 * read_timeout + 1`` s
    (TCP connect, then the ISO/COTP and S7 setup exchanges, plus 1 s of margin). When it
    passes, the client is disconnected to unblock the worker, and the worker is joined
    before this returns, so it never outlives the call or the target lock. Returns None on
    success, else a fixed reason.
    """

    def work() -> None:
        client.setup(
            _CONNECTION_TYPES[settings.connection_type],
            max(1, int(settings.connect_timeout * 1000)),
            max(1, int(settings.read_timeout * 1000)),
        )
        client.connect(settings.host, settings.rack, settings.slot, settings.port)

    in_time, box = run_bounded(work, _connect_budget(settings), client.disconnect)
    if not in_time:
        return "timeout"
    if "error" in box:
        return _connect_reason(box.pop("error"))
    return None


def _decode(address: _Address, payload: bytes) -> tuple:
    if len(payload) != address.size:
        return ("failed_read", None, "malformed reply")
    if address.bit is not None:
        return ("ok", bool((payload[0] >> address.bit) & 1), None)
    if address.dtype == "bool":
        raw = struct.unpack(">H", payload)[0]
        if raw in (0, 1):
            return ("ok", raw == 1, None)
        return ("failed_read", None, "unusable bool: word value is not 0 or 1")
    value = struct.unpack(_FORMATS[address.dtype], payload)[0]
    if address.dtype == "f32":
        return ("ok", float(value), None)
    return ("ok", int(value), None)


def read(settings: S7Settings, addresses: list) -> list:
    """Read each address once. Returns one ReadingRecord per address, in input order."""
    if not isinstance(settings, S7Settings):
        raise ConfigError("settings must be S7Settings")
    items = parse_all(check_addresses(addresses), parse_address)
    lib, areas = _load()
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

    area_map = {"I": areas.PE, "Q": areas.PA, "M": areas.MK, "DB": areas.DB}
    with target_session(settings.target_key, settings.poll_interval):
        reason = _precheck(settings)
        raw = None
        if reason is None:
            try:
                raw = lib.client.Client()
            except Exception:  # noqa: BLE001 - reported below without vendor text
                raw = None
            if raw is None:
                reason = "connection failed"
        if reason is not None:
            for index in pending:
                results[index] = record(items[index][0], "failed_read", error=reason)
            return results
        client = _ReadOnlyClient(raw)
        try:
            reason = _bounded_connect(client, settings)
            if reason is not None:
                for index in pending:
                    results[index] = record(items[index][0], "failed_read", error=reason)
                return results
            broken = False
            for index in pending:
                address, parsed = items[index]
                if broken:
                    results[index] = record(address, "failed_read", error="connection unusable")
                    continue
                payload = None
                outcome = None
                try:
                    payload = bytes(client.read_area(area_map[parsed.area], parsed.db_number, parsed.byte, parsed.size))
                except Exception as exc:  # noqa: BLE001
                    text = _text(exc)
                    if "item not available" in text:
                        outcome = ("missing", None, "data block or item not available")
                    elif "address out of range" in text:
                        outcome = ("failed_read", None, "address out of range")
                    else:
                        outcome = ("failed_read", None, _connect_reason(exc))
                        broken = True
                # Records are built outside the handler, so no vendor exception is ever the
                # context of an error raised while building them.
                if outcome is None:
                    outcome = _decode(parsed, payload)
                state, value, error = outcome
                results[index] = record(address, state, value, error)
        finally:
            try:
                client.disconnect()
            except Exception:  # noqa: BLE001 - closing must not raise to the caller
                pass
    return results


__all__ = ["read", "parse_address", "FORCE_STATE"]
