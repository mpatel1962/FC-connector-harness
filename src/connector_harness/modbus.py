"""Read-only Modbus TCP connector (standard library only).

Address grammar (case-insensitive)::

    co:<offset>[:bool]                       coil, function code 1
    di:<offset>[:bool]                       discrete input, function code 2
    hr:<offset>[:bool|u16|i16|u32|i32|f32]   holding register, function code 3 (default u16)
    ir:<offset>[:bool|u16|i16|u32|i32|f32]   input register, function code 4 (default u16)

Offsets are 0-based protocol offsets from 0 to 65535 (65534 for 32-bit types).
32-bit types read two registers, high word first. ``bool`` on a register accepts only
0 or 1. Only function codes 1, 2, 3 and 4 are ever sent.

Every request (send plus the whole reply) must finish within ``read_timeout``: the socket
timeout is set to the time left before that deadline on each send and receive, so a device
that sends a reply slowly, byte by byte, still times out.
"""

from __future__ import annotations

import re
import socket
import struct
import time
from dataclasses import dataclass
from typing import Optional

from ._errors import ConfigError
from ._record import ReadingRecord, make, utc_now
from ._settings import ModbusSettings
from ._target import check_addresses, parse_all, target_session

FORCE_STATE = "not_exposed"

# The complete set of function codes this module may send.
_ALLOWED_FC = frozenset({1, 2, 3, 4})
_EXCEPTION_FLAG = 0x80

_KIND_FC = {"co": 1, "di": 2, "hr": 3, "ir": 4}
_REGISTER_TYPES = {"u16": (1, ">H"), "i16": (1, ">h"), "u32": (2, ">I"), "i32": (2, ">i"), "f32": (2, ">f")}

_GRAMMAR = re.compile(r"^(co|di|hr|ir):([0-9]{1,5})(?::(bool|u16|i16|u32|i32|f32))?$", re.IGNORECASE)


@dataclass(frozen=True)
class _Address:
    function_code: int
    offset: int
    count: int
    kind: str
    dtype: str


def parse_address(text: str) -> Optional[_Address]:
    """Return the parsed address, or None when it is outside the grammar."""
    match = _GRAMMAR.match(text)
    if not match:
        return None
    kind = match.group(1).lower()
    offset = int(match.group(2))
    dtype = (match.group(3) or "").lower()
    if kind in ("co", "di"):
        dtype = dtype or "bool"
        if dtype != "bool":
            return None
        count = 1
    else:
        dtype = dtype or "u16"
        count = 1 if dtype == "bool" else _REGISTER_TYPES[dtype][0]
    if offset + count - 1 > 65535:
        return None
    return _Address(_KIND_FC[kind], offset, count, kind, dtype)


class _Broken(Exception):
    """The connection can no longer be trusted; carries a fixed reason."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Outcome:
    __slots__ = ("state", "value", "error")

    def __init__(self, state: str, value: object = None, error: Optional[str] = None) -> None:
        self.state = state
        self.value = value
        self.error = error


def _io_reason(exc: BaseException) -> str:
    return "timeout" if isinstance(exc, socket.timeout) else "connection closed"


class _Connection:
    def __init__(self, sock: socket.socket, unit_id: int, read_timeout: float = 5.0) -> None:
        self._sock = sock
        self._unit_id = unit_id
        self._read_timeout = read_timeout
        self._tid = 0
        self._deadline = 0.0

    def _arm(self) -> None:
        """Set the socket timeout to the time left before this request's deadline."""
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise _Broken("timeout")
        self._sock.settimeout(remaining)

    def _recv_exact(self, size: int) -> bytes:
        chunks = []
        remaining = size
        while remaining > 0:
            self._arm()
            chunk = None
            reason = None
            try:
                chunk = self._sock.recv(remaining)
            except OSError as exc:  # socket.timeout is an OSError
                reason = _io_reason(exc)
            if reason is not None:
                raise _Broken(reason)
            if not chunk:
                raise _Broken("connection closed")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def request(self, function_code: int, offset: int, count: int) -> tuple:
        """Send one read request. Returns ("data", bytes) or ("exception", code)."""
        if function_code not in _ALLOWED_FC:
            raise ConfigError("function code is not a read function code")
        self._deadline = time.monotonic() + self._read_timeout
        self._tid = (self._tid + 1) % 0x10000
        pdu = struct.pack(">BHH", function_code, offset, count)
        frame = struct.pack(">HHHB", self._tid, 0, len(pdu) + 1, self._unit_id) + pdu
        self._arm()
        reason = None
        try:
            self._sock.sendall(frame)
        except OSError as exc:
            reason = _io_reason(exc)
        if reason is not None:
            raise _Broken(reason)
        header = self._recv_exact(7)
        tid, protocol_id, length, unit = struct.unpack(">HHHB", header)
        if tid != self._tid or protocol_id != 0 or unit != self._unit_id or not 3 <= length <= 254:
            raise _Broken("malformed reply")
        body = self._recv_exact(length - 1)
        reply_fc = body[0]
        if reply_fc == function_code | _EXCEPTION_FLAG:
            if len(body) != 2:
                raise _Broken("malformed reply")
            return ("exception", body[1])
        if reply_fc != function_code:
            raise _Broken("malformed reply")
        expected = 1 if function_code in (1, 2) else count * 2
        if len(body) != expected + 2 or body[1] != expected:
            raise _Broken("malformed reply")
        return ("data", body[2:])


def _decode(address: _Address, data: bytes) -> _Outcome:
    if address.function_code in (1, 2):
        return _Outcome("ok", bool(data[0] & 1))
    if address.dtype == "bool":
        raw = struct.unpack(">H", data)[0]
        if raw in (0, 1):
            return _Outcome("ok", raw == 1)
        return _Outcome("failed_read", error="unusable bool: register value is not 0 or 1")
    _, fmt = _REGISTER_TYPES[address.dtype]
    value = struct.unpack(fmt, data)[0]
    if address.dtype == "f32":
        return _Outcome("ok", float(value))
    return _Outcome("ok", int(value))


def _read_one(conn: _Connection, address: _Address) -> _Outcome:
    kind, payload = conn.request(address.function_code, address.offset, address.count)
    if kind == "exception":
        if payload == 2:
            return _Outcome("missing", error="modbus exception 0x02 (illegal data address)")
        if payload == 1:
            return _Outcome("unsupported", error="modbus exception 0x01 (illegal function)")
        return _Outcome("failed_read", error="modbus exception 0x%02X" % payload)
    return _decode(address, payload)


def _connect(settings: ModbusSettings) -> socket.socket:
    return socket.create_connection((settings.host, settings.port), timeout=settings.connect_timeout)


def _connect_error(exc: BaseException) -> str:
    if isinstance(exc, socket.timeout):
        return "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    return "connection failed"


def read(settings: ModbusSettings, addresses: list) -> list:
    """Read each address once. Returns one ReadingRecord per address, in input order."""
    if not isinstance(settings, ModbusSettings):
        raise ConfigError("settings must be ModbusSettings")
    items = parse_all(check_addresses(addresses), parse_address)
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

    with target_session(settings.target_key, settings.poll_interval):
        sock = None
        reason = None
        try:
            sock = _connect(settings)
        except Exception as exc:  # noqa: BLE001 - every connect failure becomes records
            reason = _connect_error(exc)
        if sock is None:
            # Records are built outside the handler, so no vendor exception is ever the
            # context of an error raised while building them.
            for index in pending:
                results[index] = record(items[index][0], "failed_read", error=reason or "connection failed")
            return results
        try:
            conn = _Connection(sock, settings.unit_id, settings.read_timeout)
            broken = False
            for index in pending:
                address, parsed = items[index]
                if broken:
                    results[index] = record(address, "failed_read", error="connection unusable")
                    continue
                outcome = None
                guard = None
                try:
                    outcome = _read_one(conn, parsed)
                except _Broken as exc:
                    outcome = _Outcome("failed_read", error=exc.reason)
                    broken = True
                except ConfigError as exc:
                    guard = exc
                except Exception:  # noqa: BLE001 - never let a vendor or decode error escape
                    outcome = _Outcome("failed_read", error="malformed reply")
                    broken = True
                if guard is not None:
                    raise guard
                results[index] = record(address, outcome.state, outcome.value, outcome.error)
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return results


__all__ = ["read", "parse_address", "FORCE_STATE"]
