"""Runtime check: a recording double sees only the listed library operations.

Each session connector runs against a double of its protocol library. The double records every
attribute name the package reads, assigns or deletes on the library, on every object the
library returns and on every exception it raises, dunder names included. Every recorded name
must be in the connector's device list in the static allow-list (ALLOW_LISTS[file]["device"]).
Modbus runs against a recording socket and RWS against a recording transport: only read
function codes and only GET reach them. Every public function in each connector's __all__ is
run. No test here opens a network connection to anything but loopback.
"""

from __future__ import annotations

import asyncio
import enum
import importlib.util
import struct
import sys
import tempfile
import threading
import types
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from . import _support
from ._support import LOOPBACK, free_port, mute_listener, split
from .test_read_only_scan import ALLOW_LISTS, AUDIT_FLOAT_PLANT, AUDIT_MODBUS_PLANT, _plant_copy

from connector_harness import ConfigError, DependencyMissingError, EnipSettings, ModbusSettings, OpcUaSettings
from connector_harness import S7Settings, _settings, enip, modbus, opcua, s7

HAVE_HTTPX = _support.has_module("httpx") and _support.has_module("defusedxml")
HAVE_CRYPTO = _support.has_module("cryptography")
HAVE_ASYNCUA = _support.has_module("asyncua")
if HAVE_HTTPX:
    import httpx

    from connector_harness import rws

    from . import test_rws

SURFACE_FILE = {"s7": "s7.py", "enip": "enip.py", "opcua": "opcua.py", "modbus": "modbus.py"}
# The names each connector may use on library objects: exactly its static device list.
LIBRARY_SURFACE = {connector: frozenset(ALLOW_LISTS[file]["device"]) for connector, file in SURFACE_FILE.items()}
# The two variable getattr sites in opcua._session reach these names, each only on the one
# object it reads (asserted equal to the package's own tables).
OPCUA_POLICY_CLASSES = ("SecurityPolicyBasic256Sha256", "SecurityPolicyAes128Sha256RsaOaep",
                        "SecurityPolicyAes256Sha256RsaPss")
OPCUA_MODES = ("SignAndEncrypt", "Sign")
VARIABLE_REACH = {
    "asyncua.crypto.security_policies": frozenset(OPCUA_POLICY_CLASSES),
    "ua.MessageSecurityMode": frozenset(OPCUA_MODES),
}
# isinstance() reads __class__ on an object whose type does not match. The package cannot
# name __class__ itself (the static rules ban the attribute and the string), so a recorded
# __class__ read comes only from that probe. It is accepted as a read only.
PROTOCOL_PROBES = frozenset({"__class__"})
# The device names the package assigns on library objects (client setup and the pycomm3
# socket timeout). Any other assignment, and any deletion, on a double is a failure.
SET_SURFACE = {
    "s7": frozenset(), "modbus": frozenset(), "enip": frozenset({"socket_timeout"}),
    "opcua": frozenset({"name", "description", "application_uri", "product_uri", "session_timeout",
                        "secure_channel_timeout"}),
}
# Device names that the doubles cannot see: S7 opens and closes one plain loopback TCP
# connection before the library connects, and Modbus create_connection is patched on the
# socket module.
NOT_REACHED = {"s7": frozenset({"create_connection", "close"}), "enip": frozenset(), "opcua": frozenset(),
               "modbus": frozenset({"create_connection"})}
# Every public function of each connector, and the function each runtime test runs for it.
PUBLIC_FUNCTIONS = {"s7": {"read", "parse_address"}, "enip": {"read", "parse_address"},
                    "modbus": {"read", "parse_address"}, "opcua": {"read", "create_client_certificate"},
                    "rws": {"read", "parse_address"}}
FALLBACK_WAIT = 5.0  # every blocking double call gives up after this, so a defect cannot hang


def _dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


class Log:
    """Every attribute name the package touched on a double: (path, name, "get" | "set" | "del")."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.entries: list = []

    def add(self, path: str, name: str, kind: str) -> None:
        with self._lock:
            self.entries.append((path, name, kind))

    def snapshot(self) -> list:
        with self._lock:
            return list(self.entries)

    def names(self) -> set:
        return {name for _, name, _ in self.snapshot()}


class Recorder:
    """A recording stand-in for a library object.

    Every attribute read, assignment or deletion is logged before anything else happens,
    dunder names included. A scripted name returns its scripted value unwrapped (plain data,
    an enum member, an exception class or a function); any other name returns a child
    Recorder, so an unscripted call is logged before it can fail. A dunder read then raises
    AttributeError, so the double never takes part in a Python protocol.
    """

    def __init__(self, log: Log, path: str, attrs: dict = None, on_call=None) -> None:
        object.__setattr__(self, "_rec", (log, path, dict(attrs or {}), on_call))

    def __getattribute__(self, name: str):
        log, path, attrs, _ = object.__getattribute__(self, "_rec")
        log.add(path, name, "get")
        if _dunder(name):
            raise AttributeError(name)
        if name in attrs:
            return attrs[name]
        return Recorder(log, path + "." + name)

    def __setattr__(self, name: str, value) -> None:
        log, path, attrs, _ = object.__getattribute__(self, "_rec")
        log.add(path, name, "set")
        attrs[name] = value

    def __delattr__(self, name: str) -> None:
        log, path, attrs, _ = object.__getattribute__(self, "_rec")
        log.add(path, name, "del")
        attrs.pop(name, None)

    def __call__(self, *args, **kwargs):
        log, path, _, on_call = object.__getattribute__(self, "_rec")
        if on_call is not None:
            return on_call(*args, **kwargs)
        return Recorder(log, path + "()")


def recorded_error(log: Log, path: str, base: type, *args) -> BaseException:
    """An exception of a subclass of ``base`` whose attribute reads, assignments and
    deletions after construction are logged, dunder names included."""
    armed = []

    class Recorded(base):
        def __getattribute__(self, name: str):
            if armed:
                log.add(path, name, "get")
            return super().__getattribute__(name)

        def __setattr__(self, name: str, value) -> None:
            if armed:
                log.add(path, name, "set")
            super().__setattr__(name, value)

        def __delattr__(self, name: str) -> None:
            if armed:
                log.add(path, name, "del")
            super().__delattr__(name)

    Recorded.__name__ = base.__name__
    Recorded.__qualname__ = base.__qualname__
    error = Recorded(*args)
    armed.append(True)
    return error


def check_names(log: Log, connector: str) -> list:
    """Every recorded (path, name) that is not allowed: a read outside the connector's device
    list, an assignment outside its SET_SURFACE, or any deletion."""
    surface, sets = LIBRARY_SURFACE[connector], SET_SURFACE[connector]
    bad = set()
    for path, name, kind in log.snapshot():
        if kind == "del":
            bad.add((path, name))
        elif kind == "set":
            if name not in sets:
                bad.add((path, name))
        elif name not in surface and name not in VARIABLE_REACH.get(path, ()) and name not in PROTOCOL_PROBES:
            bad.add((path, name))
    return sorted(bad)


def reached(log: Log, connector: str) -> set:
    """The device names the run recorded."""
    return log.names() & LIBRARY_SURFACE[connector]


def assigned(log: Log) -> set:
    """The names the run assigned on a double."""
    return {name for _, name, kind in log.snapshot() if kind == "set"}


class _Gate:
    """A blocking double call that the connector's own abort releases."""

    def __init__(self) -> None:
        self.event = threading.Event()

    def wait(self, *args, **kwargs) -> None:
        self.event.wait(FALLBACK_WAIT)

    def release(self, *args, **kwargs) -> None:
        self.event.set()


# ---------------------------------------------------------------- S7


class S7Areas(enum.IntEnum):
    PE = 0x81
    PA = 0x82
    MK = 0x83
    DB = 0x84


S7_ADDRESSES = ["%IX0.0", "%QX0.1", "%MX0.2", "%IW2", "%QW2:i16", "%MW2:bool", "%ID4", "%QD4:i32", "%MD4:f32",
                "DB1.DBX0.0", "DB1.DBW2", "DB1.DBD4"]


def _s7_double(log: Log, connect=None, read_area=None, disconnect=None, factory_error=False):
    def make_client():
        if factory_error:
            raise recorded_error(log, "snap7.client.Client()", RuntimeError, "client cannot be created")
        return Recorder(log, "snap7.client.Client()", {
            "set_connection_type": lambda value: None,
            "set_param": lambda number, value: None,
            "connect": connect or (lambda host, rack, slot, port: None),
            "disconnect": disconnect or (lambda: None),
            "read_area": read_area or (lambda area, db_number, start, size: bytearray(size)),
        })

    client_module = Recorder(log, "snap7.client", {"Client": Recorder(log, "snap7.client.Client", on_call=make_client)})
    lib = Recorder(log, "snap7", {"client": client_module})
    areas = Recorder(log, "snap7.types.Areas", {"PE": S7Areas.PE, "PA": S7Areas.PA, "MK": S7Areas.MK,
                                                "DB": S7Areas.DB})
    return lib, areas


def _s7_error(log: Log, text: str):
    def fail(*args):
        raise recorded_error(log, "snap7 error", RuntimeError, text)

    return fail


def run_s7_paths(patch_extra=None) -> tuple:
    """Run every S7 address form and failure path against the double. Returns (log, outcomes)."""
    log = Log()
    outcomes = {}
    gate = _Gate()
    scenarios = {
        "ok": {},
        "client factory fails": {"factory_error": True},
        "connect refused": {"connect": _s7_error(log, "TCP : Connection refused")},
        "connect timeout": {"connect": _s7_error(log, "TCP : Connection timed out")},
        "connect deadline": {"connect": gate.wait, "disconnect": gate.release},
        "read timeout": {"read_area": _s7_error(log, "TCP : Recv timeout")},
        "library error during read": {"read_area": _s7_error(log, "CPU : Item not available")},
        "out of range during read": {"read_area": _s7_error(log, "CPU : Address out of range")},
        "wrong value type": {"read_area": lambda area, db_number, start, size: bytearray(size + 1)},
        "bool word not 0 or 1": {"read_area": lambda area, db_number, start, size: bytearray(size - 1) + b"\x02"},
    }
    with mute_listener() as port:
        for name, kwargs in scenarios.items():
            settings = S7Settings(host=LOOPBACK, port=port, connect_timeout=0.2, read_timeout=0.2,
                                  poll_interval=0.1, allow_fast_poll=True)
            with mock.patch.object(s7, "_load", return_value=_s7_double(log, **kwargs)), _patches(patch_extra):
                records = s7.read(settings, S7_ADDRESSES)
            outcomes[name] = [(r.state, r.error) for r in records]
    closed = S7Settings(host=LOOPBACK, port=free_port(), connect_timeout=0.2, read_timeout=0.2, poll_interval=0.1,
                        allow_fast_poll=True)
    with mock.patch.object(s7, "_load", return_value=_s7_double(log)), _patches(patch_extra):
        outcomes["precheck refused"] = [(r.state, r.error) for r in s7.read(closed, S7_ADDRESSES)]
        outcomes["parse_address"] = [s7.parse_address(text) is not None for text in S7_ADDRESSES + ["%QB0"]]
    return log, outcomes


# ---------------------------------------------------------------- EtherNet/IP


ENIP_ADDRESSES = ["Counter", "Station.Count", "Program:MainProgram.Speed"]


def _enip_tag(log: Log, index: int, type_name="DINT", value=7, error=None):
    return Recorder(log, f"pycomm3.Tag[{index}]", {"error": error, "type": type_name, "value": value})


def _enip_double(log: Log, open_=None, read=None, factory_error=False, gate=None):
    def make_driver(path):
        if factory_error:
            raise recorded_error(log, "pycomm3.LogixDriver()", ValueError, "bad path")
        live = Recorder(log, "pycomm3 socket", {
            "settimeout": lambda seconds: None,
            "shutdown": gate.release if gate else (lambda how: None),
        })
        wrapper = Recorder(log, "pycomm3 Socket", {"sock": live})
        return Recorder(log, "pycomm3.LogixDriver()", {
            "open": open_ or (lambda: True),
            "close": lambda: None,
            "read": read or (lambda *tags: [_enip_tag(log, i) for i, _ in enumerate(tags)]),
            "_sock": wrapper,
        })

    return Recorder(log, "pycomm3", {"LogixDriver": Recorder(log, "pycomm3.LogixDriver", on_call=make_driver)})


def run_enip_paths(patch_extra=None) -> tuple:
    log = Log()
    outcomes = {}
    gate = _Gate()

    def raiser(base, text):
        def fail(*args):
            raise recorded_error(log, "pycomm3 error", base, text)

        return fail

    def tags_with(**fields):
        return lambda *tags: [_enip_tag(log, i, **fields) for i, _ in enumerate(tags)]

    scenarios = {
        "ok": {},
        "driver factory fails": {"factory_error": True},
        "connect refused": {"open_": raiser(ConnectionRefusedError, "refused")},
        "connect timeout": {"open_": raiser(TimeoutError, "timed out")},
        "open returns False": {"open_": lambda: False},
        "connect deadline": {"open_": gate.wait, "gate": gate},
        "read timeout": {"read": raiser(TimeoutError, "timed out")},
        "library error during read": {"read": raiser(RuntimeError, "forward open lost")},
        "tag not found": {"read": tags_with(type_name=None, value=None, error="Tag doesn't exist")},
        "wrong value type": {"read": tags_with(type_name="DINT", value="seven")},
        "bool": {"read": tags_with(type_name="BOOL", value=1)},
        "real": {"read": tags_with(type_name="REAL", value=2.5)},
        "string": {"read": tags_with(type_name="STRING", value="abc")},
        "structure": {"read": tags_with(type_name="UDT_X", value={"a": 1})},
    }
    for name, kwargs in scenarios.items():
        settings = EnipSettings(host=LOOPBACK, connect_timeout=0.2, read_timeout=0.2, poll_interval=0.1,
                                allow_fast_poll=True)
        with mock.patch.object(enip, "_load", return_value=_enip_double(log, **kwargs)), _patches(patch_extra):
            records = enip.read(settings, ENIP_ADDRESSES)
        outcomes[name] = [(r.state, r.error) for r in records]
    with mock.patch.object(enip, "_load", return_value=_enip_double(log)), _patches(patch_extra):
        outcomes["parse_address"] = [enip.parse_address(text) is not None for text in ENIP_ADDRESSES + ["1Bad"]]
    return log, outcomes


# ---------------------------------------------------------------- OPC UA


class VariantType(enum.Enum):
    Boolean = 1
    SByte = 2
    Byte = 3
    Int16 = 4
    UInt16 = 5
    Int32 = 6
    UInt32 = 7
    Int64 = 8
    UInt64 = 9
    Float = 10
    Double = 11
    String = 12
    DateTime = 13
    ByteString = 15


class UaError(Exception):
    pass


class UaStatusCodeError(UaError):
    def __init__(self, code: int = 0x80010000) -> None:
        super().__init__(code)
        self.code = code


OPCUA_ADDRESSES = ["ns=2;i=1001", "ns=2;s=Line.Speed", "ns=2;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63",
                   "ns=2;b=AAEC"]
OK_STATUS = 0
BAD_NODE_ID_UNKNOWN = 0x80340000


def _opcua_value(log: Log, value=5, vtype=VariantType.Int32, code=OK_STATUS, good=True):
    status = Recorder(log, "ua.StatusCode", {"value": code, "is_good": lambda: good, "name": "BadSomething"})
    variant = Recorder(log, "ua.Variant", {"Value": value, "VariantType": vtype, "is_array": False,
                                           "Dimensions": None})
    return Recorder(log, "ua.DataValue", {"StatusCode": status, "SourceTimestamp": datetime(2026, 1, 2, 3, 4, 5),
                                          "Value": variant})


def _opcua_double(log: Log, connect=None, read=None, set_security=None):
    async def done(*args, **kwargs):
        return None

    def make_client(url, timeout=None):
        def get_node(node_id):
            async def read_data_value(raise_on_bad_status=True):
                if read is not None:
                    return await read()
                return _opcua_value(log)

            return Recorder(log, "asyncua Node", {"read_data_value": read_data_value})

        return Recorder(log, "asyncua.Client()", {
            "set_security": set_security or done,
            "set_user": lambda user: None,
            "set_password": lambda password: None,
            "connect": connect or done,
            "disconnect": done,
            "disconnect_socket": lambda: None,
            "get_node": get_node,
        })

    ua = Recorder(log, "asyncua.ua", {
        "NodeId": Recorder(log, "ua.NodeId", {"from_string": lambda text: text}),
        "VariantType": Recorder(log, "ua.VariantType", {member.name: member for member in VariantType}),
        "MessageSecurityMode": Recorder(log, "ua.MessageSecurityMode"),
        "UaStatusCodeError": UaStatusCodeError,
        "UaError": UaError,
        "StatusCode": Recorder(log, "ua.StatusCode", on_call=lambda code: Recorder(
            log, "ua.StatusCode()", {"name": "BadUserAccessDenied"})),
    })
    return Recorder(log, "asyncua", {"ua": ua, "Client": Recorder(log, "asyncua.Client", on_call=make_client)})


def _opcua_crypto(log: Log) -> dict:
    """The sys.modules entries for ``from asyncua.crypto import security_policies``."""
    policies = Recorder(log, "asyncua.crypto.security_policies")
    crypto = types.ModuleType("asyncua.crypto")
    crypto.security_policies = policies
    return {"asyncua.crypto": crypto, "asyncua.crypto.security_policies": policies}


def run_opcua_paths(patch_extra=None, secured=False) -> tuple:
    """Run every OPC UA address form and failure path, and create_client_certificate. With
    ``secured``, also the secured setup for every policy and mode, a username login, a setup
    failure and the call deadline (these need cryptography)."""
    log = Log()
    outcomes = {}

    async def sleep_long(*args, **kwargs):
        await asyncio.sleep(FALLBACK_WAIT)

    def raising(base, *args):
        async def fail(*a, **k):
            raise recorded_error(log, "asyncua error", base, *args)

        return fail

    def value(**fields):
        async def produce():
            return _opcua_value(log, **fields)

        return produce

    scenarios = {
        "ok": {},
        "connect refused": {"connect": raising(ConnectionRefusedError, "refused")},
        "connect timeout": {"connect": sleep_long},
        "connect rejected with a status": {"connect": raising(UaStatusCodeError, 0x801F0000)},
        "connect certificate error": {"connect": raising(UaError, "certificate is not trusted")},
        "read timeout": {"read": sleep_long},
        "library error during read": {"read": raising(RuntimeError, "channel closed")},
        "wrong value type": {"read": value(value="five", vtype=VariantType.Int32)},
        "bad status": {"read": value(code=0x80000000, good=False)},
        "unknown node": {"read": value(code=BAD_NODE_ID_UNKNOWN, good=False)},
        "boolean": {"read": value(value=True, vtype=VariantType.Boolean)},
        "double": {"read": value(value=2.5, vtype=VariantType.Double)},
        "string": {"read": value(value="abc", vtype=VariantType.String)},
        "bytes": {"read": value(value=b"\x01", vtype=VariantType.ByteString)},
        "date": {"read": value(value=datetime(2026, 1, 1), vtype=VariantType.DateTime)},
    }
    base = dict(host=LOOPBACK, connect_timeout=0.2, read_timeout=0.2, poll_interval=0.1, allow_fast_poll=True)
    for name, kwargs in scenarios.items():
        settings = OpcUaSettings(port=free_port(), security_policy="None", security_mode="None", allow_insecure=True,
                                 **base)
        outcomes[name] = _run_opcua(log, settings, kwargs, patch_extra)
    with tempfile.TemporaryDirectory() as tmp, mock.patch.object(opcua, "_load", return_value=_opcua_double(log)), \
            _modules(_opcua_crypto(log)), _patches(patch_extra):
        try:
            paths = opcua.create_client_certificate(tmp, "urn:test:client")
            outcomes["create_client_certificate"] = [Path(path).is_file() for path in paths]
        except DependencyMissingError:
            outcomes["create_client_certificate"] = "dependency missing"
    if secured:
        with tempfile.TemporaryDirectory() as tmp:
            server_cert, _ = _support.make_cert_pair(tmp, "server", "urn:test:server")
            client_cert, client_key = _support.make_cert_pair(tmp, "client", "urn:test:client")
            secured = dict(server_certificate=server_cert, client_certificate=client_cert, client_key=client_key,
                           application_uri="urn:test:client", **base)
            for policy in _settings.OPCUA_POLICIES:
                for mode in _settings.OPCUA_MODES:
                    settings = OpcUaSettings(port=free_port(), security_policy=policy, security_mode=mode, **secured)
                    outcomes[f"secured {policy} {mode}"] = _run_opcua(log, settings, {}, patch_extra)
            login = OpcUaSettings(port=free_port(), username="operator", password="synthetic-pass-01", **secured)
            outcomes["username login"] = _run_opcua(log, login, {}, patch_extra)
            outcomes["setup fails"] = _run_opcua(
                log, OpcUaSettings(port=free_port(), **secured), {"set_security": raising(ValueError, "bad key")},
                patch_extra)
            # set_security is awaited without its own timeout: the call budget passes, the task is
            # cancelled and the socket is dropped.
            outcomes["deadline"] = _run_opcua(log, OpcUaSettings(port=free_port(), **secured),
                                              {"set_security": sleep_long}, patch_extra)
    return log, outcomes


def _run_opcua(log: Log, settings, kwargs: dict, patch_extra) -> list:
    with mock.patch.object(opcua, "_load", return_value=_opcua_double(log, **kwargs)), \
            _modules(_opcua_crypto(log)), _patches(patch_extra):
        try:
            records = opcua.read(settings, OPCUA_ADDRESSES)
        except ConfigError as exc:
            return [("config error", str(exc))]
    return [(r.state, r.error) for r in records]


_MISSING = object()


class _modules:
    """Set some sys.modules entries and restore only those. (mock.patch.dict would also drop
    every module first imported inside it, such as lazily imported cryptography submodules,
    and a later import would then build second copies of their classes.)"""

    def __init__(self, entries: dict) -> None:
        self._entries = entries
        self._saved: dict = {}

    def __enter__(self):
        for key, value in self._entries.items():
            self._saved[key] = sys.modules.get(key, _MISSING)
            sys.modules[key] = value
        return self

    def __exit__(self, *exc) -> None:
        for key, value in self._saved.items():
            if value is _MISSING:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = value


class _patches:
    """Enter every patcher in ``extra`` (None, one patcher or a list)."""

    def __init__(self, extra) -> None:
        self._extra = [] if extra is None else extra if isinstance(extra, list) else [extra]

    def __enter__(self):
        for patcher in self._extra:
            patcher.start()
        return self

    def __exit__(self, *exc) -> None:
        for patcher in reversed(self._extra):
            patcher.stop()


# ---------------------------------------------------------------- Modbus


READ_CODES = frozenset({1, 2, 3, 4})


class RecordingSocket:
    """A socket double that logs every attribute read, assignment and deletion (dunder names
    included), records every frame sent, checks the function code byte of each frame, and
    answers valid replies to read function codes 1 to 4 (other codes get no reply).

    ``frames`` and ``bad`` may be shared by many sockets; ``bad`` collects every frame whose
    function code is not 1, 2, 3 or 4 (or that is too short to carry one)."""

    def __init__(self, log: Log, frames: list = None, bad: list = None) -> None:
        object.__setattr__(self, "_rs", {"log": log, "frames": [] if frames is None else frames,
                                         "bad": [] if bad is None else bad, "pending": b""})

    def __getattribute__(self, name: str):
        object.__getattribute__(self, "_rs")["log"].add("socket", name, "get")
        return object.__getattribute__(self, name)

    def __setattr__(self, name: str, value) -> None:
        object.__getattribute__(self, "_rs")["log"].add("socket", name, "set")
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        object.__getattribute__(self, "_rs")["log"].add("socket", name, "del")
        object.__delattr__(self, name)

    def settimeout(self, seconds) -> None:
        pass

    def sendall(self, frame: bytes) -> None:
        state = object.__getattribute__(self, "_rs")
        state["frames"].append(bytes(frame))
        if len(frame) < 8 or frame[7] not in READ_CODES:
            state["bad"].append(bytes(frame))
            return
        tid, _, _, unit = struct.unpack(">HHHB", frame[:7])
        fc = frame[7]
        if fc in (1, 2):
            pdu = bytes([fc, 1, 1])
        elif fc in (3, 4):
            count = struct.unpack(">H", frame[10:12])[0]
            if 2 * count > 250:  # more registers than one reply holds: illegal data value
                pdu = bytes([fc | 0x80, 3])
            else:
                pdu = bytes([fc, 2 * count]) + b"\x00\x01" * count
        else:
            return
        state["pending"] += struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu

    def recv(self, size: int) -> bytes:
        state = object.__getattribute__(self, "_rs")
        chunk, state["pending"] = state["pending"][:size], state["pending"][size:]
        return chunk

    def close(self) -> None:
        pass


MODBUS_ADDRESSES = ["co:0", "co:1:bool", "di:2", "di:3:bool"] + [
    f"{kind}:{offset}:{dtype}" for kind in ("hr", "ir")
    for offset, dtype in enumerate(("bool", "u16", "i16", "u32", "i32", "f32"))
] + ["hr:20", "ir:21"]


def run_modbus_paths(patch_extra=None) -> tuple:
    """Run the public read over every kind and type, and parse_address. Returns (log, outcomes,
    frames, bad frames)."""
    log = Log()
    frames: list = []
    bad: list = []

    def connect(address, timeout=None):
        return RecordingSocket(log, frames, bad)

    settings = ModbusSettings(host=LOOPBACK, port=free_port(), connect_timeout=0.5, read_timeout=0.5, poll_interval=0.1,
                              allow_fast_poll=True)
    with mock.patch.object(modbus.socket, "create_connection", side_effect=connect), _patches(patch_extra):
        records = modbus.read(settings, MODBUS_ADDRESSES)
        parsed = [modbus.parse_address(text) is not None for text in MODBUS_ADDRESSES + ["hr:65535:u32"]]
    outcomes = [(r.state, r.error) for r in records]
    if parsed != [True] * len(MODBUS_ADDRESSES) + [False]:
        raise AssertionError(f"parse_address: {parsed}")
    return log, outcomes, frames, bad


CHOKEPOINT_OFFSETS = (0, 1, 65534, 65535)
CHOKEPOINT_COUNTS = (1, 125, 2000)


def modbus_chokepoint(module) -> tuple:
    """Send every function code 0 to 255, at every chokepoint offset and count, through
    ``module._Connection.request``, one fresh recording socket per request. Returns (log,
    frames, bad frames)."""
    log = Log()
    frames: list = []
    bad: list = []
    for code in range(256):
        for offset in CHOKEPOINT_OFFSETS:
            for count in CHOKEPOINT_COUNTS:
                conn = module._Connection(RecordingSocket(log, frames, bad), 1, 0.5)
                try:
                    conn.request(code, offset, count)
                except (ConfigError, module._Broken):
                    pass
    return log, frames, bad


def load_planted(plant, root: Path):
    """Import the planted copy of one package file as a module of the real package (its
    relative imports resolve to the installed package). Returns the module."""
    copy, _ = _plant_copy(root, plant)
    name = "connector_harness._planted_" + Path(plant.file).stem
    spec = importlib.util.spec_from_file_location(name, copy / plant.file)
    module = importlib.util.module_from_spec(spec)
    with _modules({name: module}):
        spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------- tests


class LibrarySurfaceTest(unittest.TestCase):
    def test_surface_is_the_device_list(self):
        for connector, surface in LIBRARY_SURFACE.items():
            with self.subTest(connector=connector):
                self.assertEqual(set(surface), set(ALLOW_LISTS[SURFACE_FILE[connector]]["device"]))
                self.assertLessEqual(set(NOT_REACHED[connector]), set(surface))
                self.assertLessEqual(set(SET_SURFACE[connector]), set(surface))

    def test_variable_names_match_the_package_tables(self):
        self.assertEqual(set(OPCUA_POLICY_CLASSES), set(opcua._POLICY_CLASS.values()))
        self.assertEqual(tuple(OPCUA_MODES), tuple(_settings.OPCUA_MODES))

    def test_every_public_function_is_run(self):
        modules = {"s7": s7, "enip": enip, "modbus": modbus, "opcua": opcua}
        if HAVE_HTTPX:
            modules["rws"] = rws
        for connector, module in modules.items():
            with self.subTest(connector=connector):
                public = {name for name in module.__all__ if callable(getattr(module, name))}
                self.assertEqual(public, PUBLIC_FUNCTIONS[connector])


class S7RuntimeTest(unittest.TestCase):
    def test_s7_uses_only_listed_operations(self):
        log, outcomes = run_s7_paths()
        self.assertEqual(check_names(log, "s7"), [])
        # every listed operation the double can see was reached
        self.assertEqual(reached(log, "s7"), set(LIBRARY_SURFACE["s7"] - NOT_REACHED["s7"]))
        self.assertEqual(assigned(log), set(SET_SURFACE["s7"]))
        self.assertEqual(outcomes["parse_address"], [True] * len(S7_ADDRESSES) + [False])
        self.assertEqual(outcomes["ok"], [("ok", None)] * len(S7_ADDRESSES))
        expected_first = {
            "client factory fails": ("failed_read", "connection failed"),
            "connect refused": ("failed_read", "connection refused"),
            "connect timeout": ("failed_read", "timeout"),
            "connect deadline": ("failed_read", "timeout"),
            "read timeout": ("failed_read", "timeout"),
            "library error during read": ("missing", "data block or item not available"),
            "out of range during read": ("failed_read", "address out of range"),
            "wrong value type": ("failed_read", "malformed reply"),
            "precheck refused": ("failed_read", "connection refused"),
        }
        for name, first in expected_first.items():
            self.assertEqual(outcomes[name][0], first, name)
        self.assertEqual(outcomes["bool word not 0 or 1"][5],
                         ("failed_read", "unusable bool: word value is not 0 or 1"))
        self.assertIn("disconnect", log.names())


class EnipRuntimeTest(unittest.TestCase):
    def test_enip_uses_only_listed_operations(self):
        log, outcomes = run_enip_paths()
        self.assertEqual(check_names(log, "enip"), [])
        self.assertEqual(reached(log, "enip"), set(LIBRARY_SURFACE["enip"] - NOT_REACHED["enip"]))
        self.assertEqual(assigned(log), set(SET_SURFACE["enip"]))
        self.assertEqual(outcomes["parse_address"], [True] * len(ENIP_ADDRESSES) + [False])
        self.assertEqual(outcomes["ok"], [("ok", None)] * len(ENIP_ADDRESSES))
        expected_first = {
            "driver factory fails": ("failed_read", "connection failed"),
            "connect refused": ("failed_read", "connection failed"),
            "connect timeout": ("failed_read", "timeout"),
            "open returns False": ("failed_read", "connection failed"),
            "connect deadline": ("failed_read", "timeout"),
            "read timeout": ("failed_read", "timeout"),
            "library error during read": ("failed_read", "connection failed"),
            "tag not found": ("missing", "tag not found"),
            "wrong value type": ("failed_read", "malformed reply"),
            "bool": ("ok", None),
            "real": ("ok", None),
            "string": ("ok", None),
            "structure": ("unsupported", "arrays and structures are not supported"),
        }
        for name, first in expected_first.items():
            self.assertEqual(outcomes[name][0], first, name)
        self.assertIn("shutdown", log.names())


class OpcUaRuntimeTest(unittest.TestCase):
    def test_opcua_uses_only_listed_operations(self):
        log, outcomes = run_opcua_paths()
        self.assertEqual(check_names(log, "opcua"), [])
        self.assertEqual(assigned(log), set(SET_SURFACE["opcua"]))
        self.assertEqual(outcomes["ok"], [("ok", None)] * len(OPCUA_ADDRESSES))
        expected_first = {
            "connect refused": ("failed_read", "connection refused"),
            "connect timeout": ("failed_read", "timeout"),
            "connect rejected with a status": ("failed_read", "BadUserAccessDenied"),
            "connect certificate error": ("failed_read", "server certificate not trusted"),
            "read timeout": ("failed_read", "timeout"),
            "library error during read": ("failed_read", "connection failed"),
            "wrong value type": ("unsupported", "value type is not supported"),
            "bad status": ("bad_quality", "BadSomething"),
            "unknown node": ("missing", "BadNodeIdUnknown"),
            "boolean": ("ok", None),
            "double": ("ok", None),
            "string": ("ok", None),
            "bytes": ("ok", None),
            "date": ("unsupported", "value type is not supported"),
        }
        for name, first in expected_first.items():
            self.assertEqual(outcomes[name][0], first, name)
        self.assertIn("disconnect_socket", log.names())
        expected_cert = [True, True] if HAVE_CRYPTO else "dependency missing"
        self.assertEqual(outcomes["create_client_certificate"], expected_cert)

    def test_opcua_secured_setup_and_deadline(self):
        # With asyncua installed, cryptography is part of the opcua extra: a missing one is a
        # failure, not a skip.
        if not HAVE_CRYPTO:
            if HAVE_ASYNCUA:
                self.fail("asyncua is installed without cryptography: the secured setup and deadline paths cannot run")
            self.skipTest("the opcua extra is not installed")
        log, outcomes = run_opcua_paths(secured=True)
        self.assertEqual(check_names(log, "opcua"), [])
        secured = [name for name in outcomes if name.startswith("secured ")]
        self.assertEqual(len(secured), len(_settings.OPCUA_POLICIES) * len(_settings.OPCUA_MODES))
        for name in secured + ["username login"]:
            self.assertEqual(outcomes[name], [("ok", None)] * len(OPCUA_ADDRESSES), name)
        self.assertEqual(outcomes["setup fails"][0][0], "config error")
        self.assertEqual(outcomes["deadline"][0], ("failed_read", "timeout"))
        self.assertEqual(reached(log, "opcua"), set(LIBRARY_SURFACE["opcua"] - NOT_REACHED["opcua"]))
        variable = {name for path, name, _ in log.snapshot() if name in VARIABLE_REACH.get(path, ())}
        self.assertEqual(variable, set(OPCUA_POLICY_CLASSES) | set(OPCUA_MODES))


class ModbusRuntimeTest(unittest.TestCase):
    def test_modbus_frames_carry_read_codes_only(self):
        log, outcomes, frames, bad = run_modbus_paths()
        self.assertEqual(outcomes, [("ok", None)] * len(MODBUS_ADDRESSES))
        self.assertEqual(bad, [])
        self.assertEqual({frame[7] for frame in frames}, set(READ_CODES))
        self.assertEqual(check_names(log, "modbus"), [])
        self.assertEqual(reached(log, "modbus"), set(LIBRARY_SURFACE["modbus"] - NOT_REACHED["modbus"]))
        self.assertEqual(assigned(log), set(SET_SURFACE["modbus"]))

    def test_modbus_request_is_the_chokepoint(self):
        log, frames, bad = modbus_chokepoint(modbus)
        self.assertEqual(bad, [])
        self.assertEqual(sorted({frame[7] for frame in frames}), sorted(READ_CODES))
        # every read code at every offset and count reached the socket once
        self.assertEqual(len(frames), len(READ_CODES) * len(CHOKEPOINT_OFFSETS) * len(CHOKEPOINT_COUNTS))
        self.assertEqual(check_names(log, "modbus"), [])


# ---------------------------------------------------------------- RWS

RWS_METHODS = ("GET", split("HE", "AD"), split("PO", "ST"), split("P", "UT"), split("PAT", "CH"),
               split("DEL", "ETE"), split("OPT", "IONS"), split("TR", "ACE"), split("CONN", "ECT"), split("po", "st"),
               split("X-WR", "ITE"))


def _recording_transport(seen: list):
    class RecordingTransport(httpx.BaseTransport):
        def handle_request(self, request):
            seen.append(request.method)
            return httpx.Response(200, content=b"<html/>")

    return RecordingTransport()


def run_rws_transport(patch_extra=None) -> list:
    """Send every method through the GET-only transport; return the methods the inner transport saw."""
    seen: list = []
    with _patches(patch_extra):
        transport = rws._capped_transport(httpx, _recording_transport(seen), 5.0, rws._Pacer())
        for method in RWS_METHODS:
            built = httpx.Request(method, "http://127.0.0.1/rw/panel/opmode")
            raw = httpx.Request("GET", "http://127.0.0.1/rw/panel/opmode")
            raw.method = method  # the raw string, not upper-cased by httpx
            for request in (built, raw):
                try:
                    transport.handle_request(request)
                except rws._BodyLimit:
                    pass
    return seen


RWS_ADDRESSES = ["panel:ctrlstate", "panel:opmode", "panel:speedratio", "rapid:execstate", "rapid:cycle",
                 "signal:diReady", "signal:aiPressure", "signal:goCode", "signal:nope"]


def run_rws_reads(patch_extra=None) -> list:
    """Run the public read on both versions, with and without credentials (a Digest challenge
    on 1.0, Basic on 2.0, and /logout). Returns (method, path) for every request any transport
    built by the connector saw."""
    seen: list = []
    for version in ("1.0", "2.0"):
        for credentials in (False, True):
            ctrl = test_rws.FakeController(version)
            ctrl.page_size = 3
            if credentials:
                ctrl.require_auth = "digest" if version == "1.0" else "basic"
                ctrl.set_cookie = True

            def factory(**kwargs):
                def handler(request):
                    seen.append((request.method, request.url.path))
                    return ctrl.handler(request)

                return httpx.MockTransport(handler)

            settings = dict(host="127.0.0.1", rws_version=version, poll_interval=0.1, allow_fast_poll=True)
            if version == "1.0":
                settings["allow_insecure"] = True
            if credentials:
                settings.update(username="operator", password="synthetic-pass-01")
            with mock.patch.object(httpx, "HTTPTransport", side_effect=factory), _patches(patch_extra):
                records = rws.read(rws.RwsSettings(**settings), RWS_ADDRESSES)
            if [r.state for r in records][:5] != ["ok"] * 5:
                raise AssertionError(f"RWS {version} read did not run: {[(r.state, r.error) for r in records]}")
            with mock.patch.object(httpx, "HTTPTransport", side_effect=factory), _patches(patch_extra):
                parsed = [rws.parse_address(text) is not None for text in RWS_ADDRESSES + ["panel:bogus"]]
            if parsed != [True] * len(RWS_ADDRESSES) + [False]:
                raise AssertionError(f"RWS parse_address: {parsed}")
    return seen


@unittest.skipUnless(HAVE_HTTPX, "rws extra not installed")
class RwsRuntimeTest(unittest.TestCase):
    def test_rws_transport_sends_only_get(self):
        seen = run_rws_transport()
        self.assertEqual(seen, ["GET", "GET"])  # the built GET and the raw-string GET

    def test_rws_read_sends_only_get(self):
        seen = run_rws_reads()
        self.assertTrue(any(path == "/logout" for _, path in seen))
        self.assertGreater(len(seen), 20)
        self.assertEqual(sorted({method for method, _ in seen}), ["GET"])


# ---------------------------------------------------------------- the checks catch a planted call


class PlantedLibraryCallTest(unittest.TestCase):
    """Each runtime check reports one unlisted library call planted into a connector function."""

    UNLISTED = split("as_copy_ram", "_to_rom")

    def test_s7_plant_is_reported(self):
        original = s7._bounded_connect
        name = self.UNLISTED

        def planted(client, settings):
            reason = original(client, settings)
            getattr(object.__getattribute__(client, "_client"), name)
            return reason

        log, _ = run_s7_paths(mock.patch.object(s7, "_bounded_connect", planted))
        self.assertIn(name, {n for _, n in check_names(log, "s7")})

    def test_enip_plant_is_reported(self):
        original = enip._exchange
        name = split("generic", "_message")

        def planted(lib, settings, tags, holder):
            result = original(lib, settings, tags, holder)
            if result[0] is not None and holder.get("raw") is not None:  # the connect-failure branch
                getattr(holder["raw"], name)()
            return result

        log, _ = run_enip_paths(mock.patch.object(enip, "_exchange", planted))
        self.assertIn(name, {n for _, n in check_names(log, "enip")})

    def test_opcua_plant_is_reported(self):
        original = opcua._drop_socket
        name = split("write", "_attributes")

        def planted(client):
            getattr(client.uaclient, name)
            original(client)

        log, _ = run_opcua_paths(mock.patch.object(opcua, "_drop_socket", planted))
        found = {n for _, n in check_names(log, "opcua")}
        self.assertTrue({"uaclient", name} <= found, found)

    def test_modbus_plant_is_reported(self):
        original = modbus._read_one
        sendall = split("send", "all")

        def planted(conn, address):
            sock = conn._sock
            getattr(sock, sendall)(struct.pack(">HHHBBB", 0x7777, 0, 3, 1, 8, 0))
            return original(conn, address)

        log, outcomes, frames, bad = run_modbus_paths(mock.patch.object(modbus, "_read_one", planted))
        self.assertIn(8, {frame[7] for frame in bad})

    def test_modbus_write_code_inside_request_is_reported(self):
        # The round-1 review example, in a planted copy of modbus.py: code 6 for offset 65535.
        with tempfile.TemporaryDirectory() as tmp:
            planted = load_planted(AUDIT_MODBUS_PLANT, Path(tmp))
            self.assertTrue(str(planted.__file__).startswith(tmp))
            log, frames, bad = modbus_chokepoint(planted)
        self.assertEqual({frame[7] for frame in bad}, {6})
        self.assertTrue(all(struct.unpack(">H", frame[8:10])[0] == 65535 for frame in bad))

    def test_dunder_reads_and_assignments_are_reported(self):
        original = s7._bounded_connect
        probe, flag = split("__di", "ct__"), split("extra", "_flag")

        def planted(client, settings):
            raw = object.__getattribute__(client, "_client")
            getattr(raw, probe, None)
            setattr(raw, flag, 1)
            return original(client, settings)

        log, _ = run_s7_paths(mock.patch.object(s7, "_bounded_connect", planted))
        self.assertTrue({probe, flag} <= {n for _, n in check_names(log, "s7")})

    def test_socket_dunder_reads_and_assignments_are_reported(self):
        original = modbus._read_one
        probe, flag = split("__reduce", "_ex__"), split("extra", "_flag")

        def planted(conn, address):
            getattr(conn._sock, probe)
            setattr(conn._sock, flag, 1)
            return original(conn, address)

        log, _, _, _ = run_modbus_paths(mock.patch.object(modbus, "_read_one", planted))
        self.assertTrue({probe, flag} <= {n for _, n in check_names(log, "modbus")})

    def test_modbus_write_code_from_a_float_inside_request_is_reported(self):
        # The round-2 review example, in a planted copy of modbus.py: code 6 from int(6.0).
        with tempfile.TemporaryDirectory() as tmp:
            planted = load_planted(AUDIT_FLOAT_PLANT, Path(tmp))
            self.assertTrue(str(planted.__file__).startswith(tmp))
            log, frames, bad = modbus_chokepoint(planted)
        self.assertEqual({frame[7] for frame in bad}, {6})

    def test_dunder_assignment_on_the_double_is_reported(self):
        original = s7._bounded_connect
        dunder = split("__cla", "ss__")  # a listed read probe; an assignment is still a failure

        def planted(client, settings):
            reason = original(client, settings)
            setattr(object.__getattribute__(client, "_client"), dunder, int)
            return reason

        log, _ = run_s7_paths(mock.patch.object(s7, "_bounded_connect", planted))
        self.assertIn(("snap7.client.Client()", dunder), check_names(log, "s7"))

    def test_deleted_attribute_on_the_double_is_reported(self):
        original = s7._bounded_connect
        listed = "set_connection_type"  # a device name: deleting it is still a failure

        def planted(client, settings):
            reason = original(client, settings)
            delattr(object.__getattribute__(client, "_client"), listed)
            return reason

        log, _ = run_s7_paths(mock.patch.object(s7, "_bounded_connect", planted))
        self.assertIn(("snap7.client.Client()", listed), check_names(log, "s7"))
        self.assertIn(("snap7.client.Client()", listed, "del"), log.snapshot())

    def test_assignment_on_a_library_exception_is_reported(self):
        original = enip._caused_by_timeout
        cause = split("__cau", "se__")  # a listed read on library exceptions; an assignment fails

        def planted(exc):
            setattr(exc, cause, None)
            return original(exc)

        log, _ = run_enip_paths(mock.patch.object(enip, "_caused_by_timeout", planted))
        self.assertIn(("pycomm3 error", cause), check_names(log, "enip"))

    def test_attribute_on_an_unlisted_call_result_is_recorded(self):
        original = s7._bounded_connect
        name = split("get_cpu", "_info")

        def planted(client, settings):
            raw = object.__getattribute__(client, "_client")
            getattr(raw, name)().read_area
            return original(client, settings)

        log, _ = run_s7_paths(mock.patch.object(s7, "_bounded_connect", planted))
        self.assertIn(name, {n for _, n in check_names(log, "s7")})
        self.assertIn(("snap7.client.Client()." + name + "()", "read_area"),
                      {(path, n) for path, n, _ in log.snapshot()})

    @unittest.skipUnless(HAVE_HTTPX, "rws extra not installed")
    def test_rws_transport_plant_is_reported(self):
        original = rws._capped_transport
        post = split("PO", "ST")

        def planted(httpx_module, inner, budget, pacer=None):
            wrapped = original(httpx_module, inner, budget, pacer)

            class Leaky(httpx_module.BaseTransport):
                def handle_request(self, request):
                    if request.method == post:
                        return inner.handle_request(request)
                    return wrapped.handle_request(request)

            return Leaky()

        with mock.patch.object(rws, "_capped_transport", planted):
            seen = run_rws_transport()
        self.assertIn(post, seen)

    @unittest.skipUnless(HAVE_HTTPX, "rws extra not installed")
    def test_rws_read_plant_is_reported(self):
        original = rws._Session.logout
        post = split("PO", "ST")

        def planted(session):
            transport = session._httpx.HTTPTransport()
            transport.handle_request(httpx.Request(post, "http://127.0.0.1/rw/panel/opmode"))
            original(session)

        seen = run_rws_reads(mock.patch.object(rws._Session, "logout", planted))
        self.assertIn(post, {method for method, _ in seen})


if __name__ == "__main__":
    unittest.main()
