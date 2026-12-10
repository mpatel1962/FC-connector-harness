"""S7 connector against a mocked snap7 client, and the snap7 server when installed."""

from __future__ import annotations

import enum
import socket
import struct
import threading
import time
import types
import unittest
from unittest import mock

from . import _support
from ._support import LOOPBACK, check_records, free_port

from connector_harness import ConfigError, S7Settings, s7

S7_STATES = ("ok", "missing", "failed_read", "unsupported")
BANNED_CALLS = (
    "db_write", "write_area", "write_multi_vars", "db_fill", "plc_stop", "plc_hot_start", "plc_cold_start",
    "download", "copy_ram_to_rom", "ab_write", "eb_write", "mb_write", "tm_write", "ct_write", "as_db_write",
    "as_write_area", "set_plc_datetime", "set_plc_system_datetime", "compress", "delete",
)


class Areas(enum.IntEnum):
    PE = 0x81
    PA = 0x82
    MK = 0x83
    DB = 0x84


class FakeClient:
    memory: dict = {}
    connect_error = None
    break_on = None
    instances: list = []
    active = 0
    peak = 0
    guard = threading.Lock()

    def __init__(self):
        self.calls = []
        self.banned = []
        FakeClient.instances.append(self)

    def set_connection_type(self, value):
        self.calls.append(("set_connection_type", value))

    def set_param(self, number, value):
        self.calls.append(("set_param", number, value))

    def connect(self, host, rack, slot, port):
        self.calls.append(("connect", host, rack, slot, port))
        with FakeClient.guard:
            FakeClient.active += 1
            FakeClient.peak = max(FakeClient.peak, FakeClient.active)
        if FakeClient.connect_error is not None:
            raise FakeClient.connect_error

    def disconnect(self):
        self.calls.append(("disconnect",))
        with FakeClient.guard:
            FakeClient.active -= 1

    def read_area(self, area, db_number, start, size):
        self.calls.append(("read_area", area, db_number, start, size))
        time.sleep(0.01)
        if FakeClient.break_on == (area, db_number, start):
            raise RuntimeError("TCP : Connection reset by peer")
        if area == Areas.DB and db_number not in FakeClient.memory:
            raise RuntimeError("CPU : Item not available")
        block = FakeClient.memory.get((area, db_number) if area == Areas.DB else area, bytearray(64))
        if area == Areas.DB:
            block = FakeClient.memory[db_number]
        if start + size > len(block):
            raise RuntimeError("CPU : Address out of range")
        return bytearray(block[start:start + size])

    def __getattr__(self, name):
        if name in BANNED_CALLS:
            def banned(*args, **kwargs):
                self.banned.append(name)
                raise AssertionError("banned call")
            return banned
        raise AttributeError(name)


FAKE_LIB = types.SimpleNamespace(client=types.SimpleNamespace(Client=FakeClient))


def cfg(**kw) -> S7Settings:
    base = dict(host=LOOPBACK, poll_interval=0.1, allow_fast_poll=True)
    base.update(kw)
    return S7Settings(**base)


class GrammarTest(unittest.TestCase):
    ACCEPTED = {
        "%IX0.0": ("I", 0, 0, 0, 1, "bool"),
        "%qx1.7": ("Q", 0, 1, 7, 1, "bool"),
        "%MX10.2:bool": ("M", 0, 10, 2, 1, "bool"),
        "%IW4": ("I", 0, 4, None, 2, "u16"),
        "%MW2:i16": ("M", 0, 2, None, 2, "i16"),
        "%MW2:BOOL": ("M", 0, 2, None, 2, "bool"),
        "%MD100": ("M", 0, 100, None, 4, "u32"),
        "%QD8:f32": ("Q", 0, 8, None, 4, "f32"),
        "DB1.DBX0.0": ("DB", 1, 0, 0, 1, "bool"),
        "%DB2.DBW4": ("DB", 2, 4, None, 2, "u16"),
        "db3.dbd8:i32": ("DB", 3, 8, None, 4, "i32"),
        "DB65535.DBW65534": ("DB", 65535, 65534, None, 2, "u16"),
    }
    REJECTED = [
        "", "%IX0.8", "%IX0.9", "DB1.DBX0.8", "%IX0", "%IW0:f32", "%MD0:u16", "%IX0.0:u16", "DB0.DBW0",
        "DB1.DBW65535", "%ID65533", "DB70000.DBW0", "%IB0", "DB1.DBB0", "%XW0", "IW0", "DB1.DBW0:u64", " %MW0",
        "%MW0 ", "DB1.DBX0.0:i16",
    ]

    def test_accepted(self):
        for text, expected in self.ACCEPTED.items():
            with self.subTest(text=text):
                parsed = s7.parse_address(text)
                self.assertIsNotNone(parsed)
                self.assertEqual(
                    (parsed.area, parsed.db_number, parsed.byte, parsed.bit, parsed.size, parsed.dtype), expected
                )

    def test_rejected(self):
        for text in self.REJECTED:
            with self.subTest(text=text):
                self.assertIsNone(s7.parse_address(text))


class S7MockTest(unittest.TestCase):
    def setUp(self):
        FakeClient.instances = []
        FakeClient.connect_error = None
        FakeClient.break_on = None
        FakeClient.active = 0
        FakeClient.peak = 0
        db1 = bytearray(32)
        db1[0] = 0b0000_0101
        db1[2:4] = struct.pack(">H", 0xFFFE)
        db1[4:8] = struct.pack(">f", 2.5)
        db1[8:12] = struct.pack(">i", -7)
        db1[12:14] = struct.pack(">H", 1)
        db1[14:16] = struct.pack(">H", 3)
        FakeClient.memory = {1: db1}
        patcher = mock.patch.object(s7, "_load", return_value=(FAKE_LIB, Areas))
        patcher.start()
        self.addCleanup(patcher.stop)
        # The TCP pre-check is tested on its own (PrecheckTest); the mocked client has no port.
        precheck = mock.patch.object(s7, "_precheck", return_value=None)
        precheck.start()
        self.addCleanup(precheck.stop)

    def assert_clean(self):
        for client in FakeClient.instances:
            self.assertEqual(client.banned, [])
            names = [call[0] for call in client.calls]
            self.assertTrue(set(names) <= {"set_connection_type", "set_param", "connect", "disconnect", "read_area"})
            if "connect" in names:
                self.assertEqual(names[-1], "disconnect")

    def test_states_and_values(self):
        addresses = ["DB1.DBX0.0", "DB1.DBX0.1", "db1.dbx0.2", "DB1.DBW2", "DB1.DBW2:i16", "DB1.DBD4:f32",
                     "DB1.DBD8:i32", "DB1.DBW12:bool", "DB1.DBW14:bool", "DB9.DBW0", "DB1.DBD30", "%IX0.9",
                     "%MW0"]
        records = s7.read(cfg(max_age=0.0001), addresses)
        check_records(self, records, addresses, "not_exposed", S7_STATES)
        self.assertEqual(
            [(r.state, r.value) for r in records],
            [("ok", True), ("ok", False), ("ok", True), ("ok", 65534), ("ok", -2), ("ok", 2.5), ("ok", -7),
             ("ok", True), ("failed_read", None), ("missing", None), ("failed_read", None), ("unsupported", None),
             ("ok", 0)],
        )
        self.assertEqual(records[2].address, "db1.dbx0.2")  # not upper-cased
        for record in records:
            self.assertIsNone(record.quality_raw)
            self.assertIsNone(record.source_timestamp)
            self.assertNotIn(record.state, ("stale", "bad_quality"))
        self.assertEqual(records[0].source_id, f"s7://{LOOPBACK}:102/0/1")
        self.assert_clean()

    def test_bool_null_case(self):
        records = s7.read(cfg(), ["DB1.DBW14:bool", "DB9.DBX0.0", "%IX0.8"])
        for record in records:
            self.assertIsNone(record.value)
            self.assertEqual(record.value_type, "null")

    def test_setup_before_connect_least_privilege(self):
        s7.read(cfg(rack=0, slot=2, port=1102, connect_timeout=1.5, read_timeout=4.0), ["DB1.DBW2"])
        calls = FakeClient.instances[-1].calls
        self.assertEqual(calls[0], ("set_connection_type", 3))
        self.assertIn(("set_param", 3, 1500), calls)
        self.assertIn(("set_param", 4, 4000), calls)
        self.assertIn(("set_param", 5, 4000), calls)
        connect_index = [c[0] for c in calls].index("connect")
        self.assertEqual(calls[connect_index], ("connect", LOOPBACK, 0, 2, 1102))
        self.assertLess([c[0] for c in calls].index("set_connection_type"), connect_index)
        s7.read(cfg(connection_type="op"), ["DB1.DBW2"])
        self.assertEqual(FakeClient.instances[-1].calls[0], ("set_connection_type", 2))
        with self.assertRaises(ConfigError):
            cfg(connection_type="pg")
        self.assert_clean()

    def test_connect_failures(self):
        FakeClient.connect_error = RuntimeError(" TCP : Connection timed out")
        records = s7.read(cfg(), ["DB1.DBW2", "junk"])
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "timeout"), ("unsupported", "address is outside the grammar")])
        FakeClient.connect_error = RuntimeError("ISO : An error occurred during recv TCP : Connection refused")
        self.assertEqual(s7.read(cfg(), ["DB1.DBW2"])[0].error, "connection refused")
        self.assert_clean()

    def test_disconnect_after_a_refused_connect(self):
        FakeClient.connect_error = RuntimeError("ISO : An error occurred during recv TCP : Connection refused")
        records = s7.read(cfg(), ["DB1.DBW2", "DB1.DBW4"])
        self.assertEqual([(r.state, r.error) for r in records], [("failed_read", "connection refused")] * 2)
        names = [call[0] for call in FakeClient.instances[-1].calls]
        self.assertEqual(names[-2:], ["connect", "disconnect"])
        self.assertEqual(names.count("disconnect"), 1)
        self.assertNotIn("read_area", names)
        self.assertEqual(FakeClient.active, 0)

    def test_connect_budget_value(self):
        self.assertEqual(s7._connect_budget(cfg(connect_timeout=0.2, read_timeout=0.3)), 0.2 + 2 * 0.3 + 1.0)
        self.assertEqual(s7._connect_budget(cfg()), 3.0 + 2 * 5.0 + 1.0)

    def test_slow_connect_inside_the_budget_reads_ok(self):
        """A connect that ends after connect + read timeout, but inside the budget, reads ok."""

        class Slow(FakeClient):
            def connect(self, host, rack, slot, port):
                time.sleep(0.8)  # past 0.2 + 0.3, inside 0.2 + 2 * 0.3 + 1
                super().connect(host, rack, slot, port)

        lib = types.SimpleNamespace(client=types.SimpleNamespace(Client=Slow))
        with mock.patch.object(s7, "_load", return_value=(lib, Areas)):
            records = s7.read(cfg(connect_timeout=0.2, read_timeout=0.3), ["DB1.DBW2"])
        self.assertEqual((records[0].state, records[0].value), ("ok", 65534))
        self.assert_clean()

    def test_stalled_library_connect_is_bounded(self):
        """libsnap7's connect runs in a worker with a hard budget (connect + 2 x read + 1 s)."""
        release = threading.Event()

        class Stalling(FakeClient):
            def connect(self, host, rack, slot, port):
                self.calls.append(("connect", host, rack, slot, port))
                release.wait(10)  # stalls until disconnect() unblocks it
                raise RuntimeError("TCP : Connection reset by peer")

            def disconnect(self):
                self.calls.append(("disconnect",))
                release.set()

        lib = types.SimpleNamespace(client=types.SimpleNamespace(Client=Stalling))
        with mock.patch.object(s7, "_load", return_value=(lib, Areas)):
            start = time.monotonic()
            records = s7.read(cfg(connect_timeout=0.2, read_timeout=0.3), ["DB1.DBW2", "DB1.DBW4", "junk"])
            elapsed = time.monotonic() - start
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "timeout")] * 2 + [("unsupported", "address is outside the grammar")])
        budget = 0.2 + 2 * 0.3 + 1.0
        self.assertGreaterEqual(elapsed, budget)
        self.assertLess(elapsed, budget + 1.0)
        names = [call[0] for call in FakeClient.instances[-1].calls]
        self.assertNotIn("read_area", names)
        self.assertIn("disconnect", names)
        self.assertEqual(names[-1], "disconnect")
        self.assertFalse([t for t in threading.enumerate() if t.name == "connector-harness-read"])
        print(f"\n[s7 stalled library connect measured: {elapsed:.3f} s for budget {budget:.1f} s]")

    def test_connect_runs_in_a_worker_thread(self):
        seen = []

        class Recording(FakeClient):
            def connect(self, host, rack, slot, port):
                seen.append(threading.current_thread().name)
                super().connect(host, rack, slot, port)

        lib = types.SimpleNamespace(client=types.SimpleNamespace(Client=Recording))
        with mock.patch.object(s7, "_load", return_value=(lib, Areas)):
            records = s7.read(cfg(), ["DB1.DBW2"])
        self.assertEqual((records[0].state, records[0].value), ("ok", 65534))
        self.assertEqual(seen, ["connector-harness-read"])

    def test_broken_connection_marks_later_reads(self):
        FakeClient.break_on = (Areas.DB, 1, 2)
        records = s7.read(cfg(), ["DB1.DBX0.0", "DB1.DBW2", "DB1.DBW12", "nope"])
        self.assertEqual([r.state for r in records], ["ok", "failed_read", "failed_read", "unsupported"])
        self.assertEqual(records[2].error, "connection unusable")
        self.assert_clean()

    def test_no_parseable_address_means_no_client(self):
        s7.read(cfg(), ["%IX0.8", "nope"])
        self.assertEqual(FakeClient.instances, [])

    def test_proxy_exposes_only_reads(self):
        proxy = s7._ReadOnlyClient(FakeClient())
        for name in BANNED_CALLS + ("get_cpu_info", "set_connection_type", "db_read"):
            with self.subTest(name=name):
                with self.assertRaises(AttributeError):
                    getattr(proxy, name)

    def test_lock_shared_and_released(self):
        settings = cfg()
        errors = []

        def worker():
            try:
                for _ in range(3):
                    s7.read(settings, ["DB1.DBW2", "DB1.DBD4:f32"])
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(FakeClient.peak, 1)
        with mock.patch.object(s7, "make", side_effect=ConfigError("record state requires a value")):
            with self.assertRaises(ConfigError):
                s7.read(settings, ["DB1.DBW2"])
        self.assertEqual(FakeClient.instances[-1].calls[-1], ("disconnect",))
        self.assertEqual(s7.read(settings, ["DB1.DBW2"])[0].value, 65534)


class S7HostTest(unittest.TestCase):
    def test_host_must_be_an_ip_literal(self):
        for host in ("127.0.0.1", "192.0.2.10", "::1", "2001:db8::5"):
            with self.subTest(host=host):
                self.assertEqual(S7Settings(host=host).host, host)
        for host in ("localhost", "plc-01.local", "PLC", "cell7"):
            with self.subTest(host=host):
                with self.assertRaises(ConfigError) as caught:
                    S7Settings(host=host)
                self.assertNotIn(host, str(caught.exception))
                self.assertIsNone(caught.exception.__context__)


class PrecheckTest(unittest.TestCase):
    """The plain TCP pre-check that bounds the connect (libsnap7 has no TCP connect timeout)."""

    def setUp(self):
        FakeClient.instances = []
        patcher = mock.patch.object(s7, "_load", return_value=(FAKE_LIB, Areas))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_refused_port_never_reaches_the_library(self):
        records = s7.read(cfg(port=free_port()), ["DB1.DBW0", "junk"])
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "connection refused"), ("unsupported", "address is outside the grammar")])
        self.assertEqual(FakeClient.instances, [])

    def test_silent_target_times_out_within_connect_timeout(self):
        with _support.silent_listener() as port:
            if port is None:
                self.skipTest("this platform completes the handshake for a full backlog")
            start = time.monotonic()
            records = s7.read(cfg(port=port, connect_timeout=0.5), ["DB1.DBW0"])
            elapsed = time.monotonic() - start
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "timeout"))
        self.assertLess(elapsed, 0.5 + 1.0)
        self.assertEqual(FakeClient.instances, [])
        print(f"\n[s7 silent-target connect measured: {elapsed:.3f} s for connect_timeout 0.5 s]")

    def test_listening_target_passes_the_check(self):
        listener = socket.socket()
        listener.bind((LOOPBACK, 0))
        listener.listen(4)
        self.addCleanup(listener.close)
        settings = cfg(port=listener.getsockname()[1])
        self.assertIsNone(s7._precheck(settings))


@unittest.skipUnless(_support.has_module("snap7"), "s7 extra not installed")
class S7ServerTest(unittest.TestCase):
    """snap7's own server on 127.0.0.1 with a high port."""

    def setUp(self):
        import snap7

        self.snap7 = snap7
        self.server = snap7.server.Server()
        db_area = getattr(snap7.types, "srvAreaDB", None)
        if db_area is None:
            db_area = snap7.types.SrvArea.DB
        import ctypes

        self.db1 = (ctypes.c_uint8 * 16)()
        self.db1[0] = 0b10
        self.db1[2] = 0x12
        self.db1[3] = 0x34
        self.server.register_area(db_area, 1, self.db1)
        self.port = free_port()
        try:
            self.server.start(tcpport=self.port)
        except Exception as exc:  # pragma: no cover - depends on the image
            self.skipTest(f"snap7 server did not start: {type(exc).__name__}")
        self.addCleanup(self._stop)

    def _stop(self):
        try:
            self.server.stop()
        finally:
            self.server.destroy()

    def test_reads_against_server(self):
        settings = S7Settings(host=LOOPBACK, port=self.port, rack=0, slot=1, poll_interval=0.1, allow_fast_poll=True)
        records = s7.read(settings, ["DB1.DBX0.1", "DB1.DBX0.0", "DB1.DBW2", "%IX0.9"])
        self.assertEqual([(r.state, r.value) for r in records],
                         [("ok", True), ("ok", False), ("ok", 0x1234), ("unsupported", None)])
        self.assertEqual(bytes(self.db1[:4]), bytes([0b10, 0, 0x12, 0x34]))  # nothing written

    def test_absent_data_block(self):
        settings = S7Settings(host=LOOPBACK, port=self.port, poll_interval=0.1, allow_fast_poll=True)
        record = s7.read(settings, ["DB7.DBW0"])[0]
        self.assertIsNone(record.value)
        self.assertNotEqual(record.state, "ok")
        if record.state != "missing":
            self.skipTest(f"snap7 server reports an absent DB as {record.state}; 'missing' is covered by the mock")


@unittest.skipUnless(_support.has_module("snap7"), "s7 extra not installed")
class S7StallTest(unittest.TestCase):
    """The real libsnap7 against a TCP listener that accepts and never answers the ISO/COTP
    setup. libsnap7's own receive timeout may end the connect near read_timeout."""

    CONNECT = 0.5
    READ = 0.5

    def check_stall(self, first_bytes: bytes) -> float:
        budget = self.CONNECT + 2 * self.READ + 1.0
        with _support.mute_listener(first_bytes) as port:
            settings = S7Settings(host=LOOPBACK, port=port, connect_timeout=self.CONNECT, read_timeout=self.READ,
                                  poll_interval=0.1, allow_fast_poll=True)
            start = time.monotonic()
            records = s7.read(settings, ["DB1.DBW0", "DB1.DBX0.0", "junk"])
            elapsed = time.monotonic() - start
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "timeout")] * 2 + [("unsupported", "address is outside the grammar")])
        self.assertLess(elapsed, budget + 1.0)
        self.assertFalse([t for t in threading.enumerate() if t.name == "connector-harness-read"])
        return elapsed

    def test_accepted_then_silent(self):
        elapsed = self.check_stall(b"")
        print(f"\n[s7 image stall (accept + silence) measured: {elapsed:.3f} s for budget 2.5 s]")

    def test_accepted_then_one_partial_cotp_byte(self):
        elapsed = self.check_stall(b"\x03")
        print(f"\n[s7 image stall (accept + one TPKT byte) measured: {elapsed:.3f} s for budget 2.5 s]")


if __name__ == "__main__":
    unittest.main()
