"""Modbus connector against an in-test TCP server on 127.0.0.1."""

from __future__ import annotations

import threading
import time
import unittest
from unittest import mock

from . import _support
from ._support import LOOPBACK, ModbusServer, check_records, free_port, put_f32, put_u32

from connector_harness import ConfigError, ModbusSettings, modbus

ALL_STATES = ("ok", "missing", "stale", "failed_read", "bad_quality", "unsupported")
MODBUS_STATES = ("ok", "missing", "failed_read", "unsupported")


def settings(port: int, **kw) -> ModbusSettings:
    base = dict(host=LOOPBACK, port=port, poll_interval=0.1, allow_fast_poll=True, connect_timeout=1.0, read_timeout=1.0)
    base.update(kw)
    return ModbusSettings(**base)


class GrammarTest(unittest.TestCase):
    ACCEPTED = {
        "co:0": (1, 0, 1, "bool"),
        "CO:12": (1, 12, 1, "bool"),
        "co:7:bool": (1, 7, 1, "bool"),
        "di:65535": (2, 65535, 1, "bool"),
        "hr:0": (3, 0, 1, "u16"),
        "hr:10:i16": (3, 10, 1, "i16"),
        "Hr:10:U32": (3, 10, 2, "u32"),
        "hr:65534:f32": (3, 65534, 2, "f32"),
        "hr:3:bool": (3, 3, 1, "bool"),
        "ir:5:i32": (4, 5, 2, "i32"),
        "ir:65535": (4, 65535, 1, "u16"),
    }
    REJECTED = [
        "", "co", "co:", "co:-1", "co:1.5", "co:123456", "co:5:u16", "di:1:f32", "hr:65535:u32",
        "hr:65535:f32", "hr:1:u64", "hr:1:string", "40001", "%MW0", "hr :1", " hr:1", "hr:1 ",
        "xx:1", "hr:1:", "co:65536",
    ]

    def test_accepted(self):
        for text, (fc, offset, count, dtype) in self.ACCEPTED.items():
            with self.subTest(text=text):
                parsed = modbus.parse_address(text)
                self.assertIsNotNone(parsed)
                self.assertEqual((parsed.function_code, parsed.offset, parsed.count, parsed.dtype), (fc, offset, count, dtype))

    def test_rejected(self):
        for text in self.REJECTED:
            with self.subTest(text=text):
                self.assertIsNone(modbus.parse_address(text))


class ReadTest(unittest.TestCase):
    def setUp(self):
        self.server = ModbusServer()
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)

    def wait_closed(self):
        deadline = time.monotonic() + 3
        while self.server.open_connections and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.server.open_connections, 0)

    def test_ok_values_and_types(self):
        s = self.server
        s.coils[0] = True
        s.discrete[3] = False
        s.holding[1] = 0xFFFE
        s.holding[2] = 1
        put_u32(s.holding, 10, 70000)
        put_u32(s.inputs, 20, -5, signed=True)
        put_f32(s.inputs, 30, 1.5)
        addresses = ["co:0", "DI:3", "hr:1", "hr:1:i16", "hr:2:bool", "hr:10:u32", "ir:20:i32", "ir:30:f32"]
        records = modbus.read(settings(s.port, max_age=0.001), addresses)
        check_records(self, records, addresses, "not_exposed", ("ok",))
        values = [(r.value, r.value_type) for r in records]
        self.assertEqual(
            values,
            [(True, "bool"), (False, "bool"), (65534, "int"), (-2, "int"), (True, "bool"), (70000, "int"),
             (-5, "int"), (1.5, "float")],
        )
        for record in records:
            self.assertIsNone(record.quality_raw)
            self.assertIsNone(record.source_timestamp)
            self.assertIsNone(record.error)
            self.assertEqual(record.source_id, f"modbus://{LOOPBACK}:{s.port}/1")
        self.wait_closed()

    def test_states_missing_unsupported_failed(self):
        s = self.server
        s.exceptions[(3, 100)] = 2
        s.exceptions[(3, 101)] = 1
        s.exceptions[(3, 102)] = 4
        s.holding[5] = 2
        s.holding[6] = 9
        addresses = ["hr:100", "hr:101", "hr:102", "hr:5:bool", "nonsense", "hr:6"]
        records = modbus.read(settings(s.port), addresses)
        check_records(self, records, addresses, "not_exposed", MODBUS_STATES)
        self.assertEqual(
            [r.state for r in records], ["missing", "unsupported", "failed_read", "failed_read", "unsupported", "ok"]
        )
        self.assertEqual(records[2].error, "modbus exception 0x04")
        self.assertIn("unusable bool", records[3].error)
        self.assertEqual(records[5].value, 9)  # the connection stayed usable after exceptions
        self.wait_closed()

    def test_bool_null_case(self):
        s = self.server
        s.holding[1] = 7
        s.exceptions[(1, 4)] = 2
        records = modbus.read(settings(s.port), ["hr:1:bool", "co:4", "co:bad"])
        for record in records:
            self.assertIsNone(record.value)
            self.assertIsNot(record.value, False)
            self.assertEqual(record.value_type, "null")

    def test_never_stale_or_bad_quality(self):
        s = self.server
        s.holding[0] = 3
        time.sleep(0.01)
        records = modbus.read(settings(s.port, max_age=0.000001), ["hr:0"])
        self.assertEqual(records[0].state, "ok")
        for record in records:
            self.assertNotIn(record.state, ("stale", "bad_quality"))

    def test_address_string_kept_exactly(self):
        addresses = ["HR:0007", "hr:7", "hr:7", "  bad", "co:1"]
        records = modbus.read(settings(self.server.port), addresses)
        self.assertEqual([r.address for r in records], addresses)
        self.assertEqual(records[0].value, records[1].value)

    def test_stall_returns_failed_read_within_budget(self):
        s = self.server
        s.behaviour[(3, 9)] = "stall"
        start = time.monotonic()
        records = modbus.read(settings(s.port, read_timeout=0.5), ["hr:8", "hr:9", "hr:10", "zz"])
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.5 + 1.0)
        self.assertEqual([r.state for r in records], ["ok", "failed_read", "failed_read", "unsupported"])
        self.assertEqual(records[1].error, "timeout")
        self.assertEqual(records[2].error, "connection unusable")
        self.wait_closed()

    def test_slow_drip_reply_hits_the_request_deadline(self):
        s = self.server
        s.behaviour[(3, 4)] = "drip"  # 9+ bytes at 0.3 s each: every recv succeeds, the reply is late
        start = time.monotonic()
        records = modbus.read(settings(s.port, read_timeout=0.5), ["hr:4", "hr:5"])
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.5 + 1.0)
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "timeout"), ("failed_read", "connection unusable")])
        self.wait_closed()

    def test_closed_and_malformed_replies(self):
        for action, reason in (("close", "connection closed"), ("bad_tid", "malformed reply"), ("bad_fc", "malformed reply")):
            with self.subTest(action=action):
                server = ModbusServer()
                with server:
                    server.behaviour[(3, 1)] = action
                    records = modbus.read(settings(server.port), ["hr:1", "hr:2"])
                    self.assertEqual([r.state for r in records], ["failed_read", "failed_read"])
                    self.assertEqual(records[0].error, reason)
                    self.assertEqual(records[1].error, "connection unusable")

    def test_connection_refused(self):
        port = free_port()
        records = modbus.read(settings(port), ["hr:1", "co:2", "what"])
        self.assertEqual([r.state for r in records], ["failed_read", "failed_read", "unsupported"])
        self.assertEqual(records[0].error, "connection refused")

    def test_connect_timeout_maps_to_failed_read(self):
        import socket as socket_module

        with mock.patch.object(modbus.socket, "create_connection", side_effect=socket_module.timeout()):
            records = modbus.read(settings(free_port()), ["hr:1"])
        self.assertEqual(records[0].state, "failed_read")
        self.assertEqual(records[0].error, "timeout")
        self.assertIsNone(records[0].value)

    def test_only_read_function_codes_sent(self):
        s = self.server
        modbus.read(settings(s.port), ["co:0", "di:0", "hr:0", "ir:0", "hr:0:f32"])
        self.assertTrue(s.seen_fc)
        self.assertTrue(set(s.seen_fc) <= {1, 2, 3, 4})

    def test_request_refuses_other_function_codes(self):
        conn = modbus._Connection(mock.Mock(), 1)
        for fc in (0, 5, 6, 15, 16, 22, 23, 43):
            with self.subTest(fc=fc):
                with self.assertRaises(ConfigError):
                    conn.request(fc, 0, 1)
        conn._sock.sendall.assert_not_called()

    def test_no_parseable_address_means_no_connection(self):
        records = modbus.read(settings(self.server.port), ["nope", "hr:x"])
        self.assertEqual([r.state for r in records], ["unsupported", "unsupported"])
        self.assertEqual(self.server.connections, 0)

    def test_lock_shared_by_overlapping_reads(self):
        s = self.server
        cfg = settings(s.port)
        errors = []

        def worker():
            try:
                for _ in range(3):
                    modbus.read(cfg, ["hr:0", "hr:1", "hr:2"])
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(s.max_open, 1)
        self.assertEqual(s.connections, 9)
        self.wait_closed()

    def test_lock_released_and_socket_closed_after_exception(self):
        s = self.server
        cfg = settings(s.port)
        with mock.patch.object(modbus, "_read_one", side_effect=ConfigError("function code is not a read function code")):
            with self.assertRaises(ConfigError):
                modbus.read(cfg, ["hr:0"])
        self.wait_closed()
        records = modbus.read(cfg, ["hr:0"])
        self.assertEqual(records[0].state, "ok")

    def test_poll_floor_spaces_reads_on_one_target(self):
        s = self.server
        cfg = settings(s.port, poll_interval=0.4)
        modbus.read(cfg, ["hr:0"])
        start = time.monotonic()
        modbus.read(cfg, ["hr:0"])
        self.assertGreaterEqual(time.monotonic() - start, 0.3)

    def test_poll_floor_counts_failed_connects(self):
        port = free_port()
        cfg = settings(port, poll_interval=0.4)
        modbus.read(cfg, ["hr:0"])
        start = time.monotonic()
        modbus.read(cfg, ["hr:0"])
        self.assertGreaterEqual(time.monotonic() - start, 0.3)

    def test_long_address_is_unsupported(self):
        too_long = "hr:" + "0" * 254  # 257 characters
        records = modbus.read(settings(self.server.port), [too_long, "hr:0"])
        self.assertEqual([r.state for r in records], ["unsupported", "ok"])
        self.assertEqual(records[0].address, too_long)

    def test_one_device_one_floor_across_host_spellings(self):
        upper = ModbusSettings(host="LOCALHOST", port=self.server.port, poll_interval=0.4, allow_fast_poll=True)
        lower = ModbusSettings(host="localhost", port=self.server.port, poll_interval=0.4, allow_fast_poll=True)
        self.assertEqual(upper.target_key, lower.target_key)
        modbus.read(upper, ["hr:0"])
        start = time.monotonic()
        modbus.read(lower, ["hr:0"])
        self.assertGreaterEqual(time.monotonic() - start, 0.3)

    def test_address_list_checks(self):
        cfg = settings(self.server.port)
        for bad in ("hr:1", [], ["hr:1", 3], ["hr:1"] * 1001, None, {"hr:1"}):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ConfigError):
                    modbus.read(cfg, bad)
        with self.assertRaises(ConfigError):
            modbus.read(object(), ["hr:1"])


if __name__ == "__main__":
    unittest.main()
