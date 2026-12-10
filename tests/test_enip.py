"""EtherNet/IP connector against a mocked pycomm3 driver.

When pycomm3 itself is installed, extra tests check the pinned library facts this
connector relies on (tag-list upload on open, a settable socket timeout, the
tag-not-found message).
"""

from __future__ import annotations

import inspect
import socket
import threading
import time
import types
import unittest
from collections import namedtuple
from unittest import mock

from . import _support
from ._support import LOOPBACK, check_records

from connector_harness import ConfigError, EnipSettings, enip

Tag = namedtuple("Tag", "tag value type error")
# pycomm3 1.2.16's own texts for a tag the controller does not have. PinnedPycomm3FactsTest
# checks each one against the installed library.
LIBRARY_NOT_FOUND_TEXTS = {
    "pycomm3": "Tag doesn't exist",
    0x05: "Destination unknown, class unsupported, instance undefined or structure element undefined",
    0x04: "IOI syntax error. A syntax error was detected decoding the Request Path",
}
ENIP_STATES = ("ok", "missing", "failed_read", "unsupported")
BANNED_CALLS = ("write", "generic_message", "set_plc_time")


class FakeLiveSocket:
    """Stands in for the socket pycomm3 1.2.16 keeps at driver._sock.sock."""

    def __init__(self):
        self.timeouts = []
        self.unblocked = threading.Event()

    def settimeout(self, value):
        self.timeouts.append(value)

    def shutdown(self, how):
        self.unblocked.set()


class FakeDriver:
    """Records every call. Calling a banned method is recorded and fails the test."""

    instances: list = []
    tags: dict = {}
    open_error = None
    read_error = None
    short_reply = False
    hang_read = False
    no_live_socket = False
    active = 0
    peak = 0
    guard = threading.Lock()

    def __init__(self, path, *args, **kwargs):
        self.path = path
        self.kwargs = kwargs
        self.calls = []
        self.timeouts = []
        self.banned = []
        self._sock = None
        FakeDriver.instances.append(self)

    @property
    def socket_timeout(self):
        return self.timeouts[-1] if self.timeouts else None

    @socket_timeout.setter
    def socket_timeout(self, value):
        self.timeouts.append(value)

    def open(self):
        self.calls.append("open")
        with FakeDriver.guard:
            FakeDriver.active += 1
            FakeDriver.peak = max(FakeDriver.peak, FakeDriver.active)
        if FakeDriver.open_error is not None:
            raise FakeDriver.open_error
        if not FakeDriver.no_live_socket:
            self._sock = types.SimpleNamespace(sock=FakeLiveSocket())
        return True

    def close(self):
        self.calls.append("close")
        with FakeDriver.guard:
            FakeDriver.active -= 1

    def read(self, *names):
        self.calls.append(("read", names))
        time.sleep(0.02)
        if FakeDriver.hang_read:
            # Blocks like a recv on a silent controller until the socket is shut down.
            if not self._sock.sock.unblocked.wait(30):
                raise AssertionError("never unblocked")
            raise OSError("socket shut down")
        if FakeDriver.read_error is not None:
            raise FakeDriver.read_error
        out = []
        for name in names:
            if name in FakeDriver.tags:
                value, type_name = FakeDriver.tags[name]
                out.append(Tag(name, value, type_name, None))
            else:
                out.append(Tag(name, None, None, f"Tag doesn't exist - {name}"))
        if FakeDriver.short_reply:
            out = out[:-1]
        return out[0] if len(out) == 1 else out

    def __getattr__(self, name):
        if name in BANNED_CALLS:
            def banned(*args, **kwargs):
                self.banned.append(name)
                raise AssertionError("banned call")
            return banned
        raise AttributeError(name)


FAKE_LIB = types.SimpleNamespace(LogixDriver=FakeDriver)


def cfg(**kw) -> EnipSettings:
    base = dict(host=LOOPBACK, poll_interval=0.1, allow_fast_poll=True)
    base.update(kw)
    return EnipSettings(**base)


class EnipTest(unittest.TestCase):
    def setUp(self):
        FakeDriver.instances = []
        FakeDriver.tags = {
            "Ready": (True, "BOOL"),
            "BitInt": (1, "BOOL"),
            "BadBool": (2, "BOOL"),
            "Count": (5, "DINT"),
            "Big": (2**40, "LINT"),
            "Level": (1.5, "REAL"),
            "Name": ("abc", "STRING"),
            "Program:Main.Step": (3, "INT"),
            "Recipe": ({"a": 1}, "RECIPE_UDT"),
            "Table": ([1, 2], "DINT[2]"),
            "Weird": ("5", "DINT"),
        }
        FakeDriver.open_error = None
        FakeDriver.read_error = None
        FakeDriver.short_reply = False
        FakeDriver.hang_read = False
        FakeDriver.no_live_socket = False
        FakeDriver.active = 0
        FakeDriver.peak = 0
        patcher = mock.patch.object(enip, "_load", return_value=FAKE_LIB)
        patcher.start()
        self.addCleanup(patcher.stop)

    def assert_clean(self):
        for driver in FakeDriver.instances:
            self.assertEqual(driver.banned, [])
            if "open" in driver.calls:
                self.assertEqual(driver.calls[-1], "close")

    def test_grammar(self):
        accepted = ["Ready", "_x", "Motor.Speed", "Program:Main.Step", "Program:P_1.Tag.Member", "a1_b2"]
        rejected = ["", "1abc", "Tag[1]", "Tag.5", "Program:.x", "Program:Main", "a b", "a..b", "a.", "Program:Main.1",
                    "Local:1:I.Data", "x;y"]
        for text in accepted:
            self.assertEqual(enip.parse_address(text), text)
        for text in rejected:
            self.assertIsNone(enip.parse_address(text), text)

    def test_states_and_types(self):
        addresses = ["Ready", "BitInt", "Count", "Big", "Level", "Name", "Program:Main.Step", "Nope", "BadBool",
                     "Weird", "Recipe", "Table", "Tag[1]"]
        records = enip.read(cfg(max_age=0.0001), addresses)
        check_records(self, records, addresses, "not_exposed", ENIP_STATES)
        self.assertEqual(
            [(r.state, r.value) for r in records],
            [("ok", True), ("ok", True), ("ok", 5), ("ok", 2**40), ("ok", 1.5), ("ok", "abc"), ("ok", 3),
             ("missing", None), ("failed_read", None), ("failed_read", None), ("unsupported", None),
             ("unsupported", None), ("unsupported", None)],
        )
        for record in records:
            self.assertIsNone(record.quality_raw)
            self.assertIsNone(record.source_timestamp)
            self.assertNotIn(record.state, ("stale", "bad_quality"))
        self.assertEqual(records[7].error, "tag not found")
        self.assertEqual(records[0].source_id, f"enip://{LOOPBACK}:44818/0")
        self.assert_clean()

    def test_bool_null_case(self):
        records = enip.read(cfg(), ["BadBool", "Nope", "bad name"])
        for record in records:
            self.assertIsNone(record.value)
            self.assertEqual(record.value_type, "null")

    def test_driver_setup(self):
        enip.read(cfg(slot=2, connect_timeout=1.5, read_timeout=4.0), ["Ready"])
        driver = FakeDriver.instances[-1]
        self.assertEqual(driver.path, f"{LOOPBACK}/2")
        # connect_timeout is the config pycomm3 reads in open(); read_timeout then goes to the
        # live socket (and the config, for consistency).
        self.assertEqual(driver.timeouts, [1.5, 4.0])
        self.assertEqual(driver._sock.sock.timeouts, [4.0])
        self.assertEqual(driver.calls[0], "open")
        self.assertEqual(driver.calls[-1], "close")
        enip.read(cfg(port=2222), ["Ready"])
        self.assertEqual(FakeDriver.instances[-1].path, f"{LOOPBACK}:2222/0")
        enip.read(cfg(host="2001:db8::7"), ["Ready"])
        self.assertEqual(FakeDriver.instances[-1].path, "[2001:db8::7]/0")

    def test_missing_live_socket_fails_closed(self):
        FakeDriver.no_live_socket = True
        records = enip.read(cfg(), ["Ready"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "connection failed"))
        self.assertNotIn(("read", ("Ready",)), FakeDriver.instances[-1].calls)
        self.assert_clean()

    def test_open_returning_false_is_a_failed_connect(self):
        with mock.patch.object(FakeDriver, "open", lambda self: self.calls.append("open") or False):
            records = enip.read(cfg(), ["Ready"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "connection failed"))

    def test_hard_deadline_unblocks_and_joins_the_worker(self):
        FakeDriver.hang_read = True
        start = time.monotonic()
        records = enip.read(cfg(connect_timeout=0.2, read_timeout=0.3), ["Ready", "Count", "x y"])
        elapsed = time.monotonic() - start
        budget = 0.2 + 2 * 0.3
        self.assertLess(elapsed, budget + 1.0)
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "timeout"), ("failed_read", "timeout"),
                          ("unsupported", "address is outside the grammar")])
        driver = FakeDriver.instances[-1]
        self.assertTrue(driver._sock.sock.unblocked.is_set())  # the socket was shut down
        self.assertEqual(driver.calls[-1], "close")  # the worker's cleanup ran before return
        leftover = [t for t in threading.enumerate() if t.name == "connector-harness-read" and t.is_alive()]
        self.assertEqual(leftover, [])

    def test_missing_markers(self):
        for text in LIBRARY_NOT_FOUND_TEXTS.values():
            with self.subTest(text=text[:20]):
                self.assertEqual(enip._classify(Tag("x", None, None, text + " - Nope"))[0], "missing")
        for text in ("Service not supported", "Privilege violation", "Connection failure"):
            with self.subTest(text=text):
                self.assertEqual(enip._classify(Tag("x", None, None, text)), ("failed_read", None, "cip error"))

    def test_connect_failures(self):
        FakeDriver.open_error = RuntimeError("comm error")
        records = enip.read(cfg(), ["Ready", "x y"])
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "connection failed"), ("unsupported", "address is outside the grammar")])
        try:
            raise socket.timeout("timed out")
        except socket.timeout as inner:
            wrapped = RuntimeError("wrapped")
            wrapped.__cause__ = inner
        FakeDriver.open_error = wrapped
        records = enip.read(cfg(), ["Ready"])
        self.assertEqual(records[0].error, "timeout")
        self.assert_clean()

    def test_read_failures(self):
        FakeDriver.read_error = ConnectionResetError("reset")
        records = enip.read(cfg(), ["Ready", "Count"])
        self.assertEqual([r.state for r in records], ["failed_read", "failed_read"])
        FakeDriver.read_error = None
        FakeDriver.short_reply = True
        records = enip.read(cfg(), ["Ready", "Count"])
        self.assertEqual([r.error for r in records], ["malformed reply", "malformed reply"])
        self.assert_clean()

    def test_no_parseable_address_means_no_driver(self):
        records = enip.read(cfg(), ["1bad", "Tag[0]"])
        self.assertEqual([r.state for r in records], ["unsupported", "unsupported"])
        self.assertEqual(FakeDriver.instances, [])

    def test_proxy_exposes_only_reads(self):
        proxy = enip._ReadOnlyDriver(FakeDriver("x"))
        for name in BANNED_CALLS + ("get_plc_info", "get_tag_list", "socket_timeout"):
            with self.subTest(name=name):
                with self.assertRaises(AttributeError):
                    getattr(proxy, name)
        with self.assertRaises(AttributeError):
            proxy._driver = None

    def test_lock_shared_and_released(self):
        settings = cfg()
        errors = []

        def worker():
            try:
                for _ in range(3):
                    enip.read(settings, ["Ready", "Count"])
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(FakeDriver.peak, 1)
        with mock.patch.object(enip, "make", side_effect=ConfigError("record state requires a value")):
            with self.assertRaises(ConfigError):
                enip.read(settings, ["Ready"])
        self.assertEqual(FakeDriver.instances[-1].calls[-1], "close")
        self.assertEqual(enip.read(settings, ["Ready"])[0].value, True)


@unittest.skipUnless(_support.has_module("pycomm3"), "enip extra not installed")
class PinnedPycomm3FactsTest(unittest.TestCase):
    """Facts about pycomm3 1.2.16 this connector depends on, checked against the library."""

    def test_version(self):
        import importlib.metadata

        self.assertEqual(importlib.metadata.version("pycomm3"), "1.2.16")

    def test_open_uploads_tag_list_by_default(self):
        import pycomm3

        params = inspect.signature(pycomm3.LogixDriver.__init__).parameters
        self.assertIn("init_tags", params)
        self.assertIs(params["init_tags"].default, True)

    def test_socket_timeout_config_is_read_when_open_creates_the_socket(self):
        import pycomm3
        import pycomm3.cip_driver as cip_driver

        driver = pycomm3.LogixDriver(f"{LOOPBACK}/0")
        driver.socket_timeout = 1.25
        self.assertEqual(driver.socket_timeout, 1.25)
        self.assertIsNone(getattr(driver, "_sock", None))  # no socket before open()
        source = inspect.getsource(cip_driver.CIPDriver.open)
        self.assertIn("self._sock = Socket(", source)
        self.assertIn("socket_timeout", source)

    def test_live_socket_is_driver_sock_sock(self):
        """The internal this connector uses to set read_timeout after open(): driver._sock.sock
        is the connected socket.socket, and its timeout is the value given to Socket()."""
        import pycomm3.cip_driver as cip_driver

        wrapper = cip_driver.Socket(timeout=1.75)
        try:
            self.assertIsInstance(wrapper.sock, socket.socket)
            self.assertEqual(wrapper.sock.gettimeout(), 1.75)
            live = enip._live_socket(types.SimpleNamespace(_sock=wrapper))
            self.assertIs(live, wrapper.sock)
            wrapper.sock.settimeout(0.5)
            self.assertEqual(wrapper.sock.gettimeout(), 0.5)
        finally:
            wrapper.sock.close()

    def test_tag_not_found_texts_are_in_the_library(self):
        """The fixture texts used above are pycomm3's own, and the connector's markers match them."""
        import importlib
        import pathlib
        import pkgutil

        import pycomm3

        package_dir = pathlib.Path(pycomm3.__file__).parent
        text = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in package_dir.rglob("*.py")).lower()
        for key, fixture in LIBRARY_NOT_FOUND_TEXTS.items():
            with self.subTest(key=key):
                self.assertIn(fixture.lower(), text)
                self.assertTrue(any(marker in fixture.lower() for marker in enip._NOT_FOUND_MARKERS))
        lookup = None
        for info in pkgutil.walk_packages(pycomm3.__path__, "pycomm3."):
            module = importlib.import_module(info.name)
            candidate = getattr(module, "get_service_status", None)
            if callable(candidate):
                lookup = candidate
                break
        if lookup is not None:
            for status in (0x04, 0x05):
                with self.subTest(status=status):
                    status_text = str(lookup(status)).lower()
                    self.assertIn(LIBRARY_NOT_FOUND_TEXTS[status].lower(), status_text)
                    self.assertEqual(enip._classify(Tag("x", None, None, status_text))[0], "missing")


if __name__ == "__main__":
    unittest.main()
