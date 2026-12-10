"""OPC UA connector against asyncua's own server on 127.0.0.1 (no network)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from . import _support
from ._support import (
    ESCAPED_SENTINEL, LOOPBACK, SENTINEL, capture_logs, check_records, free_port, make_cert_pair, secret_forms,
)

from connector_harness import ConfigError, OpcUaSettings

HAVE_LIBS = _support.has_module("asyncua") and _support.has_module("cryptography")
if HAVE_LIBS:
    from asyncua import Server, ua

    from connector_harness import opcua

CLIENT_URI = "urn:test:client"
SERVER_URI = "urn:test:server"


def _client_serialization_works() -> bool:
    """asyncua 1.1.8 cannot encode client requests on some newer interpreters (seen on
    Python 3.14). Live-server tests need it; they are skipped, with this reason, where it
    fails. The pinned target interpreter for this extra is Python 3.11."""
    if not HAVE_LIBS:
        return False
    try:
        from asyncua.ua.ua_binary import struct_to_binary

        struct_to_binary(ua.OpenSecureChannelRequest())
        return True
    except Exception:  # noqa: BLE001
        return False


LIVE = _client_serialization_works()
LIVE_REASON = "asyncua client encoding does not work on this interpreter (target is Python 3.11)"


class SimServer:
    """asyncua server on its own event loop thread. Values are set server-side only."""

    def __init__(self, directory: str) -> None:
        self.port = free_port()
        self.cert, self.key = make_cert_pair(directory, "server", SERVER_URI)
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.ns = self.call(self._start())

    def call(self, coro, timeout: float = 30):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    async def _start(self) -> int:
        server = Server()
        await server.init()
        server.set_endpoint(f"opc.tcp://{LOOPBACK}:{self.port}/sim")
        await server.set_application_uri(SERVER_URI)
        server.set_security_policy([
            ua.SecurityPolicyType.NoSecurity,
            ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt,
            ua.SecurityPolicyType.Aes128Sha256RsaOaep_SignAndEncrypt,
            ua.SecurityPolicyType.Aes128Sha256RsaOaep_Sign,
        ])
        await server.load_certificate(self.cert)
        await server.load_private_key(self.key)
        ns = await server.register_namespace("urn:test:sim")
        objects = server.nodes.objects
        folder = await objects.add_object(ua.NodeId("Sim", ns), "Sim")
        values = {
            "Bool": ua.Variant(True, ua.VariantType.Boolean),
            "Int32": ua.Variant(-5, ua.VariantType.Int32),
            "UInt16": ua.Variant(7, ua.VariantType.UInt16),
            "Double": ua.Variant(2.5, ua.VariantType.Double),
            "Float": ua.Variant(1.5, ua.VariantType.Float),
            "Str": ua.Variant("hello", ua.VariantType.String),
            "Bytes": ua.Variant(b"\x01\x02", ua.VariantType.ByteString),
            "Date": ua.Variant(datetime(2020, 1, 1, tzinfo=timezone.utc), ua.VariantType.DateTime),
            "Arr": ua.Variant([1, 2, 3], ua.VariantType.Int32),
            "Null": ua.Variant(None, ua.VariantType.Null),
            "BadQ": ua.Variant(0, ua.VariantType.Int32),
            "Uncertain": ua.Variant(0, ua.VariantType.Int32),
            "Old": ua.Variant(11, ua.VariantType.Int32),
            "BoolFalse": ua.Variant(False, ua.VariantType.Boolean),
        }
        for name, variant in values.items():
            await folder.add_variable(ua.NodeId(name, ns), name, variant)
        # Simulator-side status and timestamps (server API, not the client under test).
        await server.write_attribute_value(
            ua.NodeId("BadQ", ns),
            ua.DataValue(ua.Variant(0, ua.VariantType.Int32), StatusCode_=ua.StatusCode(ua.StatusCodes.BadSensorFailure)),
        )
        await server.write_attribute_value(
            ua.NodeId("Uncertain", ns),
            ua.DataValue(
                ua.Variant(0, ua.VariantType.Int32), StatusCode_=ua.StatusCode(ua.StatusCodes.UncertainLastUsableValue)
            ),
        )
        await server.write_attribute_value(
            ua.NodeId("Old", ns),
            ua.DataValue(
                ua.Variant(11, ua.VariantType.Int32),
                SourceTimestamp=datetime.now(timezone.utc) - timedelta(hours=1),
            ),
        )
        await server.start()
        self.server = server
        return ns

    def stop(self) -> None:
        try:
            self.call(self.server.stop())
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(10)


@unittest.skipUnless(HAVE_LIBS, "opcua extra not installed")
class OpcUaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.sim = SimServer(cls.tmp.name) if LIVE else None
        cls.server_cert = cls.sim.cert if cls.sim else make_cert_pair(cls.tmp.name, "server", SERVER_URI)[0]
        cls.port = cls.sim.port if cls.sim else free_port()
        cls.ns = cls.sim.ns if cls.sim else 2
        cls.client_cert, cls.client_key = make_cert_pair(cls.tmp.name, "client", CLIENT_URI)
        cls.other_cert, _ = make_cert_pair(cls.tmp.name, "other", "urn:test:other")

    @classmethod
    def tearDownClass(cls):
        if cls.sim:
            cls.sim.stop()
        cls.tmp.cleanup()

    def need_server(self):
        if not LIVE:
            self.skipTest(LIVE_REASON)

    def node(self, name: str) -> str:
        return f"ns={self.ns};s={name}"

    def secured(self, **kw) -> "OpcUaSettings":
        base = dict(
            host=LOOPBACK, port=self.port, endpoint_path="/sim",
            server_certificate=self.server_cert, client_certificate=self.client_cert, client_key=self.client_key,
            application_uri=CLIENT_URI, poll_interval=0.1, allow_fast_poll=True,
        )
        base.update(kw)
        return OpcUaSettings(**base)

    def insecure(self, **kw) -> "OpcUaSettings":
        base = dict(
            host=LOOPBACK, port=self.port, endpoint_path="/sim", security_policy="None", security_mode="None",
            allow_insecure=True, poll_interval=0.1, allow_fast_poll=True,
        )
        base.update(kw)
        return OpcUaSettings(**base)

    def test_grammar(self):
        accepted = ["ns=2;s=Bool", "ns=0;i=2255", "ns=12;s=a.b/c d", "ns=1;g=09087e75-8e5e-499b-954f-f2a9603db28a",
                    "ns=1;b=AQID"]
        rejected = ["", "Bool", "s=Bool", "ns=;s=x", "ns=2;x=1", "ns=2;s=", "ns=a;s=x", "i=2255", "ns=2;i=abc",
                    "nsu=urn:x;s=y", " ns=2;s=x"]
        for text in accepted:
            self.assertTrue(opcua._grammar_ok(text), text)
        for text in rejected:
            records = opcua.read(self.insecure(), [text]) if text else None
            if records is not None:
                self.assertEqual(records[0].state, "unsupported", text)

    def test_classify_maps_status_and_types(self):
        VT = ua.VariantType
        good = ua.StatusCode(ua.StatusCodes.Good)
        old = datetime.now(timezone.utc) - timedelta(hours=1)
        cases = [
            (ua.DataValue(ua.Variant(True, VT.Boolean), StatusCode_=good), "ok", True),
            (ua.DataValue(ua.Variant(-3, VT.Int64), StatusCode_=good), "ok", -3),
            (ua.DataValue(ua.Variant(0.25, VT.Float), StatusCode_=good), "ok", 0.25),
            (ua.DataValue(ua.Variant("x", VT.String), StatusCode_=good), "ok", "x"),
            (ua.DataValue(ua.Variant(b"\x00", VT.ByteString), StatusCode_=good), "ok", b"\x00"),
            (ua.DataValue(ua.Variant(None, VT.Null), StatusCode_=good), "failed_read", None),
            (ua.DataValue(ua.Variant(1, VT.Int32), StatusCode_=ua.StatusCode(ua.StatusCodes.BadNodeIdUnknown)), "missing", None),
            (ua.DataValue(ua.Variant(1, VT.Int32), StatusCode_=ua.StatusCode(ua.StatusCodes.BadSensorFailure)), "bad_quality", None),
            (ua.DataValue(ua.Variant(1, VT.Int32), StatusCode_=ua.StatusCode(ua.StatusCodes.UncertainLastUsableValue)), "bad_quality", None),
            (ua.DataValue(ua.Variant([1, 2], VT.Int32), StatusCode_=good), "unsupported", None),
            (ua.DataValue(ua.Variant(old, VT.DateTime), StatusCode_=good), "unsupported", None),
            (ua.DataValue(ua.Variant(ua.LocalizedText("t"), VT.LocalizedText), StatusCode_=good), "unsupported", None),
        ]
        for data_value, state, value in cases:
            with self.subTest(state=state, value=value):
                result = opcua._classify(ua, data_value)
                self.assertEqual((result.state, result.value), (state, value))
                self.assertIsInstance(result.quality_raw, int)
        stale_dv = ua.DataValue(ua.Variant(5, VT.Int32), StatusCode_=good, SourceTimestamp=old.replace(tzinfo=None))
        result = opcua._classify(ua, stale_dv)
        self.assertEqual(result.source_timestamp.utcoffset(), timedelta(0))
        from connector_harness._record import make

        rec = make(source_id="opc.tcp://127.0.0.1:4840", address="ns=2;s=A", state=result.state, value=result.value,
                   quality_raw=result.quality_raw, source_timestamp=result.source_timestamp,
                   received_at=result.received_at, force_state="unknown", max_age=60)
        self.assertEqual((rec.state, rec.value), ("stale", 5))
        rec = make(source_id="opc.tcp://127.0.0.1:4840", address="ns=2;s=A", state=result.state, value=result.value,
                   quality_raw=result.quality_raw, source_timestamp=result.source_timestamp,
                   received_at=result.received_at, force_state="unknown", max_age=None)
        self.assertEqual(rec.state, "ok")

    def test_secured_default_reads_every_state(self):
        self.need_server()
        addresses = [
            self.node("Bool"), self.node("Int32"), self.node("UInt16"), self.node("Double"), self.node("Float"),
            self.node("Str"), self.node("Bytes"), self.node("Old"), self.node("Missing"), self.node("BadQ"),
            self.node("Uncertain"), self.node("Null"), self.node("Date"), self.node("Arr"), "not-a-node",
            self.node("BoolFalse"),
        ]
        settings = self.secured(max_age=60)
        self.assertEqual(settings.security_policy, "Aes128_Sha256_RsaOaep")
        self.assertEqual(settings.security_mode, "SignAndEncrypt")
        records = opcua.read(settings, addresses)
        check_records(self, records, addresses, "unknown", ("ok", "missing", "stale", "failed_read", "bad_quality", "unsupported"))
        got = [(r.state, r.value) for r in records]
        self.assertEqual(
            got,
            [("ok", True), ("ok", -5), ("ok", 7), ("ok", 2.5), ("ok", 1.5), ("ok", "hello"), ("ok", b"\x01\x02"),
             ("stale", 11), ("missing", None), ("bad_quality", None), ("bad_quality", None), ("failed_read", None),
             ("unsupported", None), ("unsupported", None), ("unsupported", None), ("ok", False)],
        )
        self.assertEqual(records[0].quality_raw, 0)
        self.assertEqual(records[8].quality_raw, 0x80340000)
        self.assertEqual(records[9].quality_raw, ua.StatusCodes.BadSensorFailure)
        self.assertEqual(records[10].quality_raw, ua.StatusCodes.UncertainLastUsableValue)
        self.assertEqual(records[11].error, "good status with no value")
        self.assertIsNone(records[14].quality_raw)
        self.assertIsNotNone(records[7].source_timestamp)
        self.assertEqual(records[7].source_timestamp.utcoffset(), timedelta(0))
        self.assertEqual(records[0].source_id, f"opc.tcp://{LOOPBACK}:{self.port}/sim")

    def test_bool_null_case(self):
        self.need_server()
        records = opcua.read(self.insecure(), [self.node("Null"), self.node("Missing"), self.node("BadQ")])
        for record in records:
            self.assertIsNone(record.value)
            self.assertEqual(record.value_type, "null")

    def test_no_stale_without_max_age(self):
        self.need_server()
        records = opcua.read(self.insecure(), [self.node("Old")])
        self.assertEqual((records[0].state, records[0].value), ("ok", 11))

    def test_policy_choices(self):
        self.need_server()
        for policy, mode in (("Basic256Sha256", "SignAndEncrypt"), ("Aes128_Sha256_RsaOaep", "Sign")):
            with self.subTest(policy=policy, mode=mode):
                records = opcua.read(self.secured(security_policy=policy, security_mode=mode), [self.node("Int32")])
                self.assertEqual((records[0].state, records[0].value), ("ok", -5))

    def test_untrusted_server_certificate_fails(self):
        self.need_server()
        records = opcua.read(self.secured(server_certificate=self.other_cert, connect_timeout=2.0), [self.node("Int32")])
        self.assertEqual(records[0].state, "failed_read")
        self.assertIsNone(records[0].value)

    def test_insecure_needs_allow_insecure_and_warns(self):
        with self.assertRaises(ConfigError):
            OpcUaSettings(host=LOOPBACK, security_policy="None", security_mode="None")
        with capture_logs() as logs:
            self.insecure()
        self.assertIn("insecure OPC UA session allowed", logs.getvalue())

    def test_settings_rejections(self):
        base = dict(host=LOOPBACK, server_certificate=self.server_cert, client_certificate=self.client_cert,
                    client_key=self.client_key, application_uri=CLIENT_URI)
        bad = [
            dict(security_policy="Basic128Rsa15"),
            dict(security_policy="Basic256"),
            dict(security_policy="None", security_mode="Sign", allow_insecure=True),
            dict(security_policy="Basic256Sha256", security_mode="None", allow_insecure=True),
            dict(security_policy="Bogus"),
            dict(security_mode="Bogus"),
            dict(server_certificate=None),
            dict(client_key=None),
            dict(application_uri=None),
            dict(endpoint_path="opc.tcp://x/y"),
            dict(endpoint_path="/a@b"),
            dict(host="user:pw@127.0.0.1"),
            dict(host="opc.tcp://127.0.0.1"),
            dict(username="u"),
            dict(read_timeout=0),
            dict(connect_timeout=None),
        ]
        for extra in bad:
            with self.subTest(extra=extra):
                args = dict(base)
                args.update(extra)
                with self.assertRaises(ConfigError):
                    OpcUaSettings(**args)

    def test_client_key_permissions_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = make_cert_pair(tmp, "loose", CLIENT_URI)
            os.chmod(key, 0o644)
            with self.assertRaises(ConfigError):
                self.secured(client_certificate=cert, client_key=key)
            os.chmod(key, 0o600)
            link = os.path.join(tmp, "link_key.pem")
            os.symlink(key, link)
            with self.assertRaises(ConfigError):
                self.secured(client_certificate=cert, client_key=link)

    def test_refused_and_stalled_connect(self):
        records = opcua.read(self.insecure(port=free_port()), [self.node("Int32"), "bad"])
        self.assertEqual([r.state for r in records], ["failed_read", "unsupported"])
        self.need_server()
        listener = socket.socket()
        listener.bind((LOOPBACK, 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        start = time.monotonic()
        records = opcua.read(self.insecure(port=listener.getsockname()[1], connect_timeout=0.5), [self.node("Int32")])
        self.assertLess(time.monotonic() - start, 0.5 + 1.0)
        self.assertEqual(records[0].state, "failed_read")
        self.assertEqual(records[0].error, "timeout")

    def test_read_stall_marks_later_reads(self):
        self.need_server()

        async def stall(self_, node_id):
            await asyncio.sleep(10)

        start = time.monotonic()
        with mock.patch.object(opcua._ReadOnlySession, "read_data_value", stall):
            records = opcua.read(self.insecure(read_timeout=0.5), [self.node("Int32"), self.node("Bool")])
        self.assertLess(time.monotonic() - start, 0.5 + 1.0 + 1.5)
        self.assertEqual([r.state for r in records], ["failed_read", "failed_read"])
        self.assertEqual([r.error for r in records], ["timeout", "connection unusable"])

    def test_works_inside_a_running_event_loop(self):
        self.need_server()

        async def caller():
            return opcua.read(self.insecure(), [self.node("Int32")])

        records = asyncio.run(caller())
        self.assertEqual(records[0].value, -5)

    def test_session_surface_is_read_only(self):
        session = opcua._ReadOnlySession(mock.Mock())
        public = [name for name in dir(session) if not name.startswith("_")]
        self.assertEqual(public, ["read_data_value"])

    def test_close_on_every_path_and_no_thread_leak(self):
        self.need_server()
        before = threading.active_count()
        calls = []
        real_close = opcua._close

        async def counting_close(client, session_open):
            calls.append(session_open)
            await real_close(client, session_open)

        with mock.patch.object(opcua, "_close", counting_close):
            opcua.read(self.insecure(), [self.node("Int32")])
            opcua.read(self.insecure(port=free_port()), [self.node("Int32")])
            opcua.read(self.secured(server_certificate=self.other_cert, connect_timeout=2.0), [self.node("Int32")])
        self.assertEqual(calls, [True, False, False])  # graceful close only after a session
        deadline = time.monotonic() + 5
        while threading.active_count() > before and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertLessEqual(threading.active_count(), before)

    def test_lock_shared_by_overlapping_reads(self):
        self.need_server()
        active = [0]
        peak = [0]
        guard = threading.Lock()
        real = opcua._run_isolated

        def counting(*args, **kwargs):
            with guard:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            try:
                time.sleep(0.05)
                return real(*args, **kwargs)
            finally:
                with guard:
                    active[0] -= 1

        settings = self.insecure()
        errors = []

        def worker():
            try:
                opcua.read(settings, [self.node("Int32")])
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        with mock.patch.object(opcua, "_run_isolated", counting):
            threads = [threading.Thread(target=worker) for _ in range(3)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
        self.assertEqual(errors, [])
        self.assertEqual(peak[0], 1)

    def test_lock_released_after_exception(self):
        self.need_server()
        settings = self.insecure()
        with mock.patch.object(opcua, "_run_isolated", side_effect=ConfigError("record state requires a value")):
            with self.assertRaises(ConfigError):
                opcua.read(settings, [self.node("Int32")])
        records = opcua.read(settings, [self.node("Int32")])
        self.assertEqual(records[0].state, "ok")

    def test_bad_certificate_files_raise_config_error_without_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            junk = os.path.join(tmp, "junk_cert.pem")
            with open(junk, "w") as handle:
                handle.write("not a certificate")
            with self.assertRaises(ConfigError) as caught:
                opcua.read(self.secured(client_certificate=junk), [self.node("Int32")])
            self.assertIsNone(caught.exception.__cause__)
            self.assertIsNone(caught.exception.__context__)

    def test_sentinel_credentials_never_leak(self):
        self.need_server()
        for policy in ("Aes128_Sha256_RsaOaep", "Basic256Sha256"):
            with self.subTest(policy=policy):
                with capture_logs() as logs:
                    settings = self.secured(security_policy=policy, username=SENTINEL, password=SENTINEL)
                    records = opcua.read(settings, [self.node("Int32"), self.node("Missing"), "bad"])
                    refused = opcua.read(self.secured(port=free_port(), username=SENTINEL, password=SENTINEL),
                                         [self.node("Int32")])
                text = logs.getvalue() + repr(settings) + str(settings)
                text += "".join(repr(r) + json.dumps(r.as_dict(), default=str) for r in records + refused)
                self.assertNotIn(SENTINEL, text)
                self.assertEqual(records[0].state, "ok")

    def test_escaped_sentinel_credentials_never_leak(self):
        """A secret with a backslash, both quote types and a non-ASCII character, as username
        and password: asyncua logs the ActivateSessionRequest repr."""
        self.need_server()
        with capture_logs() as logs:
            settings = self.secured(username=ESCAPED_SENTINEL, password=ESCAPED_SENTINEL)
            records = opcua.read(settings, [self.node("Int32")])
        text = logs.getvalue() + repr(settings) + "".join(repr(r) + json.dumps(r.as_dict(), default=str)
                                                          for r in records)
        self.assertIn("ActivateSession", text)
        for form in secret_forms(ESCAPED_SENTINEL):
            self.assertNotIn(form, text)
        self.assertEqual(records[0].state, "ok")

    def test_credentials_refused_without_sign_and_encrypt(self):
        with self.assertRaises(ConfigError):
            self.insecure(username=SENTINEL, password=SENTINEL)
        with self.assertRaises(ConfigError):
            self.secured(security_mode="Sign", username=SENTINEL, password=SENTINEL)

    def test_client_key_mode_is_checked_again_at_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = make_cert_pair(tmp, "later", CLIENT_URI)
            settings = self.secured(client_certificate=cert, client_key=key)
            os.chmod(key, 0o644)
            with mock.patch.object(opcua, "_run_isolated", side_effect=AssertionError("no I/O expected")):
                with self.assertRaises(ConfigError) as caught:
                    opcua.read(settings, [self.node("Int32")])
            self.assertIsNone(caught.exception.__context__)

    def test_create_client_certificate_helper_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = opcua.create_client_certificate(tmp, CLIENT_URI)
            self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
            self.assertFalse(os.path.islink(key))
            with self.assertRaises(ConfigError):
                opcua.create_client_certificate(tmp, CLIENT_URI)
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "elsewhere")
            os.symlink(target, os.path.join(tmp, "client_key.pem"))
            with self.assertRaises(ConfigError):
                opcua.create_client_certificate(tmp, CLIENT_URI)
            self.assertFalse(os.path.exists(target))

    def test_helper_certificate_opens_a_sign_and_encrypt_session(self):
        """A certificate made by create_client_certificate opens the default secured session
        (Aes128_Sha256_RsaOaep, SignAndEncrypt) against the simulator."""
        self.need_server()
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = opcua.create_client_certificate(tmp, CLIENT_URI)
            settings = self.secured(client_certificate=cert, client_key=key)
            self.assertEqual((settings.security_policy, settings.security_mode),
                             ("Aes128_Sha256_RsaOaep", "SignAndEncrypt"))
            records = opcua.read(settings, [self.node("Int32")])
        self.assertEqual((records[0].state, records[0].value, records[0].quality_raw), ("ok", -5, 0))


class FakeUaClient:
    """Stands in for asyncua.Client to test the session lifecycle without a server."""

    behaviour = "ok"  # "ok" | "stall_connect" | "block_sync"
    block_seconds = 0.0
    instances: list = []

    def __init__(self, url, timeout):
        self.url = url
        self.timeout = timeout
        self.calls = []
        self.session_timeout = 3600000
        self.secure_channel_timeout = 3600000
        self.lifetimes_at_connect = None
        FakeUaClient.instances.append(self)

    def set_user(self, value):
        self.calls.append("set_user")

    def set_password(self, value):
        self.calls.append("set_password")

    async def connect(self):
        self.calls.append("connect")
        self.lifetimes_at_connect = (self.session_timeout, self.secure_channel_timeout)
        if FakeUaClient.behaviour == "stall_connect":
            await asyncio.sleep(30)
        if FakeUaClient.behaviour == "block_sync":
            time.sleep(FakeUaClient.block_seconds)  # blocks the event loop, like a stuck library call

    async def disconnect(self):
        self.calls.append("disconnect")

    def disconnect_socket(self):
        self.calls.append("disconnect_socket")

    def get_node(self, node_id):
        client = self

        class Node:
            async def read_data_value(self, raise_on_bad_status=True):
                client.calls.append("read")
                return ua.DataValue(ua.Variant(5, ua.VariantType.Int32), StatusCode_=ua.StatusCode(ua.StatusCodes.Good))

        return Node()


@unittest.skipUnless(HAVE_LIBS, "opcua extra not installed")
class SessionLifecycleTest(unittest.TestCase):
    """Connect cap, worker lifetime and session lifetimes, against FakeUaClient (no server)."""

    def setUp(self):
        import types

        FakeUaClient.behaviour = "ok"
        FakeUaClient.block_seconds = 0.0
        FakeUaClient.instances = []
        fake_lib = types.SimpleNamespace(ua=ua, Client=FakeUaClient)
        patcher = mock.patch.object(opcua, "_load", return_value=fake_lib)
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def settings(**kw):
        base = dict(host=LOOPBACK, port=free_port(), security_policy="None", security_mode="None",
                    allow_insecure=True, poll_interval=0.1, allow_fast_poll=True)
        base.update(kw)
        return OpcUaSettings(**base)

    def assert_no_worker_alive(self):
        alive = [t for t in threading.enumerate() if t.name == "connector-harness-read" and t.is_alive()]
        self.assertEqual(alive, [])

    def test_ok_path_closes_the_session_gracefully(self):
        records = opcua.read(self.settings(), ["ns=2;s=A", "ns=2;s=B"])
        self.assertEqual([(r.state, r.value) for r in records], [("ok", 5), ("ok", 5)])
        calls = FakeUaClient.instances[-1].calls
        self.assertEqual(calls, ["connect", "read", "read", "disconnect", "disconnect_socket"])
        self.assert_no_worker_alive()

    def test_session_and_channel_lifetimes(self):
        opcua.read(self.settings(), ["ns=2;s=A"])
        self.assertEqual(FakeUaClient.instances[-1].lifetimes_at_connect, (16000, 16000))  # 2 x (3 + 5) s
        opcua.read(self.settings(connect_timeout=1.0, read_timeout=1.0), ["ns=2;s=A"])
        self.assertEqual(FakeUaClient.instances[-1].lifetimes_at_connect, (10000, 10000))  # the 10 s floor

    def test_stalled_connect_only_drops_the_socket(self):
        FakeUaClient.behaviour = "stall_connect"
        start = time.monotonic()
        records = opcua.read(self.settings(connect_timeout=0.5), ["ns=2;s=A", "bad"])
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.5 + 1.0)
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "timeout"), ("unsupported", "address is outside the grammar")])
        self.assertEqual(FakeUaClient.instances[-1].calls, ["connect", "disconnect_socket"])
        self.assert_no_worker_alive()

    def test_worker_is_joined_when_the_budget_passes(self):
        settings = self.settings(connect_timeout=0.2, read_timeout=0.2)
        budget = opcua.call_budget(settings, 1)
        FakeUaClient.behaviour = "block_sync"
        FakeUaClient.block_seconds = budget + 0.8
        start = time.monotonic()
        records = opcua.read(settings, ["ns=2;s=A"])
        elapsed = time.monotonic() - start
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "timeout"))
        self.assertGreaterEqual(elapsed, budget + 0.8)  # the call waited for the worker
        self.assertLess(elapsed, budget + 0.8 + 2.0)
        self.assertIn("disconnect_socket", FakeUaClient.instances[-1].calls)
        self.assert_no_worker_alive()


if __name__ == "__main__":
    unittest.main()
