"""Redaction: the sentinel credential never appears in logs, errors, repr or records.

Connector-specific sentinel runs live in test_rws.py and test_opcua.py (credentials go on
the wire there). This file covers the shared machinery and the connectors without
credentials, where a vendor error that echoes a secret must still never reach a record.
"""

from __future__ import annotations

import base64
import json
import logging
import types
import unittest
from unittest import mock

from . import _support  # noqa: F401
from ._support import (
    ESCAPED_SENTINEL, LOOPBACK, SENTINEL, capture_logs, exception_chain_text, free_port, secret_forms,
)

from connector_harness import ConfigError, EnipSettings, ModbusSettings, RwsSettings, S7Settings, Secret
from connector_harness import enip, modbus, s7
from connector_harness._redact import install_log_redaction, redact, register_pair

FRESH_OPCUA_CHILD = r"""
import logging, sys, tempfile
sys.path.insert(0, {root!r})
sys.path.insert(0, {root!r} + "/src")
logging.basicConfig(level=logging.DEBUG, stream=sys.stdout, format="%(name)s %(levelname)s %(message)s")
from tests import test_opcua
from connector_harness import OpcUaSettings, opcua
tmp = tempfile.TemporaryDirectory()
sim = test_opcua.SimServer(tmp.name)
try:
    cert, key = test_opcua.make_cert_pair(tmp.name, "client", test_opcua.CLIENT_URI)
    settings = OpcUaSettings(host="127.0.0.1", port=sim.port, endpoint_path="/sim", server_certificate=sim.cert,
                             client_certificate=cert, client_key=key, application_uri=test_opcua.CLIENT_URI,
                             username={sentinel!r}, password={sentinel!r}, poll_interval=0.1, allow_fast_poll=True)
    records = opcua.read(settings, ["ns=%d;s=Int32" % sim.ns])
    print("RESULT", records[0].state, repr(records[0]))
finally:
    sim.stop()
    tmp.cleanup()
"""


class SecretTest(unittest.TestCase):
    def test_secret_never_prints(self):
        secret = Secret(SENTINEL)
        for text in (repr(secret), str(secret), f"{secret}", "%s" % secret, "{}".format(secret), repr([secret])):
            self.assertNotIn(SENTINEL, text)
        self.assertEqual(secret.reveal(), SENTINEL)
        self.assertNotEqual(secret, SENTINEL)
        self.assertEqual(secret, Secret(SENTINEL))
        with self.assertRaises(AttributeError):
            secret._value = "x"
        with self.assertRaises(TypeError):
            Secret(3)


class RedactTest(unittest.TestCase):
    def test_redact_forms(self):
        register_pair("operator", SENTINEL)
        token = base64.b64encode(f"operator:{SENTINEL}".encode()).decode()
        samples = [
            f"password={SENTINEL}",
            f"https://operator:{SENTINEL}@127.0.0.1/rw",
            f"opc.tcp://u:p{SENTINEL}@127.0.0.1:4840",
            f"Authorization: Basic {token}",
            f"header authorization: Digest username=\"operator\", response=\"{SENTINEL}\"",
            f"raw token {token}",
        ]
        for sample in samples:
            with self.subTest(sample=sample[:20]):
                out = redact(sample)
                self.assertNotIn(SENTINEL, out)
                self.assertNotIn(token, out)
        self.assertEqual(redact("https://127.0.0.1/rw"), "https://127.0.0.1/rw")

    def test_short_secret_masks_tokens_not_words(self):
        Secret("t")
        self.assertEqual(redact("timeout"), "timeout")
        self.assertEqual(redact("pw=t;"), "pw=***;")
        Secret("abcdefgh")
        self.assertEqual(redact("xxabcdefghxx"), "xx***xx")

    def test_cookie_values_are_masked(self):
        value = "cookie-value-" + "unregistered-42"
        for sample in (f"Cookie: -http-session-={value}", f"set-cookie: ABBCX={value}; path=/",
                       f"headers={{'Set-Cookie': '{value}'}}"):
            with self.subTest(sample=sample[:12]):
                self.assertNotIn(value, redact(sample))

    def test_cookies_in_httpcore_bytes_tuples_are_masked(self):
        value = "zzck" + "bytes-77"
        sample = ("receive_response_headers.complete return_value=(b'HTTP/1.1', 200, b'OK', "
                  f"[(b'Content-Type', b'application/xhtml+xml'), (b'Set-Cookie', b'-http-session-={value}; path=/'), "
                  f"(b'set-cookie', b'ABBCX={value}; path=/'), (b'Cookie', b'http-session={value}')])")
        out = redact(sample)
        self.assertNotIn(value, out)
        self.assertIn("Content-Type", out)
        for name in ("-http-session-", "http-session", "ABBCX"):
            self.assertNotIn(value, redact(f"jar holds {name}={value} for the host"))

    def test_escaped_forms_of_a_secret_are_masked(self):
        Secret(ESCAPED_SENTINEL)
        forms = secret_forms(ESCAPED_SENTINEL)
        self.assertEqual(len(set(forms)), len(forms))  # every form is really different
        for form in forms:
            with self.subTest(form=form):
                out = redact(f"ActivateSessionRequest(UserName='{form}', x=1)")
                self.assertNotIn(form, out)
                self.assertNotIn(ESCAPED_SENTINEL, out)
        whole = redact(repr({"user": ESCAPED_SENTINEL, "pw": ESCAPED_SENTINEL.encode()}) + json.dumps([ESCAPED_SENTINEL]))
        for form in forms:
            self.assertNotIn(form, whole)

    def test_escaped_secret_in_a_library_log_line(self):
        Secret(ESCAPED_SENTINEL)
        install_log_redaction()
        late = logging.getLogger("asyncua.client.ua_client.EscProtocol" + str(id(self)))
        with capture_logs() as logs:
            late.debug("Sending: ActivateSessionRequest(UserName=%r, Password=%r)", ESCAPED_SENTINEL,
                       ESCAPED_SENTINEL.encode())
            late.debug("json %s", json.dumps({"UserName": ESCAPED_SENTINEL}))
        text = logs.getvalue()
        self.assertIn("ActivateSessionRequest", text)
        for form in secret_forms(ESCAPED_SENTINEL):
            self.assertNotIn(form, text)

    def test_loggers_created_after_start_up_are_redacted(self):
        """A library logger first created after import (asyncua builds one inside connect)."""
        Secret(SENTINEL)
        install_log_redaction()
        late = logging.getLogger("asyncua.client.ua_client.LateProtocol" + str(id(self)))
        self.assertEqual(late.filters, [])  # no per-logger filter: the hook does the work
        with capture_logs() as logs:
            late.debug("Sending: ActivateSessionRequest(UserName=%r, Password=%r)", SENTINEL, SENTINEL.encode())
            try:
                raise RuntimeError(f"vendor said {SENTINEL}")
            except RuntimeError:
                late.exception("failure")
        text = logs.getvalue()
        self.assertIn("ActivateSessionRequest", text)
        self.assertIn("failure", text)
        self.assertNotIn(SENTINEL, text)

    def test_hook_is_idempotent_and_leaves_other_loggers_alone(self):
        install_log_redaction()
        hook = logging.Logger.handle
        install_log_redaction()
        self.assertIs(logging.Logger.handle, hook)
        with capture_logs() as logs:
            logging.getLogger("someone.else").info("keep %s", "args")
        self.assertIn("keep args", logs.getvalue())

    def test_first_opcua_read_in_a_fresh_process_never_logs_the_sentinel(self):
        """The first OPC UA read of a fresh process, root logger at DEBUG, sentinel as both
        username and password (needs the opcua extra and a working asyncua client)."""
        import subprocess
        import sys

        from . import test_opcua

        if not (test_opcua.HAVE_LIBS and test_opcua.LIVE):
            self.skipTest(test_opcua.LIVE_REASON if test_opcua.HAVE_LIBS else "opcua extra not installed")
        for sentinel in (SENTINEL, ESCAPED_SENTINEL):
            with self.subTest(sentinel=sentinel):
                code = FRESH_OPCUA_CHILD.format(root=str(_support.ROOT), sentinel=sentinel)
                result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, timeout=180,
                                        cwd=str(_support.ROOT))
                output = (result.stdout + result.stderr).decode("utf-8", "replace")
                self.assertEqual(result.returncode, 0, output[-3000:])
                self.assertIn("RESULT ok", output)
                self.assertIn("ActivateSession", output)  # the late protocol logger did fire
                for form in secret_forms(sentinel):
                    self.assertNotIn(form, output)

    def test_library_loggers_are_filtered(self):
        Secret(SENTINEL)
        child_names = ["httpx", "httpx._client", "httpcore.http11", "asyncua.client.ua_client.UaClient",
                       "pycomm3.cip_driver", "snap7.client", "connector_harness"]
        loggers = [logging.getLogger(name) for name in child_names]
        install_log_redaction()
        with capture_logs() as logs:
            for logger in loggers:
                logger.debug("value %s and %r", SENTINEL, {"pw": SENTINEL})
                logger.info(f"https://user:{SENTINEL}@127.0.0.1/x")
                try:
                    raise RuntimeError(f"vendor said {SENTINEL}")
                except RuntimeError:
                    logger.exception("failure")
                logger.warning("stack", stack_info=True)
        text = logs.getvalue()
        self.assertIn("failure", text)
        self.assertNotIn(SENTINEL, text)


class VendorTextNeverReachesRecordsTest(unittest.TestCase):
    """A vendor exception that echoes a secret is mapped to a fixed message."""

    def setUp(self):
        Secret(SENTINEL)

    def test_modbus(self):
        with capture_logs() as logs:
            with mock.patch.object(modbus.socket, "create_connection", side_effect=OSError(f"boom {SENTINEL}")):
                records = modbus.read(ModbusSettings(host=LOOPBACK, port=free_port()), ["hr:0"])
        text = logs.getvalue() + "".join(repr(r) + json.dumps(r.as_dict()) for r in records)
        self.assertNotIn(SENTINEL, text)
        self.assertEqual(records[0].error, "connection failed")

    def test_enip(self):
        class Driver:
            def __init__(self, path, **kwargs):
                self.socket_timeout = None

            def open(self):
                raise RuntimeError(f"comm error {SENTINEL}")

            def close(self):
                raise RuntimeError(f"close error {SENTINEL}")

        with capture_logs() as logs:
            with mock.patch.object(enip, "_load", return_value=types.SimpleNamespace(LogixDriver=Driver)):
                records = enip.read(EnipSettings(host=LOOPBACK, poll_interval=0.1, allow_fast_poll=True), ["Tag"])
        text = logs.getvalue() + "".join(repr(r) + json.dumps(r.as_dict()) for r in records)
        self.assertNotIn(SENTINEL, text)
        self.assertEqual(records[0].error, "connection failed")

    def test_s7(self):
        class Client:
            def set_connection_type(self, value):
                pass

            def set_param(self, number, value):
                pass

            def connect(self, *args):
                pass

            def disconnect(self):
                raise RuntimeError(f"x {SENTINEL}")

            def read_area(self, *args):
                raise RuntimeError(f"CPU : Item not available {SENTINEL}")

        class Areas:
            PE, PA, MK, DB = 1, 2, 3, 4

        fake = types.SimpleNamespace(client=types.SimpleNamespace(Client=Client))
        with capture_logs() as logs:
            with mock.patch.object(s7, "_load", return_value=(fake, Areas)), \
                    mock.patch.object(s7, "_precheck", return_value=None):
                records = s7.read(S7Settings(host=LOOPBACK, poll_interval=0.1, allow_fast_poll=True), ["DB1.DBW0"])
        text = logs.getvalue() + "".join(repr(r) + json.dumps(r.as_dict()) for r in records)
        self.assertNotIn(SENTINEL, text)
        self.assertEqual(records[0].state, "missing")

    def test_bug_guard_errors_never_chain_a_vendor_exception(self):
        """A record-building error (a bug guard) raised after a vendor error carries no context."""

        class Client:
            def set_connection_type(self, value):
                pass

            def set_param(self, number, value):
                pass

            def connect(self, *args):
                pass

            def disconnect(self):
                pass

            def read_area(self, *args):
                raise RuntimeError(f"CPU : Item not available {SENTINEL}")

        class Areas:
            PE, PA, MK, DB = 1, 2, 3, 4

        fake = types.SimpleNamespace(client=types.SimpleNamespace(Client=Client))
        guard = ConfigError  # a fresh instance on every raise
        cases = [
            ("s7", lambda: s7.read(S7Settings(host=LOOPBACK, poll_interval=0.1, allow_fast_poll=True), ["DB1.DBW0"]),
             [mock.patch.object(s7, "_load", return_value=(fake, Areas)),
              mock.patch.object(s7, "_precheck", return_value=None), mock.patch.object(s7, "make", side_effect=guard)]),
            ("modbus", lambda: modbus.read(ModbusSettings(host=LOOPBACK, port=free_port(), poll_interval=0.1,
                                                          allow_fast_poll=True), ["hr:0"]),
             [mock.patch.object(modbus.socket, "create_connection", side_effect=OSError(f"boom {SENTINEL}")),
              mock.patch.object(modbus, "make", side_effect=guard)]),
        ]
        for name, call, patches in cases:
            with self.subTest(connector=name):
                for patcher in patches:
                    patcher.start()
                try:
                    with self.assertRaises(ConfigError) as caught:
                        call()
                finally:
                    for patcher in patches:
                        patcher.stop()
                self.assertIsNone(caught.exception.__cause__)
                self.assertIsNone(caught.exception.__context__)
                self.assertNotIn(SENTINEL, exception_chain_text(caught.exception))

    def test_config_errors_carry_no_value_and_no_chain(self):
        cases = [
            lambda: ModbusSettings(host=f"u:{SENTINEL}@127.0.0.1"),
            lambda: RwsSettings(host="127.0.0.1", rws_version="2.0", username=SENTINEL),
            lambda: RwsSettings(host="127.0.0.1", rws_version="2.0", username=SENTINEL, password=SENTINEL,
                                port=SENTINEL),
            lambda: RwsSettings(host="127.0.0.1", rws_version=SENTINEL),
        ]
        for case in cases:
            with self.assertRaises(ConfigError) as caught:
                case()
            self.assertNotIn(SENTINEL, exception_chain_text(caught.exception))
            self.assertIsNone(caught.exception.__cause__)


if __name__ == "__main__":
    unittest.main()
