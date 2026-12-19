"""Redaction: the sentinel credential never appears in logs, errors, repr or records.

Connector-specific sentinel runs live in test_rws.py and test_opcua.py (credentials go on
the wire there). This file covers the shared machinery and the connectors without
credentials, where a vendor error that echoes a secret must still never reach a record.
"""

from __future__ import annotations

import base64
import json
import logging
import time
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
    @mock.patch("connector_harness._redact._secrets", set())
    def test_ce130_r1_cookie_quoting_and_header_boundaries(self):
        value = "synthetic-session"
        for quote in ('', '"', "'", '\\"', "\\'", '\\\\"'):
            for name in ("ABBCX", "http-session", "-http-session-"):
                cookie = f"{name}={quote}{value}{quote}"
                samples = [cookie, f"Cookie: {cookie}", f"Set-Cookie: sid=first; {cookie}",
                           f"Cookie: first=one; sid={quote}{value}{quote}"]
                for sample in samples:
                    with self.subTest(sample=sample):
                        self.assertNotIn(value, redact(sample))
        samples = [
            '(b\'Set-Cookie\', b\'sid="synthetic-session"\'), (b\'X-After\', b\'kept\')',
            "{'Cookie': 'sid=\"synthetic-session\"', 'X-After': 'kept'}",
            json.dumps({'Cookie': 'sid="synthetic-session"', 'X-After': 'kept'}),
            '(b\'Cookie\', b\'sid="synthetic-session\'), (b\'X-After\', b\'kept\')',
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                out = redact(sample)
                self.assertNotIn(value, out)
                self.assertIn("kept", out)
        for quote in ('"', "'", '\\"'):
            out = redact(f"ABBCX={quote}{value} tail\nkept")
            self.assertNotIn(value, out)
            self.assertNotIn("tail", out)
            self.assertIn("kept", out)
        # An embedded quote with a different escape depth does not close the value.
        self.assertNotIn("hidden-tail", redact('ABBCX="head\\"hidden-tail"; kept'))

    def test_ce130_r1_long_line_is_bounded(self):
        samples = ['Cookie: sid="' + 'x' * 59987,
                   'ABBCX="' + 'x' * 59993,
                   '\\' * 59980 + 'Cookie: sid=hidden',
                   'a' * 59996 + '://@']
        for sample in samples:
            start = time.monotonic()
            out = redact(sample)
            self.assertLess(time.monotonic() - start, 1.0)
            self.assertNotIn('x' * 20, out)
            self.assertNotIn('hidden', out)

    def test_ce130_r1_registered_header_or_cookie_name_cannot_hide_values(self):
        for marker, sample in (("Cookie", 'Cookie: sid="synthetic-session"'),
                               ("ABBCX", 'ABBCX="synthetic-session"')):
            with self.subTest(marker=marker), mock.patch("connector_harness._redact._secrets", {marker}):
                self.assertNotIn("synthetic-session", redact(sample))

    @mock.patch("connector_harness._redact._secrets", set())
    def test_ce130_f1_separator_whitespace_and_line_ends_as_in_0_1_2(self):
        value = "synthetic-session"
        samples = [
            f"Cookie:\r\n sid={value}",
            f"Cookie\n:\n{value}",
            f"(b'Set-Cookie',\n b'sid={value}')",
            f"'Set-Cookie'\t:\r\n\t'sid={value}'",
            f"ABBCX=\n{value}",
            f"ABBCX\r\n=\r\n{value}",
            f"ABBCX\xa0={value}",
            f"http-session\u2003=\u2003{value}",
            f"-http-session-\t=\x0b{value}",
            f"Cookie\xa0: {value}",
            f"Set-Cookie\u2028:\x0c{value}",
        ]
        # Only CR and LF end a line: these characters stay inside the value.
        for inner in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
            samples.append(f"Set-Cookie: sid=ab{inner}{value}")
            samples.append(f"Cookie: first=one{inner}sid={value}; path=/")
            samples.append(f"ABBCX=\"ab{inner}{value}")
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertNotIn(value, redact(sample))
        # A value that starts after a line break is masked to the end of its own line.
        for ending in ("\r\n", "\n", "\r"):
            with self.subTest(ending=ending):
                out = redact(f"Cookie:{ending} sid={value}{ending}X-After: kept")
                self.assertNotIn(value, out)
                self.assertIn("X-After: kept", out)
                out = redact(f"(b'Set-Cookie',{ending} b'sid={value}'), (b'X-After', b'kept')")
                self.assertNotIn(value, out)
                self.assertIn("(b'X-After', b'kept')", out)

    @mock.patch("connector_harness._redact._secrets", set())
    def test_ce130_f1_a_cookie_mask_hides_no_later_header_token_or_url_password(self):
        """Whitespace after the separator can cross a line break (F1). The mask that follows
        must not remove the name or the "@" that marks another masked value, as in 0.1.2."""
        token = "dG9rZW4tc3ludGhldGlj"
        samples = [
            f"Set-Cookie: ABBCX=\r\nAuthorization: Basic {token}\r\nX-After: kept",
            f"ABBCX=\nAuthorization: Bearer {token}\nX-After: kept",
            f"jar http-session=Authorization: Basic {token}\nX-After: kept",
            f"https://operator:{token}-ABBCX=x@127.0.0.1/rw X-After: kept",
            f"opc.tcp://operator:{token};http-session=@127.0.0.1:4840 X-After: kept",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                out = redact(sample)
                self.assertNotIn(token, out)
                self.assertIn("X-After: kept", out)
                self.assertEqual(redact(out), out)
        # A header or cookie name inside a masked line can have its value on the next line.
        value = "synthetic-session"
        for sample in (f"Cookie: first=one Set-Cookie\n: {value}", f"Cookie: first=one; 'Set-Cookie':\n'{value}'",
                       f"ABBCX=\"first http-session=\n{value}", f"Cookie: 'first ABBCX\n= {value}"):
            with self.subTest(sample=sample):
                self.assertNotIn(value, redact(sample))

    def test_ce130_f2_a_secret_that_overlaps_a_cookie_mask_is_masked_whole(self):
        cases = [
            ("abc def-long-pw", "ABBCX=abc def-long-pw tail", ("abc", "def", "long-pw"), "tail"),
            ("abc def-long-pw", "Set-Cookie: sid=\"abc def-long-pw\"", ("abc", "def", "long-pw"), "Set-Cookie"),
            ("Tr0ub4dor-cookie:9x", "the login used Tr0ub4dor-cookie:9x on this host",
             ("Tr0ub4dor", "Tr0", "dor-", "9x"), "the login used"),
            ("Tr0ub4dor-ABBCX=9x-long", "the login used Tr0ub4dor-ABBCX=9x-long on this host",
             ("Tr0ub4dor", "9x", "long"), "on this host"),
            ("'quoted-pw' and more", "ABBCX='quoted-pw' and more; kept", ("quoted", "and more"), "kept"),
        ]
        for secret, sample, parts, stays in cases:
            with self.subTest(sample=sample), mock.patch("connector_harness._redact._secrets", {secret}):
                out = redact(sample)
                for part in parts:
                    self.assertNotIn(part, out)
                self.assertIn(stays, out)
        # The 0.1.2 order is not restored: a registered word inside a cookie name hides no value.
        with mock.patch("connector_harness._redact._secrets", {"session", "Cookie", "ABBCX"}):
            for sample in ("http-session=TT-synthetic", "-http-session-=\"TT-synthetic\"",
                           "Set-Cookie: sid=TT-synthetic", "ABBCX=TT-synthetic"):
                with self.subTest(sample=sample):
                    self.assertNotIn("TT-synthetic", redact(sample))
        # A short secret next to a masked span is still a whole token, as in 0.1.2.
        with mock.patch("connector_harness._redact._secrets", {"op", "long-password-1"}):
            self.assertNotIn("op", redact("user oplong-password-1 end"))
            self.assertEqual(redact("option stop op"), "option stop ***")

    @mock.patch("connector_harness._redact._secrets", set())
    def test_ce130_f4_a_second_pass_changes_nothing(self):
        sample = "[(b'Set-Cookie', b'a=1'), (b'X-After', b'kept')]"
        once = redact(sample)
        self.assertEqual(once, "[(b'Set-Cookie', b'***'), (b'X-After', b'kept')]")
        self.assertEqual(redact(once), once)
        samples = [
            "{'Cookie': 'sid=\"synthetic-session\"', 'X-After': 'kept'}",
            json.dumps({"Set-Cookie": "sid=\"synthetic-session\"", "X-After": "kept"}),
            json.dumps(json.dumps({"Cookie": "sid=synthetic-session", "X-After": "kept"})),
            "(b'Set-Cookie', b'ABBCX=synthetic-session; path=/'), (b'X-After', b'kept')",
            "(b\"Cookie\", b\"http-session='synthetic-session'\"), (b'X-After', b'kept')",
            "jar ABBCX=b'synthetic-session' and -http-session-=\"synthetic-session\" kept",
            "Cookie: sid=synthetic-session\nX-After: kept",
            "ABBCX=\"synthetic-session unclosed\nX-After: kept",
            "'Cookie': 'synthetic-session unclosed\nX-After: kept",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                once = redact(sample)
                self.assertNotIn("synthetic-session", once)
                self.assertIn("kept", once)
                self.assertEqual(redact(once), once)

    @mock.patch("connector_harness._redact._secrets", set())
    def test_ce130_f5_bytes_prefix_after_a_cookie_name(self):
        value = "synthetic-session"
        for name in ("ABBCX", "http-session", "-http-session-"):
            for quote in ("'", '"', "\\'", '\\"'):
                for inner in (f"x; {value}", f"x, {value}", f"x {value}", value):
                    sample = f"jar {name}=b{quote}{inner}{quote} kept"
                    with self.subTest(sample=sample):
                        out = redact(sample)
                        self.assertNotIn(value, out)
                        self.assertEqual(out, f"jar {name}=b{quote}***{quote} kept")
        self.assertEqual(redact(f"ABBCX=b'x; {value}"), "ABBCX=b'***")  # no closing quote: the rest of the line

    @mock.patch("connector_harness._redact._secrets", set())
    def test_ce130_f7_quoted_first_cookie_does_not_end_an_unquoted_header(self):
        value = "synthetic-session"
        for sample in (f'Cookie: "en"; sid={value}', f"Set-Cookie: lang='en'; sid={value}",
                       f'Cookie: b"en"; sid={value}', f'Cookie = "en", sid="{value}"'):
            with self.subTest(sample=sample):
                self.assertNotIn(value, redact(sample))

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
