"""Settings validation runs when the settings object is built."""

from __future__ import annotations

import dataclasses
import logging
import unittest

from . import _support  # noqa: F401
from ._support import SENTINEL, capture_logs

from connector_harness import (
    ConfigError, EnipSettings, ModbusSettings, OpcUaSettings, RwsSettings, S7Settings, Secret,
)

ALL = (ModbusSettings, EnipSettings, S7Settings, RwsSettings)


def insecure_opcua(**kw):
    base = dict(host="127.0.0.1", security_policy="None", security_mode="None", allow_insecure=True)
    base.update(kw)
    return OpcUaSettings(**base)


def build(cls, **kw):
    """Build settings of one class; RWS needs an explicit protocol version."""
    if cls is RwsSettings:
        kw.setdefault("rws_version", "2.0")
    kw.setdefault("host", "127.0.0.1")
    return cls(**kw)


def rws(**kw):
    return build(RwsSettings, **kw)


FACTORIES = [(cls.__name__, lambda cls=cls, **kw: build(cls, **kw)) for cls in ALL]
FACTORIES.append(("OpcUaSettings", insecure_opcua))


class TimingTest(unittest.TestCase):
    def test_defaults(self):
        # EtherNet/IP and OPC UA open a session on every call: their default floor is 5 s.
        floors = {"EnipSettings": 5.0, "OpcUaSettings": 5.0}
        for name, factory in FACTORIES:
            with self.subTest(name=name):
                settings = factory()
                self.assertEqual(settings.connect_timeout, 3.0)
                self.assertEqual(settings.read_timeout, 5.0)
                self.assertEqual(settings.poll_interval, floors.get(name, 1.0))
                self.assertIsNone(settings.max_age)

    def test_timeouts_rejected(self):
        for name, factory in FACTORIES:
            for field in ("connect_timeout", "read_timeout"):
                for bad in (None, 0, 0.0, -1, float("nan"), float("inf"), True, "3"):
                    with self.subTest(name=name, field=field, bad=bad):
                        with self.assertRaises(ConfigError):
                            factory(**{field: bad})

    def test_poll_interval(self):
        for name, factory in FACTORIES:
            with self.subTest(name=name):
                for bad in (0.09, 0, -1, None, float("nan"), float("inf")):
                    with self.assertRaises(ConfigError):
                        factory(poll_interval=bad, allow_fast_poll=True)
                with self.assertRaises(ConfigError):
                    factory(poll_interval=0.5)
                with capture_logs() as logs:
                    factory(poll_interval=0.5, allow_fast_poll=True)
                self.assertIn("fast poll enabled", logs.getvalue())
                self.assertIn("WARNING", logs.getvalue())
                factory(poll_interval=1.0)
                factory(poll_interval=0.1, allow_fast_poll=True)

    def test_fast_poll_warning_has_no_secret_or_userinfo(self):
        with capture_logs() as logs:
            rws(username=SENTINEL, password=SENTINEL, poll_interval=0.2, allow_fast_poll=True)
        self.assertIn("fast poll enabled", logs.getvalue())
        self.assertNotIn(SENTINEL, logs.getvalue())
        self.assertNotIn("@", logs.getvalue())

    def test_max_age(self):
        for name, factory in FACTORIES:
            with self.subTest(name=name):
                self.assertEqual(factory(max_age=2).max_age, 2.0)
                for bad in (0, -1, float("nan"), "5", True):
                    with self.assertRaises(ConfigError):
                        factory(max_age=bad)


class TargetTest(unittest.TestCase):
    def test_host_grammar(self):
        good = ["127.0.0.1", "192.0.2.10", "::1", "2001:db8::5", "plc-01.local", "PLC.Local", "localhost", "a"]
        bad = ["127.0.0.1:502", "plc.local:502", "[::1]", "fe80::1%eth0", "256.1.1.1", "1.2.3", "a_b.local",
               "-plc", "plc-", "plc..local", "plc.local.", ".plc", "x" * 64, "a/b", "a@b", "a b", "ä.local"]
        for host in good:
            with self.subTest(host=host):
                self.assertEqual(ModbusSettings(host=host).host, host)
        for host in bad:
            with self.subTest(host=host):
                with self.assertRaises(ConfigError) as caught:
                    ModbusSettings(host=host)
                self.assertIsNone(caught.exception.__cause__)
                self.assertIsNone(caught.exception.__context__)

    def test_enip_host_port_injection_refused(self):
        for host in ("192.0.2.10:2222", "192.0.2.10/1", "192.0.2.10:44818/3"):
            with self.subTest(host=host):
                with self.assertRaises(ConfigError):
                    EnipSettings(host=host)

    def test_target_keys_are_canonical(self):
        self.assertEqual(ModbusSettings(host="PLC.Local").target_key, ModbusSettings(host="plc.local").target_key)
        self.assertEqual(S7Settings(host="2001:db8::5").target_key, S7Settings(host="2001:DB8:0::5").target_key)
        self.assertEqual(EnipSettings(host="Plc1").target_key, EnipSettings(host="plc1").target_key)
        self.assertEqual(rws(host="Robot").target_key, rws(host="robot").target_key)
        keys = {insecure_opcua(endpoint_path=path).target_key for path in ("/sim", "sim", "/sim/", "//sim")}
        self.assertEqual(len(keys), 1)
        self.assertNotEqual(insecure_opcua(endpoint_path="/a").target_key, insecure_opcua(endpoint_path="/b").target_key)
        self.assertEqual(ModbusSettings(host="2001:db8::5").source_id, "modbus://[2001:db8::5]:502/1")

    def test_host_rejections_never_echo_value(self):
        bad_hosts = ["", " ", "user:" + SENTINEL + "@127.0.0.1", "http://127.0.0.1", "127.0.0.1/x", "a b", None, 5,
                     "...", "x" * 300, SENTINEL + ":1"]
        for name, _ in FACTORIES:
            for host in bad_hosts:
                with self.subTest(name=name, host=host):
                    with self.assertRaises(ConfigError) as caught:
                        self._build(name, host)
                    self.assertNotIn(SENTINEL, str(caught.exception))

    @staticmethod
    def _build(name, host):
        if name == "OpcUaSettings":
            return insecure_opcua(host=host)
        return build({cls.__name__: cls for cls in ALL}[name], host=host)

    def test_ints(self):
        for bad in (0, 248, True, 1.0, "1"):
            with self.assertRaises(ConfigError):
                ModbusSettings(host="127.0.0.1", unit_id=bad)
        for bad in (0, 65536, True):
            with self.assertRaises(ConfigError):
                ModbusSettings(host="127.0.0.1", port=bad)
        with self.assertRaises(ConfigError):
            S7Settings(host="127.0.0.1", rack=8)
        with self.assertRaises(ConfigError):
            EnipSettings(host="127.0.0.1", slot=-1)
        for bad in ("pg", "PG", "", None):
            with self.assertRaises(ConfigError):
                S7Settings(host="127.0.0.1", connection_type=bad)

    def test_source_ids_carry_no_credentials(self):
        settings = rws(username=SENTINEL, password=SENTINEL)
        self.assertEqual(settings.source_id, "rws20+https://127.0.0.1:443")
        self.assertEqual(rws(rws_version="1.0", allow_insecure=True).source_id, "rws10+http://127.0.0.1:80")
        self.assertEqual(rws(rws_version="1.0", use_https=True).source_id, "rws10+https://127.0.0.1:443")
        self.assertEqual(ModbusSettings(host="::1").source_id, "modbus://[::1]:502/1")
        self.assertEqual(S7Settings(host="127.0.0.1").source_id, "s7://127.0.0.1:102/0/1")
        self.assertEqual(EnipSettings(host="127.0.0.1", slot=3).source_id, "enip://127.0.0.1:44818/3")
        self.assertEqual(insecure_opcua(endpoint_path="/a/b").source_id, "opc.tcp://127.0.0.1:4840/a/b")

    def test_settings_hold_only_connection_fields(self):
        allowed = {
            "host", "port", "unit_id", "slot", "rack", "connection_type", "endpoint_path", "security_policy",
            "security_mode", "server_certificate", "client_certificate", "client_key", "application_uri",
            "username", "password", "allow_insecure", "use_https", "ca_bundle", "auth_scheme", "connect_timeout",
            "read_timeout", "poll_interval", "allow_fast_poll", "max_age", "rws_version",
        }
        for cls in ALL + (OpcUaSettings,):
            names = {f.name for f in dataclasses.fields(cls)}
            self.assertTrue(names <= allowed, cls.__name__)
            self.assertTrue(dataclasses.fields(cls))
            with self.assertRaises(dataclasses.FrozenInstanceError):
                setattr(build(cls) if cls is not OpcUaSettings else insecure_opcua(), "host", "x")


class CredentialTest(unittest.TestCase):
    def test_pairs_and_secret_wrapping(self):
        with self.assertRaises(ConfigError):
            rws(username="u")
        with self.assertRaises(ConfigError):
            rws(password="p")
        with self.assertRaises(ConfigError):
            rws(username="", password="")
        with self.assertRaises(ConfigError):
            rws(username=3, password="p")
        settings = rws(username="u", password=SENTINEL)
        self.assertIsInstance(settings.password, Secret)
        self.assertEqual(settings.password.reveal(), SENTINEL)
        self.assertNotIn(SENTINEL, repr(settings))
        self.assertNotIn(SENTINEL, str(settings))
        self.assertNotIn(SENTINEL, repr(settings.password))
        self.assertNotIn(SENTINEL, f"{settings.password}")
        self.assertNotEqual(settings.password, SENTINEL)

    def test_rws_has_no_verify_off_and_insecure_needs_flag(self):
        names = {f.name for f in dataclasses.fields(RwsSettings)}
        self.assertFalse({"verify", "verify_ssl", "verify_tls", "insecure_skip_verify"} & names)
        for version in ("1.0", "2.0"):
            with self.subTest(version=version):
                with self.assertRaises(ConfigError):
                    rws(rws_version=version, use_https=False)
                with self.assertRaises(ConfigError):
                    rws(rws_version=version, use_https=False, allow_insecure=True, ca_bundle="/x.pem")
                with self.assertRaises(ConfigError):
                    rws(rws_version=version, auth_scheme="ntlm")
        with capture_logs(logging.WARNING) as logs:
            rws(rws_version="1.0", use_https=False, allow_insecure=True)
        self.assertIn("plain http", logs.getvalue())
        self.assertEqual(rws().username, None)

    def test_rws_basic_auth_refused_over_plain_http(self):
        for creds in ({}, {"username": "u", "password": "p"}):
            with self.subTest(creds=bool(creds)):
                with self.assertRaises(ConfigError):
                    rws(rws_version="1.0", use_https=False, allow_insecure=True, auth_scheme="basic", **creds)
        rws(rws_version="1.0", use_https=False, allow_insecure=True, username="u", password="p")
        rws(rws_version="1.0", use_https=True, auth_scheme="basic", username="u", password="p")
        rws(auth_scheme="basic", username="u", password="p")

    def test_opcua_credentials_need_sign_and_encrypt(self):
        with self.assertRaises(ConfigError):
            insecure_opcua(username="u", password=SENTINEL)
        import os
        import tempfile

        if not _support.has_module("cryptography"):
            self.skipTest("cryptography not installed")
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = _support.make_cert_pair(tmp, "client", "urn:test:client")
            secured = dict(host="127.0.0.1", server_certificate=cert, client_certificate=cert, client_key=key,
                           application_uri="urn:test:client")
            with self.assertRaises(ConfigError) as caught:
                OpcUaSettings(security_mode="Sign", username="u", password=SENTINEL, **secured)
            self.assertNotIn(SENTINEL, str(caught.exception))
            OpcUaSettings(username="u", password=SENTINEL, **secured)
            with capture_logs(logging.WARNING) as logs:
                OpcUaSettings(security_mode="Sign", **secured)
            self.assertIn("values are not encrypted", logs.getvalue())
            self.assertTrue(os.path.exists(key))


if __name__ == "__main__":
    unittest.main()
