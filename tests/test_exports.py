"""The public surface is frozen. A change here is a contract change."""

from __future__ import annotations

import dataclasses
import inspect
import unittest

from . import _support  # noqa: F401

import connector_harness
from connector_harness import ReadingRecord, enip, modbus, opcua, rws, s7

EXPECTED_ALL = (
    "SCHEMA_VERSION",
    "STATES",
    "FORCE_STATES",
    "VALUE_TYPES",
    "ReadingRecord",
    "HarnessError",
    "ConfigError",
    "DependencyMissingError",
    "Secret",
    "ModbusSettings",
    "EnipSettings",
    "S7Settings",
    "OpcUaSettings",
    "RwsSettings",
)
EXPECTED_FIELDS = (
    "schema_version", "source_id", "address", "value", "value_type", "state", "quality_raw",
    "source_timestamp", "received_at", "force_state", "error",
)
EXPECTED_MODULE_ALL = {
    modbus: ["read", "parse_address", "FORCE_STATE"],
    enip: ["read", "parse_address", "FORCE_STATE"],
    s7: ["read", "parse_address", "FORCE_STATE"],
    opcua: ["read", "create_client_certificate", "FORCE_STATE"],
    rws: ["read", "parse_address", "FORCE_STATE", "READ_PATHS", "LOGIN_POST_ALLOW_LIST"],
}
EXPECTED_FORCE = {modbus: "not_exposed", enip: "not_exposed", s7: "not_exposed", opcua: "unknown", rws: "unknown"}


class ExportTest(unittest.TestCase):
    def test_root_exports_frozen(self):
        self.assertEqual(tuple(connector_harness.__all__), EXPECTED_ALL)
        for name in EXPECTED_ALL:
            self.assertTrue(hasattr(connector_harness, name), name)

    def test_constants(self):
        self.assertEqual(connector_harness.SCHEMA_VERSION, 1)
        self.assertEqual(connector_harness.STATES,
                         ("ok", "missing", "stale", "failed_read", "bad_quality", "unsupported"))
        self.assertEqual(connector_harness.FORCE_STATES, ("unknown", "not_exposed"))
        self.assertEqual(connector_harness.VALUE_TYPES, ("bool", "int", "float", "str", "bytes", "null"))
        self.assertEqual(connector_harness.__version__, "0.1.3")

    def test_ce130_f3_f8_docstrings_name_a_budget_and_a_target(self):
        from connector_harness import _settings

        self.assertTrue(opcua.call_budget.__doc__.startswith("Total time budget for one call:"))
        self.assertNotIn("hard", opcua.call_budget.__doc__.lower())
        self.assertIn("one target, one key", _settings.host_key.__doc__)
        self.assertNotIn("one device", _settings.host_key.__doc__)

    def test_record_fields_frozen(self):
        self.assertEqual(tuple(f.name for f in dataclasses.fields(ReadingRecord)), EXPECTED_FIELDS)

    def test_connector_modules(self):
        for module, names in EXPECTED_MODULE_ALL.items():
            with self.subTest(module=module.__name__):
                self.assertEqual(list(module.__all__), names)
                self.assertEqual(module.FORCE_STATE, EXPECTED_FORCE[module])
                params = list(inspect.signature(module.read).parameters)
                self.assertEqual(params, ["settings", "addresses"])

    def test_no_vendor_object_is_exported(self):
        for module in EXPECTED_MODULE_ALL:
            for name in module.__all__:
                value = getattr(module, name)
                self.assertFalse(inspect.isclass(value), f"{module.__name__}.{name}")
        self.assertEqual(rws.LOGIN_POST_ALLOW_LIST, frozenset())


if __name__ == "__main__":
    unittest.main()
