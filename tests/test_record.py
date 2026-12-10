"""The reading record contract."""

from __future__ import annotations

import dataclasses
import math
import unittest
from datetime import datetime, timedelta, timezone

from . import _support  # noqa: F401
from ._support import split

from connector_harness import ConfigError, ReadingRecord
from connector_harness._record import make

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def build(**kw) -> ReadingRecord:
    base = dict(
        schema_version=1, source_id="modbus://127.0.0.1:502/1", address="hr:1", value=None, value_type="null",
        state="failed_read", quality_raw=None, source_timestamp=None, received_at=NOW, force_state="not_exposed",
        error="timeout",
    )
    base.update(kw)
    return ReadingRecord(**base)


class RecordInvariantTest(unittest.TestCase):
    def test_valid_records(self):
        build()
        build(value=True, value_type="bool", state="ok", error=None)
        build(value=3, value_type="int", state="ok")
        build(value=1.5, value_type="float", state="ok")
        build(value="x", value_type="str", state="ok")
        build(value=b"x", value_type="bytes", state="ok")
        build(value=7, value_type="int", state="stale", source_timestamp=NOW - timedelta(hours=1), quality_raw=0)
        build(state="bad_quality", quality_raw="0x80000000")
        build(value=float("nan"), value_type="float", state="ok")

    def test_rejected_records(self):
        bad = [
            dict(schema_version=2),
            dict(state="good"),
            dict(force_state=split("not_", "forced")),
            dict(force_state="forced"),
            dict(value_type="bool"),                                  # null value typed bool
            dict(value=False, value_type="bool"),                     # failed_read with a value
            dict(value=0, value_type="int", state="missing"),
            dict(value="", value_type="str", state="unsupported"),
            dict(value=1, value_type="int", state="bad_quality"),
            dict(value=True, value_type="int", state="ok"),           # a bool is never typed int
            dict(value=1, value_type="bool", state="ok"),
            dict(state="ok"),                                         # ok needs a value
            dict(value=1, value_type="int", state="stale"),           # stale needs a source timestamp
            dict(received_at=datetime(2026, 1, 1)),                   # naive
            dict(received_at=datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=2)))),
            dict(source_timestamp=datetime(2026, 1, 1)),
            dict(quality_raw=1.5),
            dict(quality_raw=True),
            dict(value=[1], value_type="null", state="ok"),
            dict(value_type="list"),
            dict(error=3),
        ]
        for extra in bad:
            with self.subTest(extra=extra):
                with self.assertRaises(ConfigError):
                    build(**extra)

    def test_frozen(self):
        record = build()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            record.value = True

    def test_make_null_states_drop_values(self):
        for state in ("failed_read", "missing", "unsupported", "bad_quality"):
            record = make(source_id="s", address="a", state=state, value=False, force_state="unknown", received_at=NOW)
            self.assertIsNone(record.value)
            self.assertEqual(record.value_type, "null")

    def test_stale_by_max_age_only(self):
        old = NOW - timedelta(seconds=30)
        common = dict(source_id="s", address="a", state="ok", value=4, force_state="unknown", received_at=NOW)
        self.assertEqual(make(**common, source_timestamp=old, max_age=10).state, "stale")
        self.assertEqual(make(**common, source_timestamp=old, max_age=10).value, 4)
        self.assertEqual(make(**common, source_timestamp=old, max_age=60).state, "ok")
        self.assertEqual(make(**common, source_timestamp=old, max_age=None).state, "ok")
        self.assertEqual(make(**common, source_timestamp=None, max_age=1).state, "ok")

    def test_as_dict(self):
        record = make(source_id="s", address="a", state="ok", value=b"\x01", force_state="unknown", received_at=NOW)
        out = record.as_dict()
        self.assertEqual(out["value"], "01")
        self.assertEqual(out["received_at"], NOW.isoformat())
        self.assertNotIn("cause", out)

    def test_no_interpretation_fields(self):
        names = {field.name for field in dataclasses.fields(ReadingRecord)}
        for word in (split("ca", "use"), split("symp", "tom"), split("recommend", "ation"), split("cover", "age"),
                     "reference", split("diag", "nos")):
            self.assertFalse(any(word in name for name in names), word)

    def test_nan_kept(self):
        record = make(source_id="s", address="a", state="ok", value=float("inf"), force_state="unknown",
                      received_at=NOW)
        self.assertTrue(math.isinf(record.value))


if __name__ == "__main__":
    unittest.main()
