"""The reading record every connector returns."""

from __future__ import annotations

from dataclasses import dataclass, fields
from datetime import datetime, timedelta, timezone
from typing import Optional, Union

from ._errors import ConfigError
from ._redact import redact

SCHEMA_VERSION = 1

STATES = ("ok", "missing", "stale", "failed_read", "bad_quality", "unsupported")
FORCE_STATES = ("unknown", "not_exposed")
VALUE_TYPES = ("bool", "int", "float", "str", "bytes", "null")

_TYPE_OF = {bool: "bool", int: "int", float: "float", str: "str", bytes: "bytes"}
_NULL_STATES = frozenset({"failed_read", "missing", "unsupported", "bad_quality"})

Value = Union[bool, int, float, str, bytes, None]


def _is_utc(moment: object) -> bool:
    return (
        isinstance(moment, datetime)
        and moment.tzinfo is not None
        and moment.utcoffset() == timedelta(0)
    )


@dataclass(frozen=True, slots=True)
class ReadingRecord:
    """One reading of one address.

    A record holds what the device returned and nothing else. It carries no cause,
    interpretation or cross-reference.
    """

    schema_version: int
    source_id: str
    address: str
    value: Value
    value_type: str
    state: str
    quality_raw: Optional[Union[str, int]]
    source_timestamp: Optional[datetime]
    received_at: datetime
    force_state: str
    error: Optional[str]

    def __post_init__(self) -> None:
        # These checks guard the connectors against their own bugs; a caller never
        # builds a record.
        if self.schema_version != SCHEMA_VERSION:
            raise ConfigError("record schema_version is not supported")
        if not isinstance(self.source_id, str) or not isinstance(self.address, str):
            raise ConfigError("record source_id and address must be strings")
        if self.state not in STATES:
            raise ConfigError("record state is not one of the defined states")
        if self.force_state not in FORCE_STATES:
            raise ConfigError("record force_state is not one of the defined values")
        if self.value_type not in VALUE_TYPES:
            raise ConfigError("record value_type is not one of the defined types")
        expected = "null" if self.value is None else _TYPE_OF.get(type(self.value))
        if expected is None or expected != self.value_type:
            raise ConfigError("record value_type does not match the value")
        if self.state in _NULL_STATES and self.value is not None:
            raise ConfigError("record state requires a null value")
        if self.state in ("ok", "stale") and self.value is None:
            raise ConfigError("record state requires a value")
        if self.state == "stale" and self.source_timestamp is None:
            raise ConfigError("stale record requires a source timestamp")
        if not _is_utc(self.received_at):
            raise ConfigError("record received_at must be timezone-aware UTC")
        if self.source_timestamp is not None and not _is_utc(self.source_timestamp):
            raise ConfigError("record source_timestamp must be timezone-aware UTC")
        if self.quality_raw is not None and type(self.quality_raw) not in (str, int):
            raise ConfigError("record quality_raw must be a string, an integer or null")
        if self.error is not None and not isinstance(self.error, str):
            raise ConfigError("record error must be a string or null")

    def as_dict(self) -> dict:
        """Plain dict with ISO-8601 timestamps and bytes as a hex string."""
        out = {}
        for field in fields(self):
            value = getattr(self, field.name)
            if isinstance(value, datetime):
                value = value.isoformat()
            elif isinstance(value, bytes):
                value = value.hex()
            out[field.name] = value
        return out


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def make(
    *,
    source_id: str,
    address: str,
    state: str,
    force_state: str,
    received_at: datetime,
    value: Value = None,
    quality_raw: Optional[Union[str, int]] = None,
    source_timestamp: Optional[datetime] = None,
    error: Optional[str] = None,
    max_age: Optional[float] = None,
) -> ReadingRecord:
    """The single constructor connectors use.

    ``ok`` becomes ``stale`` only when ``max_age`` is set and the device gave a source
    timestamp older than ``max_age`` seconds at ``received_at``. The value is kept.
    """
    if state == "ok" and max_age is not None and source_timestamp is not None:
        if (received_at - source_timestamp).total_seconds() > max_age:
            state = "stale"
    if state in _NULL_STATES:
        value = None
    # NaN and infinity are kept as the device reported them (no clamping).
    value_type = "null" if value is None else _TYPE_OF.get(type(value), "null")
    return ReadingRecord(
        schema_version=SCHEMA_VERSION,
        source_id=source_id,
        address=address,
        value=value,
        value_type=value_type,
        state=state,
        quality_raw=quality_raw,
        source_timestamp=source_timestamp,
        received_at=received_at,
        force_state=force_state,
        error=None if error is None else redact(error),
    )


__all__ = ["SCHEMA_VERSION", "STATES", "FORCE_STATES", "VALUE_TYPES", "ReadingRecord", "make", "utc_now"]
