"""connector-harness: read-only industrial connectors with one reading record.

Each connector module exposes ``read(settings, addresses) -> list[ReadingRecord]``:
``connector_harness.modbus``, ``connector_harness.enip``, ``connector_harness.s7``,
``connector_harness.opcua`` and ``connector_harness.rws``. Importing this package imports no
protocol library; each connector loads its optional library when it is first called.
"""

from ._errors import ConfigError, DependencyMissingError, HarnessError
from ._record import FORCE_STATES, SCHEMA_VERSION, STATES, VALUE_TYPES, ReadingRecord
from ._redact import Secret, install_log_redaction
from ._settings import EnipSettings, ModbusSettings, OpcUaSettings, RwsSettings, S7Settings

__version__ = "0.1.0"

__all__ = (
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

install_log_redaction()
