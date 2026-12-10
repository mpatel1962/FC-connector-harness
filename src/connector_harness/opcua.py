"""Read-only OPC UA client connector (asyncua, optional ``opcua`` extra).

Address grammar: a NodeId string ``ns=<n>;i=<number>``, ``ns=<n>;s=<text>``,
``ns=<n>;g=<guid>`` or ``ns=<n>;b=<base64>``.

Each address is read with one Read service call for the Value attribute. A Good status
with a scalar Boolean, integer, Float/Double, String or ByteString value is ``ok`` (or
``stale`` by ``max_age``). BadNodeIdUnknown is ``missing``. Any other status that is not
Good (Bad or Uncertain) is ``bad_quality`` with no value. DateTime, structures, arrays and
other types are ``unsupported``. ``quality_raw`` is the integer StatusCode.

Security is on by default. Only the server certificate the caller supplies is trusted.
``connect_timeout`` bounds the whole connect (channel and session); ``read_timeout`` bounds
each read. A failed or stalled connect only closes the socket; a graceful CloseSession
(at most 1 s) is sent only when a session was opened. The session runs on a private event
loop in a worker thread; the call has a hard total budget, and when it passes the task is
cancelled, the socket is closed and the worker is joined before the call returns, so the
worker never outlives the call or the target lock.

``SourceTimestamp`` is UTC by the OPC UA specification. asyncua returns it as a naive
datetime; this module labels it UTC.
"""

from __future__ import annotations

import asyncio
import os
import re
from datetime import datetime, timezone
from typing import Any, Optional

from ._errors import ConfigError, DependencyMissingError
from ._record import ReadingRecord, make, utc_now
from ._redact import install_log_redaction
from ._settings import OpcUaSettings, check_private_key_file
from ._target import check_addresses, parse_all, run_bounded, target_session

FORCE_STATE = "unknown"

_GRAMMAR = re.compile(r"^ns=[0-9]+;[isgb]=.+$")
_POLICY_CLASS = {
    "Basic256Sha256": "SecurityPolicyBasic256Sha256",
    "Aes128_Sha256_RsaOaep": "SecurityPolicyAes128Sha256RsaOaep",
    "Aes256_Sha256_RsaPss": "SecurityPolicyAes256Sha256RsaPss",
}
_CLIENT_NAME = "read-only client"
_DEFAULT_URI = "urn:read-only-client"
_BAD_NODE_ID_UNKNOWN = 0x80340000
_GRACEFUL_CLOSE = 1.0
_MIN_SESSION_LIFETIME = 10.0


def _load():
    lib = None
    try:
        import asyncua as lib  # type: ignore[no-redef]
        from asyncua import ua  # noqa: F401
        from asyncua.crypto import security_policies  # noqa: F401
    except ImportError:
        lib = None
    if lib is None:
        raise DependencyMissingError("the opcua connector needs the 'opcua' extra (asyncua)")
    install_log_redaction()  # idempotent; restores the hook if something replaced it
    return lib


def session_lifetime_ms(settings: OpcUaSettings) -> int:
    """Requested session and secure-channel lifetime: max(10 s, 2 x (connect + read))."""
    seconds = max(_MIN_SESSION_LIFETIME, 2 * (settings.connect_timeout + settings.read_timeout))
    return int(seconds * 1000)


def call_budget(settings: OpcUaSettings, node_count: int) -> float:
    """Hard total time for one call: connect, every read, and the graceful close."""
    return settings.connect_timeout + settings.read_timeout * node_count + _GRACEFUL_CLOSE + 1.0


def _grammar_ok(text: str) -> bool:
    return bool(_GRAMMAR.match(text))


class _Result:
    __slots__ = ("state", "value", "quality_raw", "source_timestamp", "error", "received_at")

    def __init__(self, state, value=None, quality_raw=None, source_timestamp=None, error=None, received_at=None):
        self.state = state
        self.value = value
        self.quality_raw = quality_raw
        self.source_timestamp = source_timestamp
        self.error = error
        self.received_at = received_at or utc_now()


class _ReadOnlySession:
    """The only surface the connector uses on a connected client: read a Value.

    A review aid, not a security boundary: any Python code in the same process can reach
    the client.
    """

    __slots__ = ("_client",)

    def __init__(self, client: Any) -> None:
        self._client = client

    async def read_data_value(self, node_id: Any) -> Any:
        node = self._client.get_node(node_id)
        return await node.read_data_value(raise_on_bad_status=False)


def _to_utc(moment: object) -> Optional[datetime]:
    if not isinstance(moment, datetime):
        return None
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _classify(ua: Any, data_value: Any) -> _Result:
    received_at = utc_now()
    status = getattr(data_value, "StatusCode", None)
    code = getattr(status, "value", None)
    if type(code) is not int:
        return _Result("failed_read", error="malformed reply", received_at=received_at)
    source_ts = _to_utc(getattr(data_value, "SourceTimestamp", None))
    if code == _BAD_NODE_ID_UNKNOWN:
        return _Result("missing", quality_raw=code, error="BadNodeIdUnknown", received_at=received_at)
    if not status.is_good():
        name = getattr(status, "name", None)
        error = name if isinstance(name, str) and re.match(r"^[A-Za-z]+$", name) else "status not good"
        return _Result("bad_quality", quality_raw=code, source_timestamp=source_ts, error=error, received_at=received_at)
    variant = getattr(data_value, "Value", None)
    value = getattr(variant, "Value", None)
    if variant is None or value is None:
        return _Result("failed_read", quality_raw=code, error="good status with no value", received_at=received_at)
    vt = ua.VariantType
    vtype = getattr(variant, "VariantType", None)
    if isinstance(value, (list, tuple)) or getattr(variant, "is_array", False) or getattr(variant, "Dimensions", None):
        return _Result("unsupported", quality_raw=code, error="arrays are not supported", received_at=received_at)
    int_types = (vt.SByte, vt.Byte, vt.Int16, vt.UInt16, vt.Int32, vt.UInt32, vt.Int64, vt.UInt64)
    if vtype == vt.Boolean:
        if type(value) is bool:
            return _Result("ok", value, code, source_ts, received_at=received_at)
        return _Result("failed_read", quality_raw=code, error="unusable bool: value is not boolean", received_at=received_at)
    if vtype in int_types and type(value) is int:
        return _Result("ok", value, code, source_ts, received_at=received_at)
    if vtype in (vt.Float, vt.Double) and type(value) is float:
        return _Result("ok", value, code, source_ts, received_at=received_at)
    if vtype == vt.String and type(value) is str:
        return _Result("ok", value, code, source_ts, received_at=received_at)
    if vtype == vt.ByteString and type(value) is bytes:
        return _Result("ok", value, code, source_ts, received_at=received_at)
    return _Result("unsupported", quality_raw=code, error="value type is not supported", received_at=received_at)


def _connect_reason(lib: Any, exc: BaseException) -> str:
    ua = lib.ua
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, ua.UaStatusCodeError):
        try:
            name = ua.StatusCode(exc.code).name
        except Exception:  # noqa: BLE001
            name = None
        if isinstance(name, str) and re.match(r"^[A-Za-z]+$", name):
            return name
        return "connection rejected"
    if isinstance(exc, ua.UaError) and "certificate" in type(exc).__name__.lower() + str(exc.args[:1]).lower():
        return "server certificate not trusted"
    return "connection failed"


def _drop_socket(client: Any) -> None:
    try:
        client.disconnect_socket()
    except Exception:  # noqa: BLE001 - close must finish on every path
        pass


async def _close(client: Any, session_open: bool) -> None:
    """Graceful CloseSession (at most 1 s) only when a session exists; else only the socket."""
    if session_open:
        try:
            await asyncio.wait_for(client.disconnect(), _GRACEFUL_CLOSE)
        except BaseException:  # noqa: BLE001 - fall through to the socket close
            pass
    _drop_socket(client)


class _SetupError(Exception):
    pass


async def _session(lib: Any, settings: OpcUaSettings, nodes: list, holder: dict) -> dict:
    """Connect once, read every node, close. Returns {index: _Result} or raises _SetupError."""
    ua = lib.ua
    from asyncua.crypto import security_policies

    client = lib.Client(settings.endpoint_url, timeout=settings.read_timeout)
    holder["client"] = client
    client.name = _CLIENT_NAME
    client.description = _CLIENT_NAME
    client.application_uri = settings.application_uri or _DEFAULT_URI
    client.product_uri = settings.application_uri or _DEFAULT_URI
    lifetime = session_lifetime_ms(settings)
    client.session_timeout = lifetime
    client.secure_channel_timeout = lifetime
    out: dict = {}
    session_open = False
    try:
        if settings.secured:
            policy = getattr(security_policies, _POLICY_CLASS[settings.security_policy])
            mode = getattr(ua.MessageSecurityMode, settings.security_mode)
            setup_failed = False
            try:
                await client.set_security(
                    policy,
                    certificate=settings.client_certificate,
                    private_key=settings.client_key,
                    server_certificate=settings.server_certificate,
                    mode=mode,
                )
            except Exception:  # noqa: BLE001 - reported as a configuration error, no vendor text
                setup_failed = True
            if setup_failed:
                raise _SetupError()
        if settings.username is not None and settings.password is not None:
            client.set_user(settings.username.reveal())
            client.set_password(settings.password.reveal())
        reason = None
        try:
            await asyncio.wait_for(client.connect(), settings.connect_timeout)
            session_open = True
        except asyncio.CancelledError:
            raise
        except BaseException as exc:  # noqa: BLE001 - every connect failure becomes records
            reason = _connect_reason(lib, exc)
        if reason is not None:
            for index, _ in nodes:
                out[index] = _Result("failed_read", error=reason)
            return out
        session = _ReadOnlySession(client)
        broken = False
        for index, node_id in nodes:
            if broken:
                out[index] = _Result("failed_read", error="connection unusable")
                continue
            try:
                data_value = await asyncio.wait_for(session.read_data_value(node_id), settings.read_timeout)
            except (asyncio.TimeoutError, TimeoutError):
                out[index] = _Result("failed_read", error="timeout")
                broken = True
                continue
            except Exception:  # noqa: BLE001 - never pass vendor text out
                out[index] = _Result("failed_read", error="connection failed")
                broken = True
                continue
            try:
                out[index] = _classify(ua, data_value)
            except Exception:  # noqa: BLE001
                out[index] = _Result("failed_read", error="malformed reply")
        return out
    finally:
        await _close(client, session_open)


def _cancel_leftovers(loop: asyncio.AbstractEventLoop) -> None:
    """Cancel and drain every task still pending on the private loop (library watchdogs)."""
    pending = [task for task in asyncio.all_tasks(loop) if not task.done()]
    for task in pending:
        task.cancel()
    if pending:
        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))


def _run_on_private_loop(lib: Any, settings: OpcUaSettings, nodes: list, holder: dict) -> dict:
    """Worker body: run the session on a new event loop owned by this thread, then close it."""
    loop = asyncio.new_event_loop()
    try:
        task = loop.create_task(_session(lib, settings, nodes, holder))
        holder["loop"] = loop
        holder["task"] = task
        return loop.run_until_complete(task)
    finally:
        try:
            _cancel_leftovers(loop)
            loop.run_until_complete(loop.shutdown_asyncgens())
        finally:
            holder.pop("loop", None)
            loop.close()


def _abort(holder: dict) -> None:
    """Called from the caller's thread when the budget passes: cancel and drop the socket."""
    loop = holder.get("loop")
    task = holder.get("task")
    client = holder.get("client")

    def stop() -> None:
        if task is not None:
            task.cancel()
        if client is not None:
            _drop_socket(client)

    if loop is not None and not loop.is_closed():
        try:
            loop.call_soon_threadsafe(stop)
        except RuntimeError:  # the loop closed in between: the worker is finishing
            pass


def _run_isolated(lib: Any, settings: OpcUaSettings, nodes: list) -> tuple:
    """Run the async session on a private event loop in a worker thread.

    This works the same whether or not the caller already runs an event loop.
    Returns (results, setup_failed). The worker is joined before this returns.
    """
    holder: dict = {}
    in_time, box = run_bounded(
        lambda: _run_on_private_loop(lib, settings, nodes, holder),
        call_budget(settings, len(nodes)),
        lambda: _abort(holder),
    )
    error = box.get("error")
    if in_time and isinstance(error, _SetupError):
        return {}, True
    out = box.get("result") if in_time else None
    if not isinstance(out, dict):
        out = {index: _Result("failed_read", error="timeout" if not in_time else "connection failed") for index, _ in nodes}
    return out, False


def read(settings: OpcUaSettings, addresses: list) -> list:
    """Read each address once. Returns one ReadingRecord per address, in input order."""
    if not isinstance(settings, OpcUaSettings):
        raise ConfigError("settings must be OpcUaSettings")
    checked = check_addresses(addresses)
    lib = _load()
    ua = lib.ua

    def parse(text: str) -> Any:
        if not _grammar_ok(text):
            return None
        return ua.NodeId.from_string(text)

    items = parse_all(checked, parse)
    source_id = settings.source_id
    results: list = [None] * len(items)

    def record(address: str, res: _Result) -> ReadingRecord:
        return make(
            source_id=source_id,
            address=address,
            state=res.state,
            value=res.value,
            quality_raw=res.quality_raw,
            source_timestamp=res.source_timestamp,
            error=res.error,
            force_state=FORCE_STATE,
            received_at=res.received_at,
            max_age=settings.max_age,
        )

    nodes = []
    for index, (address, parsed) in enumerate(items):
        if parsed is None:
            results[index] = record(address, _Result("unsupported", error="address is outside the grammar"))
        else:
            nodes.append((index, parsed))
    if not nodes:
        return results
    if settings.secured:
        # The key file was checked when the settings were built; check it again at use.
        check_private_key_file(settings.client_key)

    with target_session(settings.target_key, settings.poll_interval):
        out, setup_failed = _run_isolated(lib, settings, nodes)
    if setup_failed:
        raise ConfigError("client certificate, client key or server certificate cannot be loaded")
    for index, _ in nodes:
        res = out.get(index) or _Result("failed_read", error="timeout")
        results[index] = record(items[index][0], res)
    return results


def create_client_certificate(directory: str, application_uri: str) -> tuple:
    """Create a self-signed client certificate and key for ``application_uri``.

    This helper never runs automatically. It writes ``client_key.pem`` (mode 0600) and
    ``client_cert.pem`` (mode 0644) into an existing ``directory``. Each file is created
    exclusively: an existing file or a symbolic link at either path is refused. Returns
    ``(certificate_path, key_path)``.
    """
    if not isinstance(application_uri, str) or not application_uri.strip():
        raise ConfigError("application_uri must be a non-empty string")
    if not isinstance(directory, (str, os.PathLike)) or not os.path.isdir(directory):
        raise ConfigError("directory must be an existing directory")
    crypto = None
    try:
        from datetime import timedelta

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

        crypto = True
    except ImportError:
        crypto = None
    if crypto is None:
        raise DependencyMissingError("creating a certificate needs the 'opcua' extra (cryptography)")

    key_path = os.path.join(os.fspath(directory), "client_key.pem")
    cert_path = os.path.join(os.fspath(directory), "client_cert.pem")
    for path in (key_path, cert_path):
        if os.path.lexists(path):
            raise ConfigError("certificate or key file already exists")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, application_uri.strip()[:64])])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(application_uri.strip())]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=True, data_encipherment=True,
                key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    _write_exclusive(key_path, key_bytes, 0o600)
    _write_exclusive(cert_path, cert_bytes, 0o644)
    return cert_path, key_path


def _write_exclusive(path: str, data: bytes, mode: int) -> None:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = None
    try:
        fd = os.open(path, flags, mode)
    except OSError:
        fd = None
    if fd is None:
        raise ConfigError("certificate or key file cannot be created")
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally:
        os.close(fd)


__all__ = ["read", "create_client_certificate", "FORCE_STATE"]
