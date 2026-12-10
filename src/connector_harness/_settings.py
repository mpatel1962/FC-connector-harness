"""Typed, immutable connector settings.

Settings are passed in explicitly. Every check runs when the settings object is built, and
every error message comes from a fixed vocabulary that never echoes the rejected value.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import os
import re
import stat
from dataclasses import dataclass, field
from typing import Optional, Union

from ._errors import ConfigError
from ._redact import Secret, register_pair

log = logging.getLogger("connector_harness")

DEFAULT_CONNECT_TIMEOUT = 3.0
DEFAULT_READ_TIMEOUT = 5.0
DEFAULT_POLL_INTERVAL = 1.0
# EtherNet/IP and OPC UA open a session (and, for EtherNet/IP, upload the tag list) on every
# read call, so their default floor between reads on one target is longer.
DEFAULT_SESSION_POLL_INTERVAL = 5.0
MIN_POLL_INTERVAL = 0.1
FAST_POLL_THRESHOLD = 1.0

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_RE = re.compile(r"^" + _LABEL + r"(?:\." + _LABEL + r")*$")
_DOTTED_NUMBERS_RE = re.compile(r"^[0-9.]+$")
_PATH_RE = re.compile(r"^[A-Za-z0-9._~/\-]*$")

OPCUA_POLICIES = ("Basic256Sha256", "Aes128_Sha256_RsaOaep", "Aes256_Sha256_RsaPss")
OPCUA_REJECTED_POLICIES = ("Basic128Rsa15", "Basic256")
OPCUA_MODES = ("SignAndEncrypt", "Sign")

SecretLike = Union[str, Secret, None]


def _set(obj: object, name: str, value: object) -> None:
    object.__setattr__(obj, name, value)


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def check_timeout(name: str, value: object) -> float:
    if not _is_number(value) or not math.isfinite(value) or value <= 0:
        raise ConfigError(f"{name} must be a finite number of seconds greater than 0")
    return float(value)


def check_poll(connector: str, value: object, allow_fast_poll: object) -> float:
    if not isinstance(allow_fast_poll, bool):
        raise ConfigError("allow_fast_poll must be True or False")
    if not _is_number(value) or not math.isfinite(value) or value <= 0:
        raise ConfigError("poll_interval must be a finite number of seconds greater than 0")
    if value < MIN_POLL_INTERVAL:
        raise ConfigError("poll_interval below 0.1 s is not allowed")
    if value < FAST_POLL_THRESHOLD:
        if not allow_fast_poll:
            raise ConfigError("poll_interval below 1 s requires allow_fast_poll=True")
        log.warning("fast poll enabled: %s connector, poll_interval %.3f s", connector, float(value))
    return float(value)


def check_max_age(value: object) -> Optional[float]:
    if value is None:
        return None
    if not _is_number(value) or not math.isfinite(value) or value <= 0:
        raise ConfigError("max_age must be None or a finite number of seconds greater than 0")
    return float(value)


def _parse_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def check_host(value: object) -> str:
    """Accept an IP address literal (IPv4, or IPv6 without brackets or zone) or an
    RFC 1123 host name. Anything else (scheme, user info, port, path, spaces) is refused."""
    ok = False
    if isinstance(value, str) and 0 < len(value) <= 253 and "%" not in value:
        if _parse_ip(value) is not None:
            ok = True
        elif ":" not in value and not _DOTTED_NUMBERS_RE.match(value) and _HOSTNAME_RE.match(value):
            ok = True
    if not ok:
        raise ConfigError("host must be an IP address or a host name (no scheme, user info, port, path or spaces)")
    return value


def host_key(host: str) -> str:
    """The canonical form of a host for locks and poll floors: one device, one key."""
    ip = _parse_ip(host)
    if ip is not None:
        return ip.compressed
    return host.lower()


def url_host(host: str) -> str:
    """The host as it appears in a URL or a connection path (IPv6 in brackets)."""
    return f"[{host}]" if ":" in host else host


def check_int(name: str, value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ConfigError(f"{name} must be an integer from {low} to {high}")
    return value


def check_bool(name: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{name} must be True or False")
    return value


def _secret(name: str, value: SecretLike) -> Optional[Secret]:
    if value is None:
        return None
    if isinstance(value, Secret):
        return value
    if isinstance(value, str):
        return Secret(value)
    raise ConfigError(f"{name} must be a string or None")


def _credentials(obj: object) -> None:
    user = _secret("username", getattr(obj, "username"))
    password = _secret("password", getattr(obj, "password"))
    if (user is None) != (password is None):
        raise ConfigError("username and password must be given together or not at all")
    if user is not None and (not user or not password):
        raise ConfigError("username and password must not be empty")
    _set(obj, "username", user)
    _set(obj, "password", password)
    if user is not None and password is not None:
        register_pair(user.reveal(), password.reveal())


def _timing(obj: object, connector: str) -> None:
    _set(obj, "connect_timeout", check_timeout("connect_timeout", obj.connect_timeout))
    _set(obj, "read_timeout", check_timeout("read_timeout", obj.read_timeout))
    _set(obj, "max_age", check_max_age(obj.max_age))
    _set(obj, "poll_interval", check_poll(connector, obj.poll_interval, obj.allow_fast_poll))


def _optional_path(name: str, value: object) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{name} must be a file path or None")
    return value


def check_private_key_file(path: str) -> None:
    """The client key must be a regular file, not a symbolic link, with mode 0600 or stricter.

    The link and mode checks use POSIX semantics; on Windows only the regular-file check
    applies. The check runs when settings are built and again before each use.
    """
    info = None
    try:
        info = os.lstat(path)
    except OSError:
        info = None
    if info is None:
        raise ConfigError("client_key file cannot be read")
    if stat.S_ISLNK(info.st_mode):
        raise ConfigError("client_key must not be a symbolic link")
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError("client_key must be a regular file")
    if os.name == "posix" and info.st_mode & 0o077:
        raise ConfigError("client_key file permissions must be 0600 or stricter")


def canonical_endpoint_path(path: str) -> str:
    """``""`` or ``/a/b``: one leading slash, no empty segments, no trailing slash."""
    segments = [segment for segment in path.split("/") if segment]
    return "/" + "/".join(segments) if segments else ""


@dataclass(frozen=True)
class ModbusSettings:
    """Modbus TCP target."""

    host: str
    port: int = 502
    unit_id: int = 1
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_READ_TIMEOUT
    poll_interval: float = DEFAULT_POLL_INTERVAL
    allow_fast_poll: bool = False
    max_age: Optional[float] = None

    def __post_init__(self) -> None:
        check_host(self.host)
        check_int("port", self.port, 1, 65535)
        check_int("unit_id", self.unit_id, 1, 247)
        _timing(self, "modbus")

    @property
    def source_id(self) -> str:
        return f"modbus://{url_host(self.host)}:{self.port}/{self.unit_id}"

    @property
    def target_key(self) -> tuple:
        return ("modbus", host_key(self.host), self.port, self.unit_id)


@dataclass(frozen=True)
class EnipSettings:
    """EtherNet/IP (CIP) target for Logix controllers."""

    host: str
    port: int = 44818
    slot: int = 0
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_READ_TIMEOUT
    poll_interval: float = DEFAULT_SESSION_POLL_INTERVAL
    allow_fast_poll: bool = False
    max_age: Optional[float] = None

    def __post_init__(self) -> None:
        check_host(self.host)
        check_int("port", self.port, 1, 65535)
        check_int("slot", self.slot, 0, 255)
        _timing(self, "enip")

    @property
    def source_id(self) -> str:
        return f"enip://{url_host(self.host)}:{self.port}/{self.slot}"

    @property
    def target_key(self) -> tuple:
        return ("enip", host_key(self.host), self.port, self.slot)


@dataclass(frozen=True)
class S7Settings:
    """Siemens S7 target. ``host`` is an IP address (libsnap7 does not resolve host names).
    ``connection_type`` is ``basic`` (default) or ``op``."""

    host: str
    port: int = 102
    rack: int = 0
    slot: int = 1
    connection_type: str = "basic"
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_READ_TIMEOUT
    poll_interval: float = DEFAULT_POLL_INTERVAL
    allow_fast_poll: bool = False
    max_age: Optional[float] = None

    def __post_init__(self) -> None:
        check_host(self.host)
        if _parse_ip(self.host) is None:
            # libsnap7 takes IP addresses only; it does not resolve host names.
            raise ConfigError("S7 host must be an IP address (libsnap7 does not resolve host names)")
        check_int("port", self.port, 1, 65535)
        check_int("rack", self.rack, 0, 7)
        check_int("slot", self.slot, 0, 31)
        if self.connection_type not in ("basic", "op"):
            raise ConfigError("connection_type must be 'basic' or 'op'")
        _timing(self, "s7")

    @property
    def source_id(self) -> str:
        return f"s7://{url_host(self.host)}:{self.port}/{self.rack}/{self.slot}"

    @property
    def target_key(self) -> tuple:
        return ("s7", host_key(self.host), self.port, self.rack, self.slot)


@dataclass(frozen=True)
class OpcUaSettings:
    """OPC UA target.

    Security is on by default (policy ``Aes128_Sha256_RsaOaep``, mode ``SignAndEncrypt``).
    The caller supplies the server certificate to trust, the client certificate, the
    client private key and the application URI that matches the client certificate.
    Policy ``None`` and mode ``None`` go together and need ``allow_insecure=True``.
    A username and password need mode ``SignAndEncrypt``.
    """

    host: str
    port: int = 4840
    endpoint_path: str = ""
    security_policy: str = "Aes128_Sha256_RsaOaep"
    security_mode: str = "SignAndEncrypt"
    server_certificate: Optional[str] = None
    client_certificate: Optional[str] = None
    client_key: Optional[str] = field(default=None, repr=False)
    application_uri: Optional[str] = None
    username: SecretLike = field(default=None, repr=False)
    password: SecretLike = field(default=None, repr=False)
    allow_insecure: bool = False
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_READ_TIMEOUT
    poll_interval: float = DEFAULT_SESSION_POLL_INTERVAL
    allow_fast_poll: bool = False
    max_age: Optional[float] = None

    def __post_init__(self) -> None:
        check_host(self.host)
        check_int("port", self.port, 1, 65535)
        check_bool("allow_insecure", self.allow_insecure)
        if not isinstance(self.endpoint_path, str) or not _PATH_RE.match(self.endpoint_path):
            raise ConfigError("endpoint_path must be a plain path (no scheme, user info or spaces)")
        if self.security_policy in OPCUA_REJECTED_POLICIES:
            raise ConfigError("security_policy is deprecated and not accepted")
        insecure_policy = self.security_policy == "None"
        insecure_mode = self.security_mode == "None"
        if not insecure_policy and self.security_policy not in OPCUA_POLICIES:
            raise ConfigError("security_policy is not one of the accepted policies")
        if not insecure_mode and self.security_mode not in OPCUA_MODES:
            raise ConfigError("security_mode is not one of the accepted modes")
        if insecure_policy != insecure_mode:
            raise ConfigError("security_policy None and security_mode None must be used together")
        for name in ("server_certificate", "client_certificate", "client_key"):
            _set(self, name, _optional_path(name, getattr(self, name)))
        if self.application_uri is not None and (
            not isinstance(self.application_uri, str) or not self.application_uri.strip()
        ):
            raise ConfigError("application_uri must be a non-empty string or None")
        _credentials(self)
        if self.username is not None and self.security_mode != "SignAndEncrypt":
            raise ConfigError("a username and password need security_mode SignAndEncrypt")
        if insecure_policy:
            if not self.allow_insecure:
                raise ConfigError("security_policy None requires allow_insecure=True")
            log.warning("insecure OPC UA session allowed: no message security")
        else:
            missing = [
                name
                for name in ("server_certificate", "client_certificate", "client_key", "application_uri")
                if getattr(self, name) is None
            ]
            if missing:
                raise ConfigError(
                    "a secured OPC UA session needs server_certificate, client_certificate, "
                    "client_key and application_uri"
                )
            check_private_key_file(self.client_key)
            if self.security_mode == "Sign":
                log.warning("OPC UA mode Sign: messages are signed but values are not encrypted")
        _timing(self, "opcua")

    @property
    def secured(self) -> bool:
        return self.security_policy != "None"

    @property
    def endpoint_url(self) -> str:
        path = self.endpoint_path
        if path and not path.startswith("/"):
            path = "/" + path
        return f"opc.tcp://{url_host(self.host)}:{self.port}{path}"

    @property
    def source_id(self) -> str:
        return self.endpoint_url

    @property
    def target_key(self) -> tuple:
        return ("opcua", host_key(self.host), self.port, canonical_endpoint_path(self.endpoint_path))


RWS_VERSIONS = ("1.0", "2.0")


@dataclass(frozen=True)
class RwsSettings:
    """Robot Web Services target.

    ``rws_version`` is required: ``"1.0"`` for IRC5 controllers (RobotWare 6) or ``"2.0"``
    for OmniCore controllers (RobotWare 7). There is no auto-detection.

    - 1.0: plain http on port 80 by default, which needs ``allow_insecure=True``; https is
      optional. Digest authentication by default; Basic only over https.
    - 2.0: https only, port 443 by default, Basic authentication (Digest is refused).

    HTTPS certificate checks are always on; there is no option to turn them off. A
    controller's own certificate is trusted only through ``ca_bundle``. IPv6 hosts are
    refused (RWS does not accept IPv6 addresses).
    """

    host: str
    rws_version: str
    port: Optional[int] = None
    use_https: Optional[bool] = None
    ca_bundle: Optional[str] = None
    auth_scheme: Optional[str] = None
    username: SecretLike = field(default=None, repr=False)
    password: SecretLike = field(default=None, repr=False)
    allow_insecure: bool = False
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_READ_TIMEOUT
    poll_interval: float = DEFAULT_POLL_INTERVAL
    allow_fast_poll: bool = False
    max_age: Optional[float] = None

    def __post_init__(self) -> None:
        check_host(self.host)
        if ":" in self.host:
            raise ConfigError("RWS does not accept IPv6 addresses; use an IPv4 address or a host name")
        if self.rws_version not in RWS_VERSIONS:
            raise ConfigError("rws_version must be '1.0' (IRC5) or '2.0' (OmniCore)")
        v1 = self.rws_version == "1.0"
        if self.use_https is None:
            _set(self, "use_https", not v1)
        check_bool("use_https", self.use_https)
        check_bool("allow_insecure", self.allow_insecure)
        if not v1 and not self.use_https:
            raise ConfigError("RWS 2.0 is https only")
        if self.port is None:
            _set(self, "port", 443 if self.use_https else 80)
        check_int("port", self.port, 1, 65535)
        _set(self, "ca_bundle", _optional_path("ca_bundle", self.ca_bundle))
        if self.auth_scheme is None:
            _set(self, "auth_scheme", "digest" if v1 else "basic")
        if self.auth_scheme not in ("digest", "basic"):
            raise ConfigError("auth_scheme must be 'digest' or 'basic'")
        if not v1 and self.auth_scheme != "basic":
            raise ConfigError("RWS 2.0 uses basic authentication over https; digest is refused")
        if not self.use_https:
            if not self.allow_insecure:
                raise ConfigError("plain http requires allow_insecure=True (rws_version 1.0 uses http by default)")
            if self.ca_bundle is not None:
                raise ConfigError("ca_bundle applies to https only")
            if self.auth_scheme == "basic":
                raise ConfigError("basic authentication is refused over plain http")
            log.warning("insecure RWS session allowed: plain http")
        _credentials(self)
        _timing(self, "rws")

    @property
    def base_url(self) -> str:
        scheme = "https" if self.use_https else "http"
        return f"{scheme}://{url_host(self.host)}:{self.port}"

    @property
    def source_id(self) -> str:
        """``rws10+http://host:port`` or ``rws20+https://host:port``: version, scheme, host, port."""
        version = self.rws_version.replace(".", "")
        scheme = "https" if self.use_https else "http"
        return f"rws{version}+{scheme}://{url_host(self.host)}:{self.port}"

    @property
    def target_key(self) -> tuple:
        return ("rws", host_key(self.host), self.port, self.use_https)


__all__ = ["ModbusSettings", "EnipSettings", "S7Settings", "OpcUaSettings", "RwsSettings"]
