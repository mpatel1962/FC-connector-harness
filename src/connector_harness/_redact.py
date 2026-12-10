"""Secret handling and redaction for logs, errors and repr output."""

from __future__ import annotations

import base64
import json
import logging
import re
import threading
from urllib.parse import quote, quote_plus

_MASK = "***"
_SUBSTRING_MIN = 8

_lock = threading.Lock()
_secrets: set[str] = set()

# Logger name prefixes whose records are redacted. The hook sits on logging.Logger.handle,
# so it also covers loggers that a library creates later (for example inside a connect).
_LOGGER_PREFIXES = ("connector_harness", "httpx", "httpcore", "asyncua", "pycomm3", "snap7")

_URL_USERINFO = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)[^/@\s]+@")
_AUTH_HEADER = re.compile(r"(?i)(authorization['\"]?\s*[:=,]\s*['\"]?)(basic|digest|bearer)\s+[^\r\n'\"]+")
# Cookie and Set-Cookie values in every form a library prints: "Cookie: v", "'Set-Cookie': 'v'"
# and httpcore's bytes tuples "(b'Set-Cookie', b'v')".
_COOKIE_HEADER = re.compile(r"(?i)((?:set-)?cookie['\"]?\s*[:=,]\s*b?['\"]?)[^\r\n'\"]+")
# ABB RWS session cookies by name, wherever they appear.
_COOKIE_NAMES = re.compile(r"(?i)((?:-http-session-|http-session|ABBCX)\s*=\s*)[^;,\s'\"\\]+")


class Secret:
    """A credential value that never prints itself.

    ``repr()`` and ``str()`` return ``***``. Use ``reveal()`` only at the point where the
    value is handed to a protocol library.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if isinstance(value, Secret):
            value = value.reveal()
        if not isinstance(value, str):
            raise TypeError("secret must be a string")
        object.__setattr__(self, "_value", value)
        register(value)

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return _MASK

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return _MASK

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Secret):
            return self._value == other._value
        return NotImplemented

    def __hash__(self) -> int:
        return hash(("Secret", self._value))

    def __bool__(self) -> bool:
        return bool(self._value)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Secret is immutable")

    def __reduce__(self):  # pragma: no cover - pickling is refused on purpose
        raise TypeError("Secret cannot be pickled")


def _escaped_forms(value: str) -> set:
    """The forms a secret takes when a library prints it inside a repr, bytes repr or JSON."""
    forms = {value, quote(value, safe=""), quote_plus(value)}
    producers = (
        lambda v: repr(v)[1:-1],
        lambda v: repr(v.encode("utf-8"))[2:-1],
        lambda v: v.encode("unicode_escape").decode("ascii"),
        lambda v: json.dumps(v)[1:-1],
        lambda v: json.dumps(v, ensure_ascii=False)[1:-1],
    )
    for produce in producers:
        try:
            forms.add(produce(value))
        except Exception:  # noqa: BLE001 - a form that cannot be built is simply not added
            pass
    return {form for form in forms if form}


def register(value: str) -> None:
    """Remember a secret and its encoded and escaped forms so redaction removes them.

    Forms: the value itself, URL-quoted, ``repr(v)[1:-1]``, ``repr(v.encode())[2:-1]``,
    ``unicode_escape`` and ``json.dumps(v)[1:-1]`` (ASCII and non-ASCII). Each form of 8 or
    more characters is masked wherever it appears; a shorter form only as a whole token.
    """
    if not value:
        return
    forms = _escaped_forms(value)
    with _lock:
        _secrets.update(forms)


def register_pair(username: str, password: str) -> None:
    """Remember the HTTP Basic token for a username/password pair."""
    register(username)
    register(password)
    if username or password:
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        register(token)


def redact(text: object) -> str:
    """Return ``text`` with every registered secret, URL userinfo, auth header and cookie removed.

    A secret of 8 or more characters is removed wherever it appears. A shorter secret is
    removed where it stands as a whole token (not inside a longer word), so that a short
    password does not mask ordinary words in every message.
    """
    try:
        out = text if isinstance(text, str) else str(text)
    except Exception:  # noqa: BLE001 - an object whose str() fails is not printed
        out = "<unprintable>"
    with _lock:
        secrets = sorted(_secrets, key=len, reverse=True)
    for secret in secrets:
        if secret not in out:
            continue
        if len(secret) >= _SUBSTRING_MIN:
            out = out.replace(secret, _MASK)
        else:
            out = re.sub(r"(?<![A-Za-z0-9])" + re.escape(secret) + r"(?![A-Za-z0-9])", _MASK, out)
    out = _URL_USERINFO.sub(lambda m: m.group(1) + _MASK + "@", out)
    out = _AUTH_HEADER.sub(lambda m: m.group(1) + m.group(2) + " " + _MASK, out)
    out = _COOKIE_NAMES.sub(lambda m: m.group(1) + _MASK, out)
    out = _COOKIE_HEADER.sub(lambda m: m.group(1) + _MASK, out)
    return out


def _covered(name: object) -> bool:
    return isinstance(name, str) and name.split(".", 1)[0] in _LOGGER_PREFIXES


def scrub_record(record: logging.LogRecord) -> None:
    """Rewrite a log record in place: message, arguments, traceback and stack are redacted."""
    try:
        message = record.getMessage()
    except Exception:  # noqa: BLE001 - a bad format string must not leak args
        message = str(record.msg)
    record.msg = redact(message)
    record.args = None
    if record.exc_info:
        # Never keep a live exception object on the record: format it once, redacted.
        try:
            formatted = logging.Formatter().formatException(record.exc_info)
        except Exception:  # noqa: BLE001
            formatted = "<traceback not available>"
        record.exc_info = None
        record.exc_text = redact(formatted)
    elif record.exc_text:
        record.exc_text = redact(record.exc_text)
    if record.stack_info:
        record.stack_info = redact(record.stack_info)


class RedactingFilter(logging.Filter):
    """Logger filter form of the same redaction (kept for callers that attach it themselves)."""

    def filter(self, record: logging.LogRecord) -> bool:
        scrub_record(record)
        return True


_HOOK_MARK = "_connector_harness_redacts"


def install_log_redaction() -> None:
    """Hook redaction into ``logging.Logger.handle`` for the covered logger families.

    Every record from a logger whose name starts with a covered prefix is redacted before
    any filter or handler sees it, whenever that logger was created. The call is idempotent;
    importing the package installs it. A later replacement of ``Logger.handle`` that does not
    chain to the previous one would remove it; installing again restores it.
    """
    with _lock:
        current = logging.Logger.handle
        if getattr(current, _HOOK_MARK, False):
            return

        def handle(self, record, _previous=current):
            if _covered(getattr(record, "name", None)):
                scrub_record(record)
            return _previous(self, record)

        setattr(handle, _HOOK_MARK, True)
        logging.Logger.handle = handle


__all__ = ["Secret", "redact", "register", "register_pair", "install_log_redaction", "RedactingFilter", "scrub_record"]
