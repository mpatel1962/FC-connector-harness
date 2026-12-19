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

# Start once per scheme token, including malformed prefixes, rather than retrying
# every suffix of a long token when the authority has no userinfo.
_URL_USERINFO = re.compile(r"(?<![A-Za-z0-9+.\-])([A-Za-z0-9+.\-]+://)[^/@\s]+@")
_AUTH_HEADER = re.compile(r"(?i)(authorization['\"]?\s*[:=,]\s*['\"]?)(basic|digest|bearer)(\s+)[^\r\n'\"]+")
# Cookie and Set-Cookie values in every form a library prints: "Cookie: v", "'Set-Cookie': 'v'"
# and httpcore's bytes tuples "(b'Set-Cookie', b'v')". Group 1 is the quote that closes a quoted
# name, group 2 the bytes prefix of a quoted value. Whitespace of every kind, a line break too,
# can stand around the separator.
_COOKIE_HEADER = re.compile(r"(?i)(?:set-)?cookie(\\*['\"])?\s*[:=,]\s*(b(?=\\*['\"]))?")
# ABB RWS session cookies by name, wherever they appear. Group 1 is the bytes prefix.
_COOKIE_NAMES = re.compile(r"(?i)(?:-http-session-|http-session|ABBCX)\s*=\s*(b(?=\\*['\"]))?")
# Only CR and LF end a line (not VT, FF, NEL or the Unicode separators).
_LINE_END = re.compile(r"[\r\n]")


def _line_end(text: str, start: int) -> int:
    match = _LINE_END.search(text, start)
    return len(text) if match is None else match.start()


def _quoted(text: str, start: int):
    """A quoted value at ``start``: ``(inner start, inner end, end of the scan)``.

    None when the value does not open with a quote. A quote closes only at the opening
    quote's backslash depth and on the same line; with no closing quote the inner end is
    None and the scan ends at the end of the line. Each character is scanned once,
    including long runs of backslashes.
    """
    size = len(text)
    cursor = start
    while cursor < size and text[cursor] == "\\":
        cursor += 1
    if cursor == size or text[cursor] not in "\"'":
        return None
    depth, quote = cursor - start, text[cursor]
    cursor += 1
    inner = cursor
    slashes = 0
    while cursor < size:
        char = text[cursor]
        if char == "\r" or char == "\n":
            break
        if char == quote and slashes == depth:
            return inner, cursor - depth, cursor + 1
        slashes = slashes + 1 if char == "\\" else 0
        cursor += 1
    return inner, None, cursor


def _cookie_spans(text: str) -> list:
    """``(start, end)`` of every cookie value in ``text``.

    A header whose name is in quotes and whose value opens with a quote ends at the closing
    quote of the value. Every other header ends at the end of the line on which its value
    starts. A session cookie name masks its quoted value, the rest of the line when the
    quote does not close, or an unquoted value up to ``;``, ``,``, a space, a tab or the
    line end. The quotes of a quoted value (and a bytes prefix) stay outside the span, so a
    second pass finds the same value.
    """
    spans = []
    closed = []  # header values with both quotes, in text order
    cursor = 0
    masked_to = -1  # end of the last line that is masked to its end
    while True:
        match = _COOKIE_HEADER.search(text, cursor)
        if match is None:
            break
        cursor = match.end()
        if cursor <= masked_to:
            continue  # the value starts on a line that is already masked to its end
        token = match.group(1)
        named = bool(token) and match.start() >= len(token) and text.startswith(token, match.start() - len(token))
        found = _quoted(text, cursor) if named else None
        if found is not None and found[1] is not None:
            closed.append((found[0], found[1]))
            cursor = found[2]
        else:
            # The search goes on inside the masked line: a later header name on it can have
            # its separator and value on the next line.
            if found is None:
                masked_to = _line_end(text, cursor)
                spans.append((cursor - len(match.group(2) or ""), masked_to))
            else:
                masked_to = found[2]
                spans.append((found[0], masked_to))
    cursor = index = 0
    masked_to = -1
    while True:
        match = _COOKIE_NAMES.search(text, cursor)
        if match is None:
            break
        while index < len(closed) and closed[index][1] <= match.start():
            index += 1
        if index < len(closed) and closed[index][0] <= match.start():
            cursor = closed[index][1]  # inside a closed header value: masked with it
            continue
        cursor = match.end()
        if cursor <= masked_to:
            continue
        found = _quoted(text, cursor)
        if found is None:
            while cursor < len(text) and text[cursor] not in ";, \t\r\n":
                cursor += 1
            spans.append((match.end(), cursor))
        elif found[1] is None:
            masked_to = found[2]
            spans.append((found[0], masked_to))
        else:
            cursor = found[2]
            spans.append((found[0], found[1]))
    return spans + closed


def _is_edge(text: str, covered: bytearray, index: int) -> bool:
    """True when ``index`` is outside the text, already masked, or not an ASCII letter or digit."""
    if index < 0 or index >= len(text) or covered[index]:
        return True
    char = text[index]
    return not (char.isascii() and char.isalnum())


def _secret_spans(text: str, spans: list) -> None:
    """Add the span of every registered secret in ``text`` to ``spans``.

    A secret of 8 or more characters is found wherever it appears, overlapping matches
    included. A shorter secret is found where it stands as a whole token; a masked span
    next to it counts as a token boundary, longer secrets first.
    """
    with _lock:
        secrets = sorted(_secrets, key=len, reverse=True)
    covered = None
    for secret in secrets:
        at = text.find(secret)
        if at < 0:
            continue
        anywhere = len(secret) >= _SUBSTRING_MIN
        if not anywhere and covered is None:
            covered = bytearray(len(text))
            for start, end in spans:
                covered[start:end] = b"\x01" * (end - start)
        while at >= 0:
            stop = at + len(secret)
            if anywhere or (_is_edge(text, covered, at - 1) and _is_edge(text, covered, stop)):
                spans.append((at, stop))
                if covered is not None:
                    covered[at:stop] = b"\x01" * (stop - at)
            at = text.find(secret, at + 1)


def _mask_spans(text: str, spans: list) -> str:
    """``text`` with the union of ``spans`` masked: one mask for each run of joined spans."""
    pieces = []
    cursor = 0
    for start, end in sorted(spans):
        if end <= start:
            continue
        if not pieces or start > cursor:
            pieces.append(text[cursor:start])
            pieces.append(_MASK)
        if end > cursor:
            cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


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
    # Cookie values and registered secrets are both found on the text as given, and their
    # union is masked: a secret cannot hide a cookie name, and a cookie mask cannot cut a
    # secret in two. URL user info and authorization tokens are found on the same text, so
    # a cookie mask cannot remove the header name or the "@" that marks them.
    spans = _cookie_spans(out)
    if "://" in out and "@" in out:
        for match in _URL_USERINFO.finditer(out):
            spans.append((match.end(1), match.end() - 1))
    for match in _AUTH_HEADER.finditer(out):
        spans.append((match.end(3), match.end()))
    _secret_spans(out, spans)
    out = _mask_spans(out, spans)
    # The same two rules run once more on the result, as before: a masked secret that held
    # "/", "@" or a space can complete a URL that the first search did not match.
    if "://" in out and "@" in out:
        out = _URL_USERINFO.sub(lambda m: m.group(1) + _MASK + "@", out)
    out = _AUTH_HEADER.sub(lambda m: m.group(1) + m.group(2) + " " + _MASK, out)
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
