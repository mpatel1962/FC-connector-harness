"""Per-target lock, poll floor, bounded workers and the shared read skeleton."""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Any, Callable, Iterator, Optional, Sequence, TypeVar

from ._errors import ConfigError

MAX_ADDRESSES = 1000
MAX_ADDRESS_LENGTH = 256

P = TypeVar("P")

_registry_lock = threading.Lock()
_locks: dict[tuple, threading.Lock] = {}
_last_start: dict[tuple, float] = {}


def _lock_for(key: tuple) -> threading.Lock:
    with _registry_lock:
        lock = _locks.get(key)
        if lock is None:
            lock = threading.Lock()
            _locks[key] = lock
        return lock


@contextmanager
def target_session(key: tuple, poll_interval: float) -> Iterator[None]:
    """Hold the one lock for this target and enforce the poll floor.

    The floor is the minimum time between the starts of two reads on the same target in
    this process. The start is stamped before any I/O, including a connect that fails, so
    quick retries cannot go below the floor. The key is canonical (see the settings
    ``target_key``), so one target has one lock and one floor. A host name and an IP
    address of one device are separate targets.
    """
    lock = _lock_for(key)
    with lock:
        with _registry_lock:
            last = _last_start.get(key)
        if last is not None:
            wait = poll_interval - (time.monotonic() - last)
            if wait > 0:
                time.sleep(wait)
        with _registry_lock:
            _last_start[key] = time.monotonic()
        yield


def run_bounded(work: Callable[[], Any], budget: float, abort: Callable[[], None]) -> tuple:
    """Run ``work()`` in a worker thread with a time budget.

    Returns ``(in_time, box)`` where ``box`` holds ``"result"`` or ``"error"`` (the
    exception object, for the caller to map; never re-raised). When the budget expires,
    ``abort()`` is called (it must unblock the worker, for example by closing its socket)
    and the worker is joined until its own cleanup has run, so it never outlives the call
    or the target lock. The worker is not a daemon thread. The join after the budget has no
    upper bound on purpose: ``abort()`` is repeated every second, and if it cannot unblock
    the worker the call waits rather than leave a thread behind.
    """
    box: dict = {}

    def runner() -> None:
        try:
            box["result"] = work()
        except BaseException as exc:  # noqa: BLE001 - handed to the caller as data
            box["error"] = exc

    thread = threading.Thread(target=runner, name="connector-harness-read", daemon=False)
    thread.start()
    thread.join(budget)
    in_time = not thread.is_alive()
    if not in_time:
        _quietly(abort)
        while thread.is_alive():
            thread.join(1.0)
            if thread.is_alive():
                _quietly(abort)
    return in_time, box


def _quietly(action: Callable[[], None]) -> None:
    try:
        action()
    except Exception:  # noqa: BLE001 - abort is best effort; the join still follows
        pass


def check_addresses(addresses: object) -> list:
    """Validate the address list shape. The strings themselves are parsed per connector."""
    if isinstance(addresses, (str, bytes)) or not isinstance(addresses, Sequence):
        raise ConfigError("addresses must be a list or tuple of strings")
    if not 1 <= len(addresses) <= MAX_ADDRESSES:
        raise ConfigError("addresses must hold from 1 to 1000 entries")
    for item in addresses:
        if not isinstance(item, str):
            raise ConfigError("every address must be a string")
    return list(addresses)


def parse_all(addresses: list, parse: Callable[[str], Optional[P]]) -> list:
    """Return ``[(address, parsed_or_None), ...]`` in input order.

    An address longer than 256 characters is not parsed (it becomes ``unsupported``).
    """
    out = []
    for address in addresses:
        parsed = None
        if len(address) <= MAX_ADDRESS_LENGTH:
            try:
                parsed = parse(address)
            except Exception:  # noqa: BLE001 - a parser bug makes the address unsupported
                parsed = None
        out.append((address, parsed))
    return out


__all__ = ["target_session", "run_bounded", "check_addresses", "parse_all", "MAX_ADDRESSES", "MAX_ADDRESS_LENGTH"]
