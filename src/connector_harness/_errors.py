"""Public exception types. Vendor exceptions never reach the caller."""

from __future__ import annotations


class HarnessError(Exception):
    """Base class for every exception this package raises."""


class ConfigError(HarnessError, ValueError):
    """The settings or the address list are not valid.

    The message comes from a fixed vocabulary and never echoes the rejected value.
    """


class DependencyMissingError(ConfigError):
    """The optional extra for this connector is not installed."""


__all__ = ["HarnessError", "ConfigError", "DependencyMissingError"]
