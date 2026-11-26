"""Import built-in rules so the CLI and library register them alike."""

from . import windows_rules

__all__ = ["windows_rules"]
