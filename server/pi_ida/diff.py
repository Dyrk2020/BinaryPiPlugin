"""Backwards-compatible facade delegating to :mod:`pi_ida.analysis.binary_diff`."""
from __future__ import annotations

from .analysis import binary_diff as _impl
from .analysis.binary_diff import *  # noqa: F401,F403


def __getattr__(name: str):
    return getattr(_impl, name)


if __name__ == "__main__":
    raise SystemExit(_impl.main())
