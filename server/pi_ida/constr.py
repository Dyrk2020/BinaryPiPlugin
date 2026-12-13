"""Backwards-compatible facade delegating to :mod:`pi_ida.analysis.symbolic`."""
from __future__ import annotations

from .analysis import symbolic as _impl
from .analysis.symbolic import *  # noqa: F401,F403


def __getattr__(name: str):
    return getattr(_impl, name)


if __name__ == "__main__":
    raise SystemExit(_impl.main())
