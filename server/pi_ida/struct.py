"""Backwards-compatible facade delegating to :mod:`pi_ida.analysis.struct_recovery`."""
from __future__ import annotations

from .analysis import struct_recovery as _impl
from .analysis.struct_recovery import *  # noqa: F401,F403


def __getattr__(name: str):
    return getattr(_impl, name)


if __name__ == "__main__":
    raise SystemExit(_impl.main())
