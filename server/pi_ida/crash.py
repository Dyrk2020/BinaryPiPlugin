"""Backwards-compatible facade delegating to :mod:`pi_ida.analysis.crash_triage`."""
from __future__ import annotations

from .analysis import crash_triage as _impl
from .analysis.crash_triage import *  # noqa: F401,F403


def __getattr__(name: str):
    return getattr(_impl, name)


if __name__ == "__main__":
    raise SystemExit(_impl.main())
