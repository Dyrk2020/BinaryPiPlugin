"""Backwards-compatible facade delegating to :mod:`pi_ida.analysis.harness_gen`."""
from __future__ import annotations

from .analysis import harness_gen as _impl
from .analysis.harness_gen import *  # noqa: F401,F403


def __getattr__(name: str):
    return getattr(_impl, name)
