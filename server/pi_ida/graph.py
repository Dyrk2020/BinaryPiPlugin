"""Backwards-compatible facade delegating to :mod:`pi_ida.analysis.callgraph`."""
from __future__ import annotations

from .analysis import callgraph as _impl
from .analysis.callgraph import *  # noqa: F401,F403


def __getattr__(name: str):
    return getattr(_impl, name)
