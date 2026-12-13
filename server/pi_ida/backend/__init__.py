"""Backend layer: pure-Python ELF metadata and headless IDA 9.4 session manager."""
from . import elf_meta, session_mgr

__all__ = ["elf_meta", "session_mgr"]
