"""Instruction-level dynamic compare capture via Capstone + native ``ptrace`` tracer.

Closes the compiler-inlining blindspot of ``LD_PRELOAD=cmp.so``: when ``gcc -O2`` or
``clang -O2`` lowers fixed-width ``memcmp`` / ``strncmp`` / integer gates directly into
``cmp``, ``xor + or + test`` (inlined 8/12/16-byte ``memcmp``), or SSE2 ``pcmpeqb``
instructions, :func:`run_with_insn_tracer` plants ``INT3`` breakpoints at those static
``.text`` sites, records runtime operands with exact ``AT_PHDR`` ASLR ``load_bias``
rebasing into ``PI_CMP_LOG``, and feeds :func:`cmp_capture.aggregate_cmp_log` to emit
standard ``pi.cmp/1`` artifacts.
"""
from __future__ import annotations

from collections.abc import Sequence
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import Any

from ..backend import elf_meta
from . import cmp_capture

_GPR_MAP: dict[str, tuple[int, int]] = {
    "rax": (0, 0), "eax": (0, 0), "ax": (0, 0), "al": (0, 0), "ah": (0, 8),
    "rbx": (1, 0), "ebx": (1, 0), "bx": (1, 0), "bl": (1, 0), "bh": (1, 8),
    "rcx": (2, 0), "ecx": (2, 0), "cx": (2, 0), "cl": (2, 0), "ch": (2, 8),
    "rdx": (3, 0), "edx": (3, 0), "dx": (3, 0), "dl": (3, 0), "dh": (3, 8),
    "rsi": (4, 0), "esi": (4, 0), "si": (4, 0), "sil": (4, 0),
    "rdi": (5, 0), "edi": (5, 0), "di": (5, 0), "dil": (5, 0),
    "rbp": (6, 0), "ebp": (6, 0), "bp": (6, 0), "bpl": (6, 0),
    "rsp": (7, 0), "esp": (7, 0), "sp": (7, 0), "spl": (7, 0),
    "r8": (8, 0), "r8d": (8, 0), "r8w": (8, 0), "r8b": (8, 0),
    "r9": (9, 0), "r9d": (9, 0), "r9w": (9, 0), "r9b": (9, 0),
    "r10": (10, 0), "r10d": (10, 0), "r10w": (10, 0), "r10b": (10, 0),
    "r11": (11, 0), "r11d": (11, 0), "r11w": (11, 0), "r11b": (11, 0),
    "r12": (12, 0), "r12d": (12, 0), "r12w": (12, 0), "r12b": (12, 0),
    "r13": (13, 0), "r13d": (13, 0), "r13w": (13, 0), "r13b": (13, 0),
    "r14": (14, 0), "r14d": (14, 0), "r14w": (14, 0), "r14b": (14, 0),
    "r15": (15, 0), "r15d": (15, 0), "r15w": (15, 0), "r15b": (15, 0),
}


def tracer_binary_path() -> Path:
    """Default location of compiled ``native/insn_cmp_tracer``."""
    override = os.environ.get("PI_INSN_TRACER")
    if override:
        return Path(override).expanduser().resolve()
    return Path(__file__).resolve().parents[3] / "native" / "insn_cmp_tracer"


def _elf_phoff_and_min_vaddr(binary_path: Path) -> tuple[int, int]:
    with binary_path.open("rb") as fh:
        ehdr = fh.read(64)
    if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF":
        raise ValueError(f"{binary_path} is not a valid 64-bit ELF")
    (e_phoff,) = struct.unpack_from("<Q", ehdr, 0x20)
    loads = elf_meta.pt_load_segments(binary_path)
    min_vaddr = min((seg["vaddr"] for seg in loads), default=0)
    return int(e_phoff), int(min_vaddr)


def _encode_operand(insn: Any, op: Any, width: int, x86_mod: Any) -> str | None:
    if op.type == x86_mod.X86_OP_REG:
        rname = insn.reg_name(op.reg).lower()
        if rname.startswith("xmm") and rname[3:].isdigit():
            xid = int(rname[3:])
            if 0 <= xid < 16:
                return f"X:{xid}:{width}"
        hit = _GPR_MAP.get(rname)
        if hit is None:
            return None
        return f"R:{hit[0]}:{hit[1]}:{width}"

    if op.type == x86_mod.X86_OP_IMM:
        mask = (1 << (width * 8)) - 1
        imm_hex = (int(op.imm) & mask).to_bytes(width, "little").hex()
        return f"I:{imm_hex}:{width}"

    if op.type == x86_mod.X86_OP_MEM:
        mem = op.mem
        if mem.segment != 0:
            # Skip fs:/gs: stack-canary comparisons (__stack_chk_fail noise)
            return None
        base_id = -1
        if mem.base != 0:
            bname = insn.reg_name(mem.base).lower()
            if bname == "rip":
                base_id = -2
            elif bname in _GPR_MAP:
                base_id = _GPR_MAP[bname][0]
            else:
                return None
        idx_id = -1
        if mem.index != 0:
            iname = insn.reg_name(mem.index).lower()
            if iname in _GPR_MAP:
                idx_id = _GPR_MAP[iname][0]
            else:
                return None
        scale = int(mem.scale) if idx_id >= 0 else 1
        disp = int(mem.disp)
        return f"M:{base_id}:{idx_id}:{scale}:{disp}:{width}"

    return None


def extract_cmp_sites(binary: str | os.PathLike[str], max_sites: int = 1500) -> tuple[list[str], dict[str, int]]:
    """Statically scan ``.text`` with Capstone to produce ``insn_cmp_tracer`` site specs."""
    import capstone

    bpath = Path(binary).resolve()
    e_phoff, min_vaddr = _elf_phoff_and_min_vaddr(bpath)
    sections = elf_meta.read_sections(bpath)
    if ".text" not in sections:
        return [f"HDR {e_phoff:x}"], {"min_vaddr": min_vaddr, "sites": 0}

    text_addr, text_off, text_size = sections[".text"]
    with bpath.open("rb") as fh:
        fh.seek(text_off)
        blob = fh.read(text_size)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    x86 = capstone.x86

    insns = list(md.disasm(blob, text_addr))
    lines: list[str] = [f"HDR {e_phoff:x}"]
    branch_Follow = frozenset({"or", "test", "je", "jne", "jz", "jnz", "sete", "setne", "cmove", "cmovne"})

    for idx, insn in enumerate(insns):
        if len(lines) - 1 >= max_sites:
            break
        mnem = insn.mnemonic.lower()
        ops = insn.operands

        label: str | None = None
        width = 0
        op_a: Any = None
        op_b: Any = None

        if mnem == "cmp" and len(ops) == 2:
            width = int(ops[0].size or ops[1].size or 0)
            if width not in (1, 2, 4, 8):
                continue
            # Skip stack-pointer bounds checks
            if ops[0].type == x86.X86_OP_REG and insn.reg_name(ops[0].reg).lower() in ("rsp", "esp"):
                continue
            label = "insn_cmp"
            op_a, op_b = ops[0], ops[1]

        elif mnem in ("xor", "sub") and len(ops) == 2:
            width = int(ops[0].size or ops[1].size or 0)
            if width not in (2, 4, 8):
                continue
            # Exclude register self-zeroing (xor eax, eax / sub rax, rax)
            if ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg:
                continue
            if ops[0].type == x86.X86_OP_REG and insn.reg_name(ops[0].reg).lower() in ("rsp", "esp", "rbp", "ebp"):
                continue
            # Require at least one memory operand or two distinct value registers followed shortly by or/test/jcc
            lookahead = [insns[j].mnemonic.lower() for j in range(idx + 1, min(idx + 6, len(insns)))]
            if not any(m in branch_Follow for m in lookahead):
                continue
            label = f"insn_{mnem}"
            op_a, op_b = ops[0], ops[1]

        elif mnem in ("pcmpeqb", "vpcmpeqb") and len(ops) in (2, 3):
            width = 16
            label = "insn_sse_cmp"
            op_a, op_b = (ops[0], ops[1]) if len(ops) == 2 else (ops[1], ops[2])

        if label is None or op_a is None or op_b is None:
            continue

        s0 = _encode_operand(insn, op_a, width, x86)
        s1 = _encode_operand(insn, op_b, width, x86)
        if s0 is None or s1 is None:
            continue
        lines.append(f"{insn.address:x} {insn.size} {width} {label} {s0} {s1}")

    return lines, {"min_vaddr": min_vaddr, "sites": len(lines) - 1}


def run_with_insn_tracer(
    binary: str | os.PathLike[str],
    args: Sequence[str] = (),
    *,
    stdin_bytes: bytes = b"",
    log_path: str | os.PathLike[str],
    append: bool = False,
    also_preload_libc: bool = True,
    max_hits_per_site: int = 16,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[bytes]:
    """Execute ``binary`` under native ``ptrace`` instruction tracer (+ optional ``cmp.so``)."""
    tracer = tracer_binary_path()
    if not tracer.is_file():
        raise FileNotFoundError(f"native instruction tracer not found at {tracer} (run 'make build-native')")

    bpath = Path(binary).resolve()
    log_p = Path(log_path).resolve()
    log_p.parent.mkdir(parents=True, exist_ok=True)
    if not append:
        log_p.unlink(missing_ok=True)

    site_lines, meta = extract_cmp_sites(bpath)
    fd, sites_tmp = tempfile.mkstemp(prefix="tl-sites-", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(site_lines) + "\n")

        env = dict(os.environ)
        env["PI_CMP_LOG"] = str(log_p)
        env["PI_INSN_MAX_HITS"] = str(int(max_hits_per_site))
        if also_preload_libc:
            so = cmp_capture.interposer_path()
            if so.is_file():
                existing = env.get("LD_PRELOAD", "").strip()
                env["PI_CHILD_PRELOAD"] = f"{so}:{existing}" if existing else str(so)
                env.pop("LD_PRELOAD", None)

        cmd = [
            str(tracer),
            sites_tmp,
            str(log_p),
            f"{meta['min_vaddr']:x}",
            "--",
            str(bpath),
            *map(str, args),
        ]
        return subprocess.run(
            cmd,
            input=stdin_bytes,
            env=env,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    finally:
        if os.path.exists(sites_tmp):
            os.unlink(sites_tmp)
