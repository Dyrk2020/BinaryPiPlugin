# TraceLedger (`pi-ida` v0.3.0) Architecture & Module Reference

## 1. Three-Layer System Design

TraceLedger (`pi-ida` v0.3.0) separates **deterministic binary observation**, **provenance-bound claim representation**, and **zero-IDA downstream verification** into three cleanly decoupled subpackages under `server/pi_ida/` (also importable as `traceledger`):

```text
server/
├── pi_ida/
│   ├── contracts.py           # Canonical envelope, 15 schema IDs, active prompt-injection quarantine, 64 KiB cap
│   ├── schema_registry.py     # Pure-Python Draft-07 JSON Schema validator (Zero-IDA)
│   ├── cli.py                 # Unified `traceledger` / `pi-ida` CLI (Zero-IDA + headless IDA + batch + mutate)
│   ├── server.py              # FastMCP stdio server exposing 19 provenance-audited tools (incl. `ida_draft_claim`)
│   ├── backend/               # Layer 1: Binary metadata & headless IDA 9.4 lifecycle
│   │   ├── elf_meta.py        # Pure-Python ELF64, PT_LOAD, PLT, and .eh_frame_hdr FDE parser
│   │   └── session_mgr.py     # Content-locked canonical IDB cache, input staging, private copy, save_session()
│   ├── analysis/              # Layer 2: Deterministic static, symbolic & hybrid analyzers
│   │   ├── callgraph.py       # FDE + Itanium C++ vtable/RTTI call graph + <1 ms persistent sidecar index
│   │   ├── batch_ops.py       # `ida_batch` multi-op single-round-trip pipeline (`pi.batch/1`)
│   │   ├── taint.py           # MMAT_GLBOPT3 backward def-use slice + argN origin mapping
│   │   ├── symbolic.py        # Microcode -> Z3 QF_BV constraint lifter & witness solver
│   │   ├── struct_recovery.py # Interprocedural callee-cone struct/ABI layout recovery
│   │   ├── binary_diff.py     # Mutual-best structural matching & normalized SMT-LIB2 diff
│   │   ├── crash_triage.py    # CASR .casrep normalization, ProcMaps rebasing & scrubbing
│   │   ├── harness_gen.py     # Parameter role inference & LLVMFuzzerTestOneInput synthesis
│   │   ├── cmp_capture.py     # Runtime compare aggregation & ASLR load-bias rebasing (`pi.cmp/1`)
│   │   └── insn_cmp_tracer.py # Capstone + native `ptrace` tracer for compiler-inlined `-O2` compares
│   └── ledger/                # Layer 3: Zero-IDA Claim Ledger, Transactional Write-Back & OS Sandbox
│       ├── store.py           # Root-contained persistence, wired staleness & audit-log checks
│       ├── claims.py          # `pi.claim/1` anti-overclaim verifier & post-reset handoff
│       ├── replay.py          # `single_process_retained` vs `fresh_process_per_input` runner
│       ├── transactions.py    # Snapshot-backed speculative/transactional IDB mutations (`pi.mutation/1`)
│       └── sandbox.py         # Linux `bwrap` read-only sandbox & 8-gate security/governance pilot
└── traceledger/               # Clean package alias re-exporting `pi_ida`
```

Native C components in `native/`:
- `native/cmp_interpose.c` → `native/cmp.so`: Thread-safe `LD_PRELOAD` interposer for dynamic `libc` `memcmp`/`str*cmp` with `dl_iterate_phdr` ASLR `load_bias`.
- `native/insn_cmp_tracer.c` → `native/insn_cmp_tracer`: Native Linux `ptrace` + `AT_PHDR` breakpoint tracer capturing register, memory, and 16-byte SSE2 `xmm` operands on compiler-inlined `-O2` comparisons (`cmp`, `xor`/`sub` memcmp idioms, `pcmpeqb`).

Backwards-compatible top-level facades (`pi_ida.{session,graph,micro,constr,struct,diff,crash,harness}`) delegate directly to `backend/` and `analysis/` so existing evaluation scripts and external callers require zero import changes.

---

## 2. Key Architectural Invariants & v0.3 Enhancements

### 2.1 FDE + C++ Virtual Dispatch (`vtable`) Call Graph & `< 1 ms` Sidecar Index (`analysis/callgraph.py`)
- **Itanium C++ ABI `vtable` & RTTI Hierarchy Recovery**: Scans `.data.rel.ro` / `.rodata` for verified Itanium ABI vtables (`offset_to_top`, length-prefixed mangled `_ZTI` `__name` verification eliminating C-struct false positives, and constructor `dr_O` address-point references at `hdr + 16`). Resolves `__si_class_type_info` inheritance chains and tracks object/stack argument register flow (`rdi..r9`) so unrelated polymorphic class hierarchies sharing identical slot offsets (`+0x10`, `+0x18`) do not cross-contaminate.
- **Persistent Graph Sidecar Cache**: Stores normalized `(nodes, inbound, vtable_stats)` at `<IDB_DIR>/graphs/<binary_sha256>_<idb_sha16>.v4.graph.json`. Subsequent `callers`, `reach`, and `depth` queries on 15,928-function `qemu-aarch64` complete in **`0.30–0.97 ms`** (a `>100×` speedup over live IDA xref iteration) and invalidate automatically whenever `idb_sha256` changes.

### 2.2 Hybrid `LD_PRELOAD` + Native `ptrace` Instruction Compare Tracer (`native/insn_cmp_tracer.c`)
- Solves the compiler-inlining blindspot where `gcc -O2` / `clang -O2` lowers fixed-width `memcmp(a, b, 12)` into inline `mov + cmp/xor` or SSE2 `pcmpeqb` instructions without calling `libc`.
- `insn_cmp_tracer.py` statically extracts `.text` compare operand descriptors via Capstone in `< 5 ms`; `native/insn_cmp_tracer` plants `INT3` (`0xCC`) breakpoints rebased via `/proc/<pid>/auxv` `AT_PHDR`, captures GPR/memory/`xmm` bytes via `process_vm_readv`, and auto-disarms after `max_hits` (default `16`) so hot loops run at native CPU speed.

### 2.3 Transactional / Speculative IDB Write-Back (`ledger/transactions.py`, `pi.mutation/1`)
- Unlike naive IDA/Ghidra MCP servers where a hallucinated LLM type/rename permanently corrupts the `.i64` database, `ida_transact_mutations` takes a byte-exact `.i64.txsnap` snapshot before applying `rename_func`, `set_prototype`, or `set_comment`.
- Every mutated function and up to 8 direct callers must pass Hex-Rays `MMAT_GLBOPT3` microcode and pseudocode decompilation integrity gates (plus optional `pi.claim/1` behavioral replay). In `dry_run` mode or on any gate failure, the snapshot is restored byte-for-byte (`before_idb_sha256 == after_idb_sha256`).

### 2.4 Active Indirect Prompt-Injection Quarantine (`contracts.py`, Gate `CHK-08`)
- Every untrusted string extracted from a target binary passes through `scrub_untrusted()` inside `contracts.envelope()`.
- Detects instruction-override phrases, chat-template role tags (`<|im_start|>`, `[INST]`), tool/shell hijack directives, and Unicode Trojan-Source bidirectional overrides (`U+202A..U+202E`), redacting matched spans into `[QUARANTINED:<rule>:<sha8>]` and recording structured `prompt_injection_quarantined:*` warnings.

### 2.5 Zero-Retyping Batch Persistence (`analysis/batch_ops.py` & `extensions/pi-ida.ts`)
- `ida_batch` executes up to 16 heterogeneous analysis verbs in a single MCP round-trip and persists each sub-artifact directly to `.pi/artifacts/<kind>/<digest>.json` with `0%` LLM transcription corruption.
- `pi-ida.ts` supports all 12 runtime artifact kinds (`harness`, `taint`, `crash`, `constraints`, `solve`, `graph`, `struct`, `match`, `cmp`, `staleness`, `batch`, `mutation`).
