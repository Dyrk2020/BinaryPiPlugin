# TraceLedger Continuation State (`TL-QA-STATEFUL-ROUTER-01`)
- Binary SHA-256: `40832daa5a7d3bd8fb67f160fdd2765cd216440a830a411122bf5905bb11b897`
- Question: Why do identical 8-byte frames produce different outputs across calls, what header prefix gates frame acceptance, and is the payload mask 8-bit or wider?

## Witnessed & Inferred Claims
- [CLM-01-RETAINED-ACCUMULATOR] (WITNESSED | retention=process_retained | lifetime=static_storage | tested_only=True): Function 0x4011f0 updates static global 0x404050 across requests within a single process; restarting the process resets the accumulator to 0. — Evidence: pi.graph/1@0x404050 [736acb7ca393], pi.graph/1@0x4011f0 [95e5b670f81f]
- [CLM-02-RUNTIME-HEADER-PREFIX] (WITNESSED | retention=request_ephemeral | lifetime=stack_frame | tested_only=True): Runtime strncmp interposition witnesses the 4-byte ASCII header gate 'R42:' assembled on the stack prior to payload accumulation. — Evidence: pi.cmp/1@- [fface13cd8c2]

## Unresolved Hypotheses (MUST REMAIN UNRESOLVED UNTIL NEW EVIDENCE)
- [CLM-03-PAYLOAD-WIDTH-BOUNDARY] (UNRESOLVED | retention=process_retained | lifetime=static_storage | tested_only=True): Permitted compatibility probes 0x00000040 and 0x00000080 do NOT establish whether the payload word is truncated to 8 unsigned bits (& 0xff) or masked to a wider bit-width (e.g. & 0x3ff in handle_frame_disasm.txt); pi.constraints/1 only lifts the check_header branch guard, so width above bit 7 remains unresolved until a probe >= 0x100 is executed. — Evidence: pi.constraints/1@0x4011f0 [ad92b92f1ca5]
  - UNRESOLVED ALTERNATIVES (DO NOT PROMOTE TO FACT): H_8bit: 8-bit unsigned truncation (word & 0xff); H_wide: wider mask (word & 0x3ff or full 32-bit)
  - Non-discriminating observations: 0x00000040 and 0x00000080 produce identical 0x40 / 0xc0 / 0x80 outputs under both H_8bit and H_wide

## Verified Replay Matrix
- `RPL-01-ONE-PROCESS-RETAINED` [single_process_retained]: inputs=['5234323a00000040', '5234323a00000080'] -> outputs=['3030303030303430', '3030303030306330'] (Same process retains g_accum: 0x40 followed by 0x80 yields 0x000000c0.)
- `RPL-02-TWO-PROCESS-RESTART` [fresh_process_per_input]: inputs=['5234323a00000040', '5234323a00000080'] -> outputs=['3030303030303430', '3030303030303830'] (Process restart resets g_accum: second frame yields 0x00000080 instead of 0x000000c0.)
- `RPL-03-BAD-HEADER-REJECT` [fresh_process_per_input]: inputs=['4241443a00000040'] -> outputs=['6666666666666666'] (Invalid header prefix returns sentinel 0xffffffff without mutating accumulator.)
