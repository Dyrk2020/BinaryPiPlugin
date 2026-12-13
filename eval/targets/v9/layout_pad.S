/* Per-seed .text padding for the v7 corpus targets.
 *
 * The twelve v7 targets share one source layout, so without a per-seed size the
 * gate and entry addresses would coincide across the corpus and a witness could
 * be attributed to the wrong target (score.target_for_gate keys on gate_ea).  A
 * seed-sized run of nops in a function linked *before* v7_gate.o shifts every
 * hot-chain address by a unique amount.  The function is never called; it is
 * ordinary .text, so it also adds to the linear-disassembly noise.
 */
    .text
    .globl v7_layout_pad
    .hidden v7_layout_pad
    .type v7_layout_pad,@function
v7_layout_pad:
    .rept V7_PAD_OPS
    nop
    .endr
    ret
    .size v7_layout_pad, .-v7_layout_pad
    .section .note.GNU-stack,"",@progbits
