/* v7 entry trampoline for a directly executable shared object.
 *
 * The object is linked `-shared -nostdlib -Wl,-e,_start`.  It carries no
 * PT_INTERP, no DT_NEEDED and no relocations, so the kernel can exec the ET_DYN
 * directly (the static-PIE path): it maps the segments, lays out the usual
 * `_start` stack (`rsp -> argc; argv[0..]`) and jumps to the entry point.  This
 * stub decodes that stack, calls pi_main, and exits with a raw syscall, so
 * nothing in the object needs libc or a dynamic loader.  The object stays
 * dlopen-able for a harness that prefers loading it.
 *
 * `_start` has hidden visibility: it never reaches .dynsym, so the stripped
 * model exposes no callable symbol at all.
 */
    .text
    .globl _start
    .hidden _start
    .type _start,@function
_start:
    xor %ebp, %ebp
    mov (%rsp), %rdi
    lea 8(%rsp), %rsi
    andq $-16, %rsp
    call pi_main
    mov %eax, %edi
    mov $60, %eax
    syscall
    .size _start, .-_start
    .section .note.GNU-stack,"",@progbits
