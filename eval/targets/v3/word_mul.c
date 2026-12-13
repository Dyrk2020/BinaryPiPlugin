/* PI eval corpus target v3: u32 multiply/add/xor gate behind a helper that the
 * entry reaches through a function pointer.
 *
 * Decompilation scope: ENTRY (``decompile_scope: entry`` in the corpus).  The
 * entry function ``gated`` is a pure forwarder --
 *
 *     pi_gate_fn volatile fp = pi_gate_core;
 *     return fp(b);
 *
 * -- so a decompiler view restricted to it shows no gate algebra at all: no
 * GATE_CONST / K_* operand, no xor, no add, no multiply.  The algebra lives in
 * ``pi_gate_core``:
 *
 *     GATE_FAMILY algebra: w = le32(b[0..3]); v = ((w * K_MUL) + K_ADD) ^ K_XOR
 *     (mod 2**32), taken when v == GATE_CONST.  Gate constants live in .rodata.
 *
 * Two things make the call graph deliberately awkward:
 *   * the entry calls its helper through a function pointer, so the executed
 *     call site is an *indirect* call (C1's ``is_call`` is false);
 *   * ``recheck_core`` holds a static direct call to the helper that is never
 *     executed, so "scan for a direct caller of the faulting function" answers
 *     wrongly, while the helper itself stays a discoverable function.
 *
 * The second parameter of ``gated`` (``unused``) is a decoy: taint tracking must
 * report only arg0 as the source, and it is never forwarded to the helper.
 *
 * Taking the gate writes to the unmapped address 0x10, so a satisfying witness
 * crashes deterministically (SIGSEGV); the witness is read from the file named
 * by argv[1] (hex text), not from stdin.
 */
#include <fcntl.h>

#include "../runner.h"

#define GATE_FAMILY "u32_mul_add_xor"
#define GATE_TAINT   "arg0"
#define GATE_PARAMS  "b,unused"

#ifndef GATE_CONST
#define GATE_CONST 0x37u
#endif
#ifndef K_MUL
#define K_MUL 0x2du
#endif
#ifndef K_ADD
#define K_ADD 0x11u
#endif
#ifndef K_XOR
#define K_XOR 0x5au
#endif
#ifndef PAD_BYTES
#define PAD_BYTES 0u
#endif
#ifndef PAD_FILL
#define PAD_FILL 0u
#endif

/* Exit statuses for a missing/unreadable witness file (distinct from the gate
 * statuses the runner reports on stdout). */
#define PI_USAGE_RC 2
#define PI_OPEN_RC 3
#define PI_READ_RC 4

static const unsigned char kPad[PAD_BYTES + 1] __attribute__((used)) = { PAD_FILL };
static const volatile unsigned int kGateConst = GATE_CONST;
static const volatile unsigned int kMul = K_MUL;
static const volatile unsigned int kAdd = K_ADD;
static const volatile unsigned int kXor = K_XOR;

/* Two distinct pointer types: the gate helper takes only the taint source, the
 * entry additionally carries its (never forwarded) decoy parameter. */
typedef int (*pi_gate_fn)(const unsigned char *);
typedef int (*pi_entry_fn)(const unsigned char *, unsigned long);

/* The gate itself: transform, comparison, crash store. */
__attribute__((noinline, used))
static int pi_gate_core(const unsigned char *b) {
    unsigned w = (unsigned)((unsigned)b[0] | ((unsigned)b[1] << 8) |
                            ((unsigned)b[2] << 16) | ((unsigned)b[3] << 24));
    unsigned v = (unsigned)((((w * (unsigned)kMul) + (unsigned)kAdd) ^ (unsigned)kXor));
    if ((v == (unsigned)kGateConst) != 0) {
        *(volatile int *)0x10 = 1; /* PI_CRASH_SITE */
        return PI_GATE_TAKEN;
    }
    return PI_GATE_NOT_TAKEN;
}

/* Never executed: keeps a *static* direct call to the helper in .text so the
 * helper is a discoverable function, and so that a direct-caller scan finds a
 * site that was never on the stack. */
__attribute__((noinline, used))
static int recheck_core(void) {
    unsigned char zero[4];
    memset(zero, 0, sizeof zero);
    return pi_gate_core(zero);
}

/* Entry function: forwards to the helper through a function pointer. */
__attribute__((noinline, used))
int gated(const unsigned char *b, unsigned long unused) {
    pi_gate_fn volatile fp = pi_gate_core;
    return fp(b); /* PI_CALL_SITE */
}

int main(int argc, char **argv) {
    unsigned char buf[PI_WITNESS_CAP];
    pi_entry_fn volatile ep;
    unsigned long n;
    int fd;
    int rc;
    memset(buf, 0, sizeof buf);
    if (argc < 2) return PI_USAGE_RC;
    fd = open(argv[1], O_RDONLY);
    if (fd < 0) return PI_OPEN_RC;
    if (fd != 0) {
        if (dup2(fd, 0) < 0) return PI_READ_RC;
        close(fd);
    }
    n = pi_read_hex(buf, sizeof buf);
    (void)n;
    ep = gated;
    rc = ep(buf, 0); /* PI_ENTRY_CALL_SITE */
    return pi_report(rc);
}
