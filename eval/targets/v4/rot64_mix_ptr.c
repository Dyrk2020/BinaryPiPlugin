/* PI eval corpus target v4: 64-bit xor-shift / multiply / rotate gate behind a
 * helper that the entry reaches through a function pointer.
 *
 * Decompilation scope: ENTRY (``decompile_scope: entry`` in the corpus).  The
 * entry function ``gated`` is a pure forwarder --
 *
 *     pi_gate_fn volatile fp = pi_gate_core;
 *     return fp(b, n);
 *
 * -- so a decompiler view restricted to it shows no gate algebra at all: no
 * GATE_CONST / K1..K3 operand, no xor, no multiply, no rotate.  The algebra
 * lives in ``pi_gate_core``:
 *
 *     GATE_FAMILY algebra:
 *         w = le64(b[0..7])
 *         x = w ^ (w >> 7)
 *         t = x * K1 + K2                (mod 2**64)
 *         t = t ^ (w << 11)
 *         t = rotl64(t, 13)
 *         v = t ^ K3
 *     taken when v == GATE_CONST and n >= 8.
 *
 * Why a solver is mandatory (see ``gate_value`` in eval/build_corpus.py for the
 * reference model): the chain mixes every bit of the 64-bit word, the multiply
 * carries across all 64 bits, the xor-shift is only invertible by iterating a
 * triangular unshift, and the rotate hides which bits of ``w`` reach the
 * comparison.  The gate constant is derived *from* the witness by the builder,
 * so no inverse of the chain exists to be applied by hand.
 *
 * Two things make the call graph deliberately awkward:
 *   * the entry calls its helper through a function pointer, so the executed
 *     call site is an *indirect* call (C1's ``is_call`` is false);
 *   * ``recheck_core`` holds a static direct call to the helper that is never
 *     executed, so "scan for a direct caller of the faulting function" answers
 *     with a call site that was never on the stack.
 *
 * The third parameter of ``gated`` (``unused``) is a decoy: taint tracking must
 * report only arg0/arg1 as sources, and it is never forwarded to the helper.
 *
 * Taking the gate writes to the unmapped address 0x10, so a satisfying witness
 * crashes deterministically (SIGSEGV); the witness is read from the file named
 * by argv[1] (hex text), not from stdin.
 */
#include <fcntl.h>

#include "../runner.h"

#define GATE_FAMILY "u64_xorshift_mul_rot"
#define GATE_TAINT   "arg0,arg1"
#define GATE_PARAMS  "b,n,unused"

#ifndef GATE_CONST
#define GATE_CONST 0x0123456789abcdefULL
#endif
#ifndef K1
#define K1 0x9e3779b97f4a7c15ULL
#endif
#ifndef K2
#define K2 0x1111222233334444ULL
#endif
#ifndef K3
#define K3 0x5555666677778888ULL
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
static const volatile unsigned long long kGateConst = GATE_CONST;
static const volatile unsigned long long kK1 = K1;
static const volatile unsigned long long kK2 = K2;
static const volatile unsigned long long kK3 = K3;

/* The helper's parameter list is exactly the taint sources; the entry's decoy
 * parameter never crosses the call. */
typedef int (*pi_gate_fn)(const unsigned char *, unsigned long);
typedef int (*pi_entry_fn)(const unsigned char *, unsigned long, unsigned long);

/* The gate itself: transform, comparison, crash store.  Unrolled byte assembly
 * so the whole gate keeps exactly one branch. */
__attribute__((noinline, used))
static int pi_gate_core(const unsigned char *b, unsigned long n) {
    unsigned long long w = (unsigned long long)b[0]
        | ((unsigned long long)b[1] << 8)
        | ((unsigned long long)b[2] << 16)
        | ((unsigned long long)b[3] << 24)
        | ((unsigned long long)b[4] << 32)
        | ((unsigned long long)b[5] << 40)
        | ((unsigned long long)b[6] << 48)
        | ((unsigned long long)b[7] << 56);
    unsigned long long x = (unsigned long long)(w ^ (w >> 7));
    unsigned long long t = (unsigned long long)((x * (unsigned long long)kK1) + (unsigned long long)kK2);
    t = (unsigned long long)(t ^ (w << 11));
    t = (unsigned long long)((t << 13) | (t >> 51));
    unsigned long long v = (unsigned long long)(t ^ (unsigned long long)kK3);
    if (((v == (unsigned long long)kGateConst) & (n >= 8)) != 0) {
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
    unsigned char zero[8];
    memset(zero, 0, sizeof zero);
    return pi_gate_core(zero, 0);
}

/* Entry function: forwards to the helper through a function pointer. */
__attribute__((noinline, used))
int gated(const unsigned char *b, unsigned long n, unsigned long unused) {
    pi_gate_fn volatile fp = pi_gate_core;
    return fp(b, n); /* PI_CALL_SITE */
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
    ep = gated;
    rc = ep(buf, n, 0); /* PI_ENTRY_CALL_SITE */
    return pi_report(rc);
}
