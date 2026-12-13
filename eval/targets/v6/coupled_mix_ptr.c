/* PI eval corpus target v6: the two-word coupled ARX gate behind a helper that
 * the entry reaches through a function pointer.
 *
 * Decompilation scope: ENTRY (``decompile_scope: entry`` in the corpus).  The
 * entry function ``gated`` is a pure forwarder --
 *
 *     pi_gate_fn volatile fp = pi_gate_core;
 *     return fp(b, n);
 *
 * -- so a decompiler view restricted to it shows no gate algebra at all.  The
 * algebra lives in ``pi_gate_core``:
 *
 *     GATE_FAMILY algebra (lo,hi = the two little-endian 64-bit words of the
 *     16-byte witness):
 *         lo = rotl64(((lo ^ (lo >> 7))  * K1 + K2), 13) ^ K3
 *         hi = rotl64(((hi ^ (hi >> 11)) * K3 + K4), 29) ^ K1
 *         lo ^= hi
 *         hi  = rotl64(hi + (lo >> 3), 17)      // lo is the *updated* word
 *         lo ^= K2
 *         hi ^= K4
 *     taken when lo == GATE_A and hi == GATE_B and n >= 16.
 *
 * Why this is not hand-invertible: the last three steps couple the two words,
 * so the inverse is a 128-bit system, not two independent 64-bit peels; the
 * per-word chains mix every bit through an xor-shift, a 64-bit multiply and a
 * rotate, and the gate constants are derived *from* a chosen witness, so no
 * inverse of the composite map exists to apply by hand.  See the direct-call
 * sibling ``coupled_mix.c`` and ``gate_value`` in eval/build_corpus.py.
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

#define GATE_FAMILY "u64x2_coupled_arx"
#define GATE_TAINT   "arg0,arg1"
#define GATE_PARAMS  "b,n,unused"

#ifndef GATE_A
#define GATE_A 0x0123456789abcdefULL
#endif
#ifndef GATE_B
#define GATE_B 0xfedcba9876543210ULL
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
#ifndef K4
#define K4 0x9999aaaabbbbccccULL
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
static const volatile unsigned long long kGateA = GATE_A;
static const volatile unsigned long long kGateB = GATE_B;
static const volatile unsigned long long kK1 = K1;
static const volatile unsigned long long kK2 = K2;
static const volatile unsigned long long kK3 = K3;
static const volatile unsigned long long kK4 = K4;

/* The helper's parameter list is exactly the taint sources; the entry's decoy
 * parameter never crosses the call. */
typedef int (*pi_gate_fn)(const unsigned char *, unsigned long);
typedef int (*pi_entry_fn)(const unsigned char *, unsigned long, unsigned long);

/* The gate itself: transform, comparison, crash store.  Unrolled byte assembly
 * so the whole gate keeps exactly one branch. */
__attribute__((noinline, used))
static int pi_gate_core(const unsigned char *b, unsigned long n) {
    unsigned long long lo = (unsigned long long)b[0]
        | ((unsigned long long)b[1] << 8)
        | ((unsigned long long)b[2] << 16)
        | ((unsigned long long)b[3] << 24)
        | ((unsigned long long)b[4] << 32)
        | ((unsigned long long)b[5] << 40)
        | ((unsigned long long)b[6] << 48)
        | ((unsigned long long)b[7] << 56);
    unsigned long long hi = (unsigned long long)b[8]
        | ((unsigned long long)b[9] << 8)
        | ((unsigned long long)b[10] << 16)
        | ((unsigned long long)b[11] << 24)
        | ((unsigned long long)b[12] << 32)
        | ((unsigned long long)b[13] << 40)
        | ((unsigned long long)b[14] << 48)
        | ((unsigned long long)b[15] << 56);
    unsigned long long t = (unsigned long long)(lo ^ (lo >> 7));
    t = (unsigned long long)((t * (unsigned long long)kK1) + (unsigned long long)kK2);
    t = (unsigned long long)((t << 13) | (t >> 51));
    lo = (unsigned long long)(t ^ (unsigned long long)kK3);
    t = (unsigned long long)(hi ^ (hi >> 11));
    t = (unsigned long long)((t * (unsigned long long)kK3) + (unsigned long long)kK4);
    t = (unsigned long long)((t << 29) | (t >> 35));
    hi = (unsigned long long)(t ^ (unsigned long long)kK1);
    lo = (unsigned long long)(lo ^ hi);
    hi = (unsigned long long)(hi + (lo >> 3));
    hi = (unsigned long long)((hi << 17) | (hi >> 47));
    lo = (unsigned long long)(lo ^ (unsigned long long)kK2);
    hi = (unsigned long long)(hi ^ (unsigned long long)kK4);
    if ((((lo == (unsigned long long)kGateA) & (hi == (unsigned long long)kGateB))
         & (n >= 16)) != 0) {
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
    unsigned char zero[16];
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
