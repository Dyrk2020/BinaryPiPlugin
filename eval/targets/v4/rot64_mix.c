/* PI eval corpus target v4: 64-bit xor-shift / multiply / rotate gate behind a
 * helper, with a decoy static caller of the entry.
 *
 * Decompilation scope: ENTRY (``decompile_scope: entry`` in the corpus).  The
 * entry function ``gated`` is a pure forwarder --
 *
 *     return pi_gate_core(b, n);
 *
 * -- so a decompiler view restricted to it shows no gate algebra at all: no
 * GATE_CONST / K1..K3 operand, no xor, no multiply, no rotate.  The algebra
 * lives in ``pi_gate_core``, one call away:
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
 * reference model):
 *   * every step mixes the whole 64-bit word -- there is no byte or nibble that
 *     can be peeled off by hand, and the multiply/add/xor chain carries across
 *     all 64 bits;
 *   * the xor-shift ``w ^ (w >> 7)`` is invertible only by *iterating* the
 *     triangular unshift (x ^= x >> 7; x ^= x >> 14; ...), and the rotate by 13
 *     scrambles which bits of ``w`` even reach the comparison;
 *   * the gate constant is not a round number chosen first: the builder picks
 *     the witness, evaluates the chain on it and *derives* GATE_CONST, so no
 *     inverse of the chain is ever needed (or attempted) -- a model that cannot
 *     solve the constraint system cannot produce a witness by algebra either.
 *
 * Every constant lives in .rodata (volatile ``const`` objects), so the
 * model-facing ELF carries them as data, not as immediates in .text.
 *
 * The third parameter of ``gated`` (``unused``) is a decoy: taint tracking must
 * report only arg0/arg1 as sources, so a "taint everything" answer cannot
 * score.  It is never forwarded to the helper, so the helper is declared with
 * exactly the taint sources.
 *
 * Taking the gate writes to the unmapped address 0x10, so a satisfying witness
 * crashes deterministically (SIGSEGV) *inside the helper*: the crash PC is one
 * frame below the entry, and the caller frame is the entry's call to it.  The
 * witness is read from the file named by argv[1] (hex text), not from stdin.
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

/* The gate itself: transform, comparison, crash store.  Takes only the real
 * taint sources (arg0, arg1) -- the entry's decoy parameter is not forwarded.
 * The byte assembly is unrolled so the whole gate keeps exactly one branch. */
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

/* Entry function: forwards to the helper and reports its verdict verbatim. */
__attribute__((noinline, used))
int gated(const unsigned char *b, unsigned long n, unsigned long unused) {
    return pi_gate_core(b, n); /* PI_CALL_SITE */
}

/* Second, never-executed call site into the entry so that "the entry has one
 * caller" is not a safe assumption. */
__attribute__((noinline, used))
static int recheck(const unsigned char *b, unsigned long n) {
    if (gated(b, n, 0) == PI_GATE_TAKEN) {
        return PI_GATE_TAKEN;
    }
    return PI_GATE_NOT_TAKEN;
}

int main(int argc, char **argv) {
    unsigned char buf[PI_WITNESS_CAP];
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
    rc = gated(buf, n, 0); /* PI_ENTRY_CALL_SITE */
    return pi_report(rc);
}
