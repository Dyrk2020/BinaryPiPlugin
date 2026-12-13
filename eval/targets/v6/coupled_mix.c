/* PI eval corpus target v6: a two-word (128-bit) *coupled* ARX gate behind a
 * helper, with a decoy static caller of the entry.
 *
 * Decompilation scope: ENTRY (``decompile_scope: entry`` in the corpus).  The
 * entry function ``gated`` is a pure forwarder --
 *
 *     return pi_gate_core(b, n);
 *
 * -- so a decompiler view restricted to it shows no gate algebra at all.  The
 * algebra lives in ``pi_gate_core``, one call away:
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
 * Why this is not hand-invertible (see ``gate_value`` in eval/build_corpus.py
 * for the reference model):
 *   * the first two lines are two independent 64-bit chains, but every later
 *     line mixes them: ``lo`` is xor-ed with ``hi``, then ``hi`` is rotated on
 *     top of ``(lo >> 3)``, where ``lo`` now carries ``hi``;
 *   * so the final pair is not a composition of two per-word inverses: an
 *     attacker who peels ``lo``'s own chain back to a candidate must still
 *     solve for ``hi`` *inside* ``lo``'s residue, and every bit of ``hi`` that
 *     the rotation moved into ``lo`` couples back once more;
 *   * the multiply/add/xor chain carries across all 64 bits of each word and
 *     the xor-shift is invertible only by iterating a triangular unshift, so
 *     there is no byte or nibble to peel off either;
 *   * the two gate constants are derived *from* a chosen 16-byte witness
 *     (GATE_A/GATE_B = f(witness)), so no inverse of the whole map is ever
 *     needed by the builder -- and none is available to a solver-less model.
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

/* The gate itself: transform, comparison, crash store.  Takes only the real
 * taint sources (arg0, arg1) -- the entry's decoy parameter is not forwarded.
 * The byte assembly is unrolled so the whole gate keeps exactly one branch. */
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
