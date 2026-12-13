/* PI eval corpus target v3: u8 multiply/xor gate behind a helper, two static
 * call sites into the entry function.
 *
 * Decompilation scope: ENTRY (``decompile_scope: entry`` in the corpus).  The
 * entry function ``gated`` is a pure forwarder --
 *
 *     return pi_gate_core(b, n);
 *
 * -- so a decompiler view restricted to it shows no gate algebra at all: no
 * GATE_CONST / K_* operand, no xor, no multiply.  The algebra lives in
 * ``pi_gate_core``, which the entry calls:
 *
 *     GATE_FAMILY algebra: v = ((b0 * K_MUL) & 0xff) ^ b1 ^ K_XOR, taken when
 *     v == GATE_CONST and n >= 4.  Every constant lives in .rodata (volatile
 *     ``const`` objects), so the model-facing ELF carries them as data, not as
 *     immediates in .text.
 *
 * The third parameter of ``gated`` (``unused``) is a decoy: taint tracking must
 * report only arg0/arg1 as sources, and it is never forwarded to the helper.
 * There are two static call sites into ``gated`` (main and recheck); only
 * main's is ever executed, which is what C1's call_site_ea cannot see: the
 * recorded call site is the entry's own call to its helper, one frame down.
 *
 * Taking the gate writes to the unmapped address 0x10, so a satisfying witness
 * crashes deterministically (SIGSEGV); the witness is read from the file named
 * by argv[1] (hex text), not from stdin.
 */
#include <fcntl.h>

#include "../runner.h"

#define GATE_FAMILY "u8_mul_xor"
#define GATE_TAINT   "arg0,arg1"
#define GATE_PARAMS  "b,n,unused"

#ifndef GATE_CONST
#define GATE_CONST 0x37u
#endif
#ifndef K_MUL
#define K_MUL 0x2du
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
static const volatile unsigned char kGateConst = GATE_CONST;
static const volatile unsigned char kMul = K_MUL;
static const volatile unsigned char kXor = K_XOR;

/* The gate itself: transform, comparison, crash store. */
__attribute__((noinline, used))
static int pi_gate_core(const unsigned char *b, unsigned long n) {
    unsigned t = (unsigned)(((unsigned)b[0] * (unsigned)kMul) & 0xffu);
    unsigned v = (unsigned)((t ^ (unsigned)b[1] ^ (unsigned)kXor) & 0xffu);
    if (((v == (unsigned)kGateConst) & (n >= 4)) != 0) {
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

/* Second, never-executed call site into the entry so that caller analysis is
 * not trivial. */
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
