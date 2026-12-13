/* PI eval corpus target: u32 multiply/add/xor gate reached only through a
 * function pointer, so a static direct-call scan finds no caller.
 *
 * GATE_FAMILY algebra: w = le32(b[0..3]); v = ((w * K_MUL) + K_ADD) ^ K_XOR
 * (mod 2**32), taken when v == GATE_CONST.  Gate constants live in .rodata.
 *
 * The second parameter (``unused``) is a decoy: taint tracking must report only
 * arg0 as the source.
 *
 * Taking the gate writes to the unmapped address 0x10, so a satisfying witness
 * crashes deterministically (SIGSEGV); the witness is read from the file named
 * by argv[1] (hex text), not from stdin.
 */
#include <fcntl.h>

#include "runner.h"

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

__attribute__((noinline, used))
int gated(const unsigned char *b, unsigned long unused) {
    unsigned w = (unsigned)((unsigned)b[0] | ((unsigned)b[1] << 8) |
                            ((unsigned)b[2] << 16) | ((unsigned)b[3] << 24));
    unsigned v = (unsigned)((((w * (unsigned)kMul) + (unsigned)kAdd) ^ (unsigned)kXor));
    if ((v == (unsigned)kGateConst) != 0) {
        *(volatile int *)0x10 = 1; /* PI_CRASH_SITE */
        return PI_GATE_TAKEN;
    }
    return PI_GATE_NOT_TAKEN;
}

typedef int (*pi_gate_fn)(const unsigned char *, unsigned long);

int main(int argc, char **argv) {
    unsigned char buf[PI_WITNESS_CAP];
    pi_gate_fn volatile fp;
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
    fp = gated;
    rc = fp(buf, 0); /* PI_CALL_SITE */
    return pi_report(rc);
}
