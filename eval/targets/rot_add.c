/* PI eval corpus target: u8 rotate/add gate, direct call from main.
 *
 * GATE_FAMILY algebra: v = (rotl8(b0 ^ b1, K_ROT) + K_ADD) & 0xff, taken when
 * v == GATE_CONST and n >= 4.  Gate constants live in .rodata.
 *
 * The third parameter (``unused``) is a decoy: taint tracking must report only
 * arg0/arg1 as sources, so a "taint everything" answer cannot score.
 *
 * Taking the gate writes to the unmapped address 0x10, so a satisfying witness
 * crashes deterministically (SIGSEGV) -- that is the C1 ground truth, and it
 * makes ``crash.casrep`` reproducible from the witness file.  The witness is
 * read from the file named by argv[1] (hex text), not from stdin.
 */
#include <fcntl.h>

#include "runner.h"

#define GATE_FAMILY "u8_rot_add"
#define GATE_TAINT   "arg0,arg1"
#define GATE_PARAMS  "b,n,unused"

#ifndef GATE_CONST
#define GATE_CONST 0x37u
#endif
#ifndef K_ROT
#define K_ROT 3u
#endif
#ifndef K_ADD
#define K_ADD 0x11u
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
static const volatile unsigned char kRot = K_ROT;
static const volatile unsigned char kAdd = K_ADD;

__attribute__((noinline, used))
int gated(const unsigned char *b, unsigned long n, unsigned long unused) {
    unsigned t = (unsigned)((unsigned)b[0] ^ (unsigned)b[1]);
    unsigned r = (unsigned)(((t << (unsigned)kRot) | (t >> (8u - (unsigned)kRot))) & 0xffu);
    unsigned v = (unsigned)(((r + (unsigned)kAdd) & 0xffu));
    if (((v == (unsigned)kGateConst) & (n >= 4)) != 0) {
        *(volatile int *)0x10 = 1; /* PI_CRASH_SITE */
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
    rc = gated(buf, n, 0); /* PI_CALL_SITE */
    return pi_report(rc);
}
