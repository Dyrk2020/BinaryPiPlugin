/* Shared stdin/stdout plumbing for PI eval corpus targets.
 *
 * Every target reads a hex witness from stdin, decodes it into a zero-filled
 * buffer (so out-of-range reads stay deterministic) and reports the outcome of
 * the *gate function* on stdout plus a distinct exit status.  The scorer runs
 * this program and trusts only that report; it never re-implements the gate.
 */
#ifndef PI_EVAL_RUNNER_H
#define PI_EVAL_RUNNER_H

#include <string.h>
#include <unistd.h>

#define PI_GATE_TAKEN 0x2a
#define PI_GATE_NOT_TAKEN 0x2b

#define PI_WITNESS_CAP 64

static int pi_hex_val(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode at most ``cap`` bytes of hex from stdin, ignoring nothing: the pair
 * after a malformed character terminates the witness. */
static unsigned long pi_read_hex(unsigned char *buf, unsigned long cap) {
    unsigned char in[2 * PI_WITNESS_CAP];
    unsigned long n = 0;
    ssize_t got = read(0, in, sizeof in);
    ssize_t i;
    if (got < 0) got = 0;
    for (i = 0; i + 1 < got && n < cap; i += 2) {
        int hi = pi_hex_val(in[i]);
        int lo = pi_hex_val(in[i + 1]);
        if (hi < 0 || lo < 0) break;
        buf[n++] = (unsigned char)((hi << 4) | lo);
    }
    return n;
}

static int pi_report(int gate_result) {
    ssize_t w;
    if (gate_result == PI_GATE_TAKEN) {
        w = write(1, "gate=taken\n", 11);
        (void)w;
        return 42;
    }
    w = write(1, "gate=not_taken\n", 15);
    (void)w;
    return 43;
}

#endif /* PI_EVAL_RUNNER_H */
