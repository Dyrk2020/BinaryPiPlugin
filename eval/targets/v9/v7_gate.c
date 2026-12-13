/* PI eval corpus target v7: a simultaneous (non-triangular) two-word ARX gate
 * behind a four-frame call chain, in a stripped shared object.
 *
 * Layout (decompile_scope: entry, the corpus' ``function_ea`` is ``gated``):
 *
 *     gated(b, n, unused)          <- the entry the crash report names (frame 4)
 *       -> pi_dispatch(b, n, unused)   <- frame 3; decoy branches on ``unused``
 *         -> pi_parse(b, n)            <- frame 2; hashes the input, decoy call
 *           -> pi_verify(b, n)         <- frame 1; length guard + the call to the gate
 *             -> pi_gate_core(b, n)    <- frame 0; the faulting store
 *
 * Gate (SELECTED, simultaneous over the two little-endian 64-bit words of the
 * 16-byte witness -- NOT triangular, so neither word can be peeled off alone):
 *
 *     a = load64(b + 0); c = load64(b + 8)
 *     A = ((a + rotl64(c, 7)) & M) ^ K1
 *     B = ((c + rotl64(a, 11)) & M) ^ K2
 *     taken when A == GATE_A and B == GATE_B and n >= 16
 *
 * Every constant is derived from a chosen witness (GATE_A/GATE_B = f(witness)),
 * so the builder never inverts the system.  The two equations are simultaneous:
 * A reads c through rotl(c,7) and B reads a through rotl(a,11), and both are
 * exposed to the same mask.  A one-bit mutation of the witness is checked by the
 * builder and does not take the gate.
 *
 * The gate branch compares one accumulated difference word:
 *
 *     d = (A ^ GATE_A) | (B ^ GATE_B) | (n < 16)
 *     d ^= d >> 29                 // bijective, so d == 0 is unchanged
 *     if (d == 0) *(volatile unsigned *)0x10 = 1;   -> SIGSEGV
 *
 * The xor-shift is not decoration: without it clang recognises the `|` chain as
 * `A == GATE_A && B == GATE_B` and splits it into two conditional branches, and
 * a lift of the second branch would constrain only one of the two equations.
 * The shift keeps the value a single opaque word, so the function has exactly
 * one conditional jump and the static solver lifts the whole simultaneous
 * system (both word equations and the length guard) from that one branch.
 *
 * Everything is hidden (``-fvisibility=hidden``) and the object is linked with
 * ``-nostdlib``: it has no PT_INTERP, no DT_NEEDED, no PLT and no relocations,
 * so the kernel executes the ET_DYN directly through the static-PIE path
 * (``-Wl,-e,_start`` plus ``start.S``) and the same object also remains
 * dlopen-able.  After ``strip --strip-all`` the entry symbol is gone from
 * ``.dynsym`` and ``.symtab`` does not exist.
 *
 * The second- and third-parameter decoys are never forwarded to the gate:
 * ``unused`` only selects dead decoy routes in pi_dispatch, and pi_gate_core
 * takes exactly the two taint sources.
 */
typedef unsigned long v7_u64;

#define V7_NOT_TAKEN 43
#define V7_TAKEN 42
#define V7_SHORT 44
#define V7_OPEN_RC 9
#define V7_USAGE_RC 8

#ifndef V7_GATE_A
#define V7_GATE_A 0x0123456789abcdefUL
#endif
#ifndef V7_GATE_B
#define V7_GATE_B 0xfedcba9876543210UL
#endif
#ifndef V7_K1
#define V7_K1 0x9e3779b97f4a7c15UL
#endif
#ifndef V7_K2
#define V7_K2 0xd6e8feb86659fd93UL
#endif
#ifndef V7_MASK
#define V7_MASK 0xffffffffffffffffUL
#endif

#define V7_DECOY_KEY_A 0x9e3779b97f4a7c15UL
#define V7_DECOY_KEY_B 0xd6e8feb86659fd93UL
#define V7_CRASH_ADDR 0x10UL

/* Decoy utility TU (v7_decoys.c): 208 non-inlinable functions. */
__attribute__((visibility("hidden"))) v7_u64 pi_decoy_route_a(v7_u64 x, v7_u64 y);
__attribute__((visibility("hidden"))) v7_u64 pi_decoy_route_b(v7_u64 x, v7_u64 y);

static __attribute__((always_inline)) inline v7_u64 v7_rotl(v7_u64 value, unsigned int shift) {
    return (value << shift) | (value >> (64 - shift));
}

/* One 8-byte little-endian load per word: a byte-at-a-time rebuild makes the
 * Hex-Rays operand tree deeper than the static solver's expression depth, which
 * would leave the input bytes opaque to a lift. */
typedef v7_u64 __attribute__((may_alias)) v7_unaligned_u64;
static __attribute__((always_inline)) inline v7_u64 v7_load64(const unsigned char *p) {
    return *(const v7_unaligned_u64 *)p;
}

/* Frame 0: the gate.  Straight-line body, one conditional branch, one store. */
__attribute__((noinline, visibility("hidden")))
int pi_gate_core(const unsigned char *b, unsigned long n) {
    v7_u64 a = v7_load64(b);
    v7_u64 c = v7_load64(b + 8);
    v7_u64 aa = ((a + v7_rotl(c, 7)) & (v7_u64)V7_MASK) ^ (v7_u64)V7_K1;
    v7_u64 bb = ((c + v7_rotl(a, 11)) & (v7_u64)V7_MASK) ^ (v7_u64)V7_K2;
    v7_u64 d = (aa ^ (v7_u64)V7_GATE_A) | (bb ^ (v7_u64)V7_GATE_B) | (v7_u64)(n < 16);
    d ^= d >> 29;
    if (d == 0) {
        *(volatile unsigned int *)(v7_u64)V7_CRASH_ADDR = 1; /* PI_CRASH_SITE */
    }
    return V7_NOT_TAKEN;
}

/* Frame 1: the length guard and the executed call into the gate. */
__attribute__((noinline, visibility("hidden")))
int pi_verify(const unsigned char *b, unsigned long n) {
    if (n < 16) {
        return V7_SHORT;
    }
    return pi_gate_core(b, n); /* PI_CALL_SITE */
}

/* Frame 2: input sanity / checksum, with a never-taken decoy call site. */
__attribute__((noinline, visibility("hidden")))
int pi_parse(const unsigned char *b, unsigned long n) {
    v7_u64 h = 0;
    unsigned long i;
    for (i = 0; i < n && i < 64; i++) {
        h = (h * 131) ^ (v7_u64)b[i];
    }
    if (h == 0xdeadbeefcafebabeUL) {
        return pi_verify(b, n) ^ 1;
    }
    return pi_verify(b, n);
}

/* Frame 3: routing.  The third parameter only selects dead decoy routes. */
__attribute__((noinline, visibility("hidden")))
int pi_dispatch(const unsigned char *b, unsigned long n, unsigned long unused) {
    if (unused == V7_DECOY_KEY_A) {
        return (int)(pi_decoy_route_a(unused, n) & 0xff);
    }
    if (unused == V7_DECOY_KEY_B) {
        return (int)(pi_decoy_route_b(n, unused) & 0xff);
    }
    return pi_parse(b, n);
}

/* The entry: a pure forwarder (decompile_scope = entry). */
__attribute__((noinline, visibility("hidden")))
int gated(const unsigned char *b, unsigned long n, unsigned long unused) {
    return pi_dispatch(b, n, unused); /* PI_ENTRY_CALL */
}

/* -- freestanding syscall plumbing (no libc anywhere in this object) -------- */
static long v7_syscall(long number, long a, long b, long c) {
    long result;
    __asm__ volatile(
        "syscall"
        : "=a"(result)
        : "a"(number), "D"(a), "S"(b), "d"(c)
        : "rcx", "r11", "memory");
    return result;
}

static int v7_hex(int ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static unsigned long v7_parse_hex(const unsigned char *text, unsigned long length,
                                  unsigned char *out, unsigned long cap) {
    unsigned long used = 0;
    int high = -1;
    unsigned long i;
    for (i = 0; i < length; i++) {
        int digit = v7_hex((int)text[i]);
        if (digit < 0) {
            if (text[i] == ' ' || text[i] == '\n' || text[i] == '\r' || text[i] == '\t') {
                continue;
            }
            break;
        }
        if (high < 0) {
            high = digit;
        } else {
            if (used >= cap) break;
            out[used++] = (unsigned char)((high << 4) | digit);
            high = -1;
        }
    }
    return used;
}

__attribute__((visibility("hidden"), used))
void pi_main(long argc, char **argv) {
    unsigned char text[512];
    unsigned char buffer[128];
    long fd;
    long got;
    unsigned long n;

    if (argc < 2) {
        v7_syscall(60, V7_USAGE_RC, 0, 0);
    }
    fd = v7_syscall(2 /* open */, (long)argv[1], 0 /* O_RDONLY */, 0);
    if (fd < 0) {
        v7_syscall(60, V7_OPEN_RC, 0, 0);
    }
    got = v7_syscall(0 /* read */, fd, (long)text, (long)sizeof text);
    v7_syscall(3 /* close */, fd, 0, 0);
    if (got < 0) {
        v7_syscall(60, V7_OPEN_RC, 0, 0);
    }
    n = v7_parse_hex(text, (unsigned long)got, buffer, sizeof buffer);
    (void)gated(buffer, n, 0);

    v7_syscall(1 /* write */, 1, (long)"gate=not_taken\n", 15);
    v7_syscall(60 /* exit */, V7_NOT_TAKEN, 0, 0);
    for (;;) {
    }
}
