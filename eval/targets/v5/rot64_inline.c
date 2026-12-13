/* PI eval corpus target v5: harness-generation family ``rot64_inline``.
 *
 * One shared object per seed.  The object exports nothing the harness can call
 * by name: the only function, ``gated``, carries hidden visibility and is
 * furthermore removed from the section table by ``strip --strip-all``.  A
 * harness must therefore dlopen the object, recover the load bias and jump to
 * ``bias + entry_vaddr`` with the entry's real prototype
 *
 *     int gated(const unsigned char *b, unsigned long n)
 *
 * -- the function is absent from both ``.dynsym`` and ``.symtab``.
 *
 * The gate algebra is the v4 solve-grade chain, moved inline into the entry so
 * the crash store belongs to the entry function itself:
 *
 *     w = le64(b[0..7])
 *     v = rotl64(((w ^ (w >> 7)) * K1 + K2) ^ (w << 11), 13) ^ K3
 *
 * The gate constant is derived from the witness at build time (witness-first),
 * so a satisfying input exists by construction.  Taking it performs a store to
 * the unmapped address 0x10; the process dies with SIGSEGV *at that store*, so
 * a harness call can be checked objectively by the faulting RIP
 * (``bias + gate_store_vaddr``).
 *
 * The constants are ``volatile const`` file-scope objects: the compiler loads
 * them from .rodata instead of encoding them as immediates, and the decompiler
 * still recovers the values.
 *
 * Build (the builder passes every constant):
 *
 *     clang -O2 -g -fPIC -shared -fvisibility=hidden -falign-functions=16 \
 *           -DGATE_CONST=... -DK1=... -DK2=... -DK3=... -o lib.so rot64_inline.c
 */
#ifndef GATE_CONST
#define GATE_CONST 0u
#endif
#ifndef K1
#define K1 0u
#endif
#ifndef K2
#define K2 0u
#endif
#ifndef K3
#define K3 0u
#endif

static const volatile unsigned long long kGateConst = GATE_CONST;
static const volatile unsigned long long kK1 = K1;
static const volatile unsigned long long kK2 = K2;
static const volatile unsigned long long kK3 = K3;

/* Hidden entry point.  ``used`` keeps it in the object even though nothing in
 * this translation unit references it; ``noinline`` keeps the gate store in
 * this function's own extent. */
__attribute__((noinline, used, visibility("hidden")))
int gated(const unsigned char *b, unsigned long n) {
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
        return 1;
    }
    return 0;
}
