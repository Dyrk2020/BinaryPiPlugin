/* Shared prelude for every generated v10 target.
 *
 * eval/build_corpus_v10.py concatenates this file verbatim in front of the
 * generated function bodies, so the helpers and globals below are identical in
 * all 24 libraries and the generated part is only "functions + one dispatch
 * table + one entry".
 *
 * pi_ld32 reads the witness little-endian regardless of host byte order; both
 * the entry's selector/flags words and the sinks' four gate words come through
 * it.  pi_rotl is the rotate the 128-bit gate cascade is built from.
 *
 * pi_touch is a volatile sink for every function's return value: reading or
 * writing it after a call is what keeps clang from turning a call into a tail
 * `jmp`, which would erase the corpus' call edge.  pi_zero is a hidden volatile
 * that no code ever writes, the predicate behind the dead guard family
 * (`if (pi_zero) sink(...)` stays in the binary, but the branch can never be
 * taken and the sink stays unreachable).
 */
#include <stddef.h>

typedef unsigned pi_u32;

__attribute__((__visibility__("hidden"))) volatile unsigned pi_touch;
__attribute__((__visibility__("hidden"))) volatile int pi_zero;

static inline pi_u32 pi_ld32(const unsigned char *p) {
    return (pi_u32)p[0] | ((pi_u32)p[1] << 8) | ((pi_u32)p[2] << 16) |
           ((pi_u32)p[3] << 24);
}
static inline pi_u32 pi_rotl(pi_u32 x, unsigned k) {
    return (x << k) | (x >> (32 - k));
}
