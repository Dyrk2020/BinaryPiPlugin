/* Struct/ABI layout recovery fixture for pi_ida.struct.
 *
 * One struct with seven fields, each field touched by exactly one helper so the
 * -O2 build cannot coalesce two neighbouring fields into a single access, and so
 * the layout can only be completed by walking the callee cone from pi_entry:
 * pi_entry itself dereferences nothing.
 *
 * Build (must match the acceptance test):
 *   clang -O2 -fPIC -shared -o fixtures_struct.so fixtures_struct.c
 *   strip --strip-all fixtures_struct.so
 *
 * The layout below is asserted at compile time, so "declared" is checked by the
 * compiler rather than by hand.
 */
#include <stddef.h>
#include <stdint.h>

typedef struct pi_cfg pi_cfg;
typedef void (*pi_cb)(const pi_cfg *self, int32_t code);

struct pi_cfg {
    int32_t flags;      /* +0x00, 4 bytes */
    uint32_t count;     /* +0x04, 4 bytes */
    uint64_t limit;     /* +0x08, 8 bytes */
    const char *name;   /* +0x10, 8 bytes, nested buffer: its pointee is read */
    pi_cb on_event;     /* +0x18, 8 bytes, callback: called through */
    uint16_t port;      /* +0x20, 2 bytes */
    uint8_t level;      /* +0x22, 1 byte */
};

/* --- declared truth, checked by the compiler --------------------------- */
_Static_assert(offsetof(pi_cfg, flags) == 0x00, "flags offset");
_Static_assert(sizeof(((pi_cfg *)0)->flags) == 4, "flags width");
_Static_assert(offsetof(pi_cfg, count) == 0x04, "count offset");
_Static_assert(sizeof(((pi_cfg *)0)->count) == 4, "count width");
_Static_assert(offsetof(pi_cfg, limit) == 0x08, "limit offset");
_Static_assert(sizeof(((pi_cfg *)0)->limit) == 8, "limit width");
_Static_assert(offsetof(pi_cfg, name) == 0x10, "name offset");
_Static_assert(sizeof(((pi_cfg *)0)->name) == 8, "name width");
_Static_assert(offsetof(pi_cfg, on_event) == 0x18, "on_event offset");
_Static_assert(sizeof(((pi_cfg *)0)->on_event) == 8, "on_event width");
_Static_assert(offsetof(pi_cfg, port) == 0x20, "port offset");
_Static_assert(sizeof(((pi_cfg *)0)->port) == 2, "port width");
_Static_assert(offsetof(pi_cfg, level) == 0x22, "level offset");
_Static_assert(sizeof(((pi_cfg *)0)->level) == 1, "level width");

/* --- one field per helper (noinline: the pointer is forwarded, not folded) --- */
__attribute__((noinline, used)) uint32_t pi_flags(const pi_cfg *c)
{
    return (uint32_t)c->flags & 0x3u;
}

__attribute__((noinline, used)) uint32_t pi_count(const pi_cfg *c)
{
    return c->count;
}

__attribute__((noinline, used)) uint64_t pi_limit(const pi_cfg *c)
{
    return c->limit;
}

__attribute__((noinline, used)) uint16_t pi_port(const pi_cfg *c)
{
    return c->port;
}

__attribute__((noinline, used)) uint8_t pi_level(const pi_cfg *c)
{
    return c->level;
}

/* Nested buffer pointer: the loaded field is used as the base of a second load,
 * which is what separates `buffer` from a plain integer of the same width. */
__attribute__((noinline, used)) int32_t pi_name_byte(const pi_cfg *c)
{
    if (c->name == NULL)
        return -1;
    return (int32_t)(uint8_t)c->name[0] + (int32_t)(uint8_t)c->name[3];
}

/* Callback: the loaded field is the target of an indirect call. */
__attribute__((noinline, used)) void pi_emit(const pi_cfg *c, int32_t code)
{
    if (c->on_event != NULL)
        c->on_event(c, code);
}

/* Entry: parameter 0 is the struct.  It forwards it unchanged to every helper,
 * so all seven fields are recovered from the callee cone. */
uint64_t pi_entry(const pi_cfg *cfg, int32_t code)
{
    uint64_t acc = pi_limit(cfg) + pi_port(cfg) + pi_level(cfg) + pi_count(cfg);
    acc ^= pi_flags(cfg);
    acc += (uint64_t)(uint32_t)pi_name_byte(cfg);
    pi_emit(cfg, code);
    return acc;
}

/* Negative control: no struct parameter, no field-shaped access. */
__attribute__((noinline, used)) int32_t pi_unrelated(int32_t a, int32_t b)
{
    int32_t s = 0;
    for (int32_t i = 0; i < b; i++)
        s += a * i;
    return s ^ (a >> 3);
}
