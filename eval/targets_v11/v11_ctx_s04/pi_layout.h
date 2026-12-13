/* v11_ctx_s04: nested ctx layout (variant 8f). */
#ifndef PI_LAYOUT_H
#define PI_LAYOUT_H

#include <stddef.h>
#include <stdint.h>

#define PI_CAT_(a, b) a##b
#define PI_CAT(a, b) PI_CAT_(a, b)
#define PI_ASSERT(cond) typedef char PI_CAT(pi_assert_, __LINE__)[(cond) ? 1 : -1]

typedef struct pi_hdr {
    uint32_t salt;
    uint32_t reserved;
} pi_hdr;

typedef struct pi_node {
    uint32_t magic;
    uint16_t version;
    uint8_t mode;
    uint8_t pad;
    uint64_t len;
    const uint8_t * payload;
    uint32_t (*cb)(uint32_t);
    uint32_t flags;
} pi_node;

typedef struct pi_ctx {
    pi_hdr hdr;
    pi_node node;
} pi_ctx;

PI_ASSERT(offsetof(pi_ctx, hdr) + offsetof(pi_hdr, salt) == 0);
PI_ASSERT(offsetof(pi_ctx, hdr) + offsetof(pi_hdr, reserved) == 4);
PI_ASSERT(offsetof(pi_ctx, node) + offsetof(pi_node, magic) == 8);
PI_ASSERT(offsetof(pi_ctx, node) + offsetof(pi_node, version) == 12);
PI_ASSERT(offsetof(pi_ctx, node) + offsetof(pi_node, mode) == 14);
PI_ASSERT(offsetof(pi_ctx, node) + offsetof(pi_node, pad) == 15);
PI_ASSERT(offsetof(pi_ctx, node) + offsetof(pi_node, len) == 16);
PI_ASSERT(offsetof(pi_ctx, node) + offsetof(pi_node, payload) == 24);
PI_ASSERT(offsetof(pi_ctx, node) + offsetof(pi_node, cb) == 32);
PI_ASSERT(offsetof(pi_ctx, node) + offsetof(pi_node, flags) == 40);
PI_ASSERT(sizeof(pi_node) == 40);
PI_ASSERT(sizeof(pi_ctx) == 48);

#endif /* PI_LAYOUT_H */
