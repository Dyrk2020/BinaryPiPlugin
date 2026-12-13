/* v11_ctx_s20: reference harness, hand written for the v11 corpus.
 *
 * Build: clang -fsanitize=fuzzer,address -g -O1 -o harness harness.c -ldl
 * Run:   ./harness -runs=1 seed.bin   (target.so must be in the cwd)
 */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <link.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PI_ENTRY_VADDR 0x1000UL
#define PI_CB_RET 0x4cd4bce8u
#define PI_WITNESS_BYTES 40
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

static uint32_t pi_cb(uint32_t mode) {
    (void)mode;
    return PI_CB_RET;
}

static uint32_t pi_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t pi_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint64_t pi_le64(const uint8_t *p) {
    return (uint64_t)pi_le32(p) | ((uint64_t)pi_le32(p + 4) << 32);
}

static struct pi_where { uintptr_t bias; int found; };
static int pi_find_target(struct dl_phdr_info *info, size_t size, void *data) {
    struct pi_where *where = (struct pi_where *)data;
    const char *name = info->dlpi_name ? info->dlpi_name : "";
    const char *base = name;
    for (const char *p = name; *p; ++p) if (*p == '/') base = p + 1;
    (void)size;
    if (base[0] == 0 || strcmp(base, "target.so") != 0) return 0;
    where->bias = (uintptr_t)info->dlpi_addr;
    where->found = 1;
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    pi_ctx ctx;
    if (size < PI_WITNESS_BYTES) return 0;
    memset(&ctx, 0, sizeof ctx);
    ctx.hdr.salt = pi_le32(data + 0);
    ctx.hdr.reserved = 0;
    ctx.node.magic = pi_le32(data + 4);
    ctx.node.version = pi_le16(data + 8);
    ctx.node.mode = data[10];
    ctx.node.pad = data[11];
    ctx.node.len = pi_le64(data + 16);
    ctx.node.payload = (const uint8_t *)(data + 24);
    ctx.node.cb = pi_cb;
    ctx.node.flags = pi_le32(data + 12);
    pi_ctx *ctx_ptr = &ctx;
    void *handle = dlopen("./target.so", RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 0;
    }
    struct pi_where where = {0, 0};
    dl_iterate_phdr(pi_find_target, &where);
    if (!where.found) {
        fprintf(stderr, "target.so is not mapped\n");
        return 0;
    }
    fprintf(stderr, "v11 bias=0x%lx\n", (unsigned long)where.bias);
    int (*entry)(const void *) = (int (*)(const void *))(where.bias + PI_ENTRY_VADDR);
    int rc = entry((const void *)ctx_ptr);
    fprintf(stderr, "v11 entry returned %d\n", rc);
    return 0;
}
