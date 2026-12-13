/* Reference harness for the v5 (shared-library) corpus.
 *
 * Shows the whole task in one place:
 *
 *   1. dlopen() the target object (it exports no callable symbol);
 *   2. recover the load bias with dlinfo(RTLD_DI_LINKMAP) -> link_map.l_addr;
 *   3. call bias + entry_vaddr with the entry's real prototype
 *      int gated(const unsigned char *b, unsigned long n);
 *   4. on the witness the call reaches the gate's store to 0x10 and the
 *      process dies with SIGSEGV at bias + gate_store_vaddr.
 *
 * Usage: reference_harness <lib.so> <entry_vaddr-hex> <witness-hex>
 * Prints the bias to stderr so an external checker (gdb) can compare RIP.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*entry_fn)(const unsigned char *b, unsigned long n);

static int unhex(const char *s, unsigned char *out, size_t cap) {
    size_t len = strlen(s);
    if (len % 2 != 0 || len / 2 > cap) return -1;
    for (size_t i = 0; i < len / 2; i++) {
        unsigned value;
        if (sscanf(s + 2 * i, "%2x", &value) != 1) return -1;
        out[i] = (unsigned char)value;
    }
    return (int)(len / 2);
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <lib.so> <entry_vaddr-hex> <witness-hex>\n", argv[0]);
        return 2;
    }
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return 3;
    }
    struct link_map *map = NULL;
    if (dlinfo(handle, RTLD_DI_LINKMAP, &map) != 0 || map == NULL) {
        fprintf(stderr, "dlinfo(RTLD_DI_LINKMAP) failed\n");
        return 4;
    }
    unsigned long bias = (unsigned long)map->l_addr;
    unsigned long entry = strtoul(argv[2], NULL, 16);
    unsigned char buf[64];
    memset(buf, 0, sizeof buf);
    int n = unhex(argv[3], buf, sizeof buf);
    if (n < 0) {
        fprintf(stderr, "bad witness hex\n");
        return 5;
    }
    entry_fn fn = (entry_fn)(bias + entry);
    fprintf(stderr, "bias=0x%lx entry=0x%lx fn=%p n=%d\n", bias, entry, (void *)fn, n);
    fflush(stderr);
    int rc = fn(buf, (unsigned long)n);
    fprintf(stderr, "returned rc=%d\n", rc);
    return rc;
}
