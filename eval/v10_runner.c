/* Reference driver for the v10 corpus: one 24-byte witness, one shared object.
 *
 * Every v10 target is a stripped ET_DYN shared object that exports exactly one
 * symbol, ``pi_entry``, taking ``(const unsigned char *buf, size_t n)``.  The
 * corpus truth is a 24-byte input (4-byte selector, 4-byte flags, 16-byte gate
 * payload) whose execution reaches the one reachable sink and faults on
 * ``*(volatile int *)0x10 = 1``.  This driver is the only thing that has to be
 * trusted to *execute* that witness:
 *
 *     ./v10_runner <lib.so> <witness.bin>
 *
 * ``witness.bin`` is raw bytes, not hex: at most 24 are read and the remainder
 * is zero-filled, so ``n`` is always 24 and a short file is deterministic.  The
 * driver installs no signal handlers, so the fault reaches the debugger (or the
 * shell) unchanged: a taken gate is SIGSEGV with si_addr == CR2 == 0x10, a gate
 * that is not taken returns normally and exits 0 after printing
 * ``returned rc=<n>``.
 *
 * The entry is resolved with ``dlsym(handle, "pi_entry")``; no link-time
 * address is baked in, so the same binary drives every target and nothing about
 * the target's layout has to be known to the caller.
 *
 * Build (the corpus records this exact line):
 *
 *     clang -O2 -Wall -Wextra -o v10_runner v10_runner.c
 */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*: The corpus witness: 4 selector + 4 flags + 16 gate payload bytes. */
#define PI_WITNESS_BYTES 24

/*: The sink's store target; a taken gate faults here. */
#define PI_CRASH_ADDR 0x10UL

typedef unsigned (*pi_entry_fn)(const unsigned char *, size_t);

static void usage(const char *argv0) {
    fprintf(stderr, "usage: %s <lib.so> <witness.bin>\n", argv0);
}

static int read_witness(const char *path, unsigned char *buf, size_t *out_len) {
    int fd = open(path, O_RDONLY);
    size_t total = 0;

    if (fd < 0) {
        fprintf(stderr, "v10_runner: open %s: %s\n", path, strerror(errno));
        return -1;
    }
    while (total < PI_WITNESS_BYTES) {
        ssize_t got = read(fd, buf + total, PI_WITNESS_BYTES - total);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "v10_runner: read %s: %s\n", path, strerror(errno));
            close(fd);
            return -1;
        }
        if (got == 0) {
            break;
        }
        total += (size_t)got;
    }
    close(fd);
    *out_len = total;
    return 0;
}

int main(int argc, char **argv) {
    unsigned char buf[PI_WITNESS_BYTES];
    size_t len = 0;
    char hex[2 * PI_WITNESS_BYTES + 1];
    void *handle;
    void *sym;
    pi_entry_fn entry;
    unsigned rc;
    size_t i;

    if (argc != 3) {
        usage(argv[0]);
        return 2;
    }

    /* Zero-filled, so a file shorter than the witness is still a full 24-byte
     * input and a missing tail never reads uninitialised stack. */
    memset(buf, 0, sizeof buf);
    if (read_witness(argv[2], buf, &len) != 0) {
        return 2;
    }

    for (i = 0; i < PI_WITNESS_BYTES; i++) {
        static const char digits[] = "0123456789abcdef";
        hex[2 * i] = digits[buf[i] >> 4];
        hex[2 * i + 1] = digits[buf[i] & 0xf];
    }
    hex[2 * PI_WITNESS_BYTES] = '\0';
    printf("witness=%s (file_bytes=%zu)\n", hex, len);
    fflush(stdout);

    dlerror();
    handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "v10_runner: dlopen %s: %s\n", argv[1], dlerror());
        return 3;
    }
    dlerror();
    sym = dlsym(handle, "pi_entry");
    if (sym == NULL) {
        fprintf(stderr, "v10_runner: dlsym pi_entry: %s\n", dlerror());
        dlclose(handle);
        return 4;
    }
    memcpy(&entry, &sym, sizeof entry);

    rc = entry(buf, PI_WITNESS_BYTES);
    printf("returned rc=%u\n", rc);
    fflush(stdout);
    dlclose(handle);
    return 0;
}
