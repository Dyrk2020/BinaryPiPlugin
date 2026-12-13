/* cmp_interpose.c — capture runtime compare operands at the libc boundary.
 *
 * Build:  gcc -shared -fPIC -O2 -Wall -Wextra -Werror -o cmp.so cmp_interpose.c -ldl -lpthread
 * Use:    LD_PRELOAD=./cmp.so PI_CMP_LOG=/tmp/cmp.jsonl ./target
 *
 * Emits:
 *   1. Header line per process launch:
 *      {"fn":"__meta__","exe":"...","pid":123,"load_bias":"0x555555554000"}
 *   2. One JSON object per intercepted comparison:
 *      {"fn":"memcmp","len":16,"a":"...","b":"...","ret":0,"pc":"0x..."}
 *      `a`/`b` are lowercase hex (each independently bounded up to 64 bytes so a
 *      1-byte probe against a 32-byte secret still captures all 32 bytes of the secret
 *      without reading past the 1-byte buffer); `pc` is the caller return address.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int (*real_memcmp)(const void *, const void *, size_t);
static int (*real_strcmp)(const char *, const char *);
static int (*real_strncmp)(const char *, const char *, size_t);
static int (*real_strcasecmp)(const char *, const char *);
static int (*real_strncasecmp)(const char *, const char *, size_t);
static int cmp_fd = -1;
static pthread_mutex_t cmp_mu = PTHREAD_MUTEX_INITIALIZER;

static size_t bound_strlen(const void *p, size_t cap) {
    if (!p) return 0;
    const char *s = (const char *)p;
    size_t i = 0;
    while (i < cap && s[i]) i++;
    return i;
}

static void hex64(char *dst, const unsigned char *src, size_t n) {
    static const char *H = "0123456789abcdef";
    size_t m = n < 64 ? n : 64;
    for (size_t i = 0; i < m; i++) {
        dst[i * 2] = H[src[i] >> 4];
        dst[i * 2 + 1] = H[src[i] & 15];
    }
    dst[m * 2] = 0;
}

static void emit_pair(const char *fn, const void *a, size_t na, const void *b, size_t nb,
                      size_t reported_len, int ret, void *ret_pc) {
    if (cmp_fd < 0) return;
    char ba[130] = {0}, bb[130] = {0};
    if (na > 0) hex64(ba, (const unsigned char *)a, na);
    if (nb > 0) hex64(bb, (const unsigned char *)b, nb);
    char buf[448];
    int k = snprintf(buf, sizeof buf,
                     "{\"fn\":\"%s\",\"len\":%zu,\"a\":\"%s\",\"b\":\"%s\",\"ret\":%d,"
                     "\"pc\":\"0x%zx\"}\n",
                     fn, reported_len, ba, bb, ret, (size_t)ret_pc);
    if (k <= 0) return;
    size_t wlen = (size_t)k < sizeof(buf) ? (size_t)k : sizeof(buf) - 1;
    pthread_mutex_lock(&cmp_mu);
    ssize_t ignored = write(cmp_fd, buf, wlen);
    (void)ignored;
    pthread_mutex_unlock(&cmp_mu);
}

static void json_escape(char *dst, size_t cap, const char *src) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c >= 0x20) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = 0;
}

static int find_main_bias_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    if (info->dlpi_name == NULL || info->dlpi_name[0] == '\0') {
        *(size_t *)data = (size_t)info->dlpi_addr;
        return 1;
    }
    return 0;
}

static void emit_meta(void) {
    if (cmp_fd < 0) return;
    char exe[512] = {0};
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n <= 0) strcpy(exe, "?");
    size_t load_bias = 0;
    dl_iterate_phdr(find_main_bias_cb, &load_bias);
    char esc[1100];
    json_escape(esc, sizeof esc, exe);
    char buf[1280];
    int k = snprintf(buf, sizeof buf,
                     "{\"fn\":\"__meta__\",\"exe\":\"%s\",\"pid\":%ld,\"load_bias\":\"0x%zx\"}\n",
                     esc, (long)getpid(), load_bias);
    if (k > 0) {
        size_t wlen = (size_t)k < sizeof(buf) ? (size_t)k : sizeof(buf) - 1;
        pthread_mutex_lock(&cmp_mu);
        ssize_t ignored = write(cmp_fd, buf, wlen);
        (void)ignored;
        pthread_mutex_unlock(&cmp_mu);
    }
}

__attribute__((constructor)) static void cmp_init(void) {
    real_memcmp = dlsym(RTLD_NEXT, "memcmp");
    real_strcmp = dlsym(RTLD_NEXT, "strcmp");
    real_strncmp = dlsym(RTLD_NEXT, "strncmp");
    real_strcasecmp = dlsym(RTLD_NEXT, "strcasecmp");
    real_strncasecmp = dlsym(RTLD_NEXT, "strncasecmp");
    const char *p = getenv("PI_CMP_LOG");
    if (p && p[0]) {
        cmp_fd = open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        emit_meta();
    }
}

int memcmp(const void *a, const void *b, size_t n) {
    if (!real_memcmp) real_memcmp = dlsym(RTLD_NEXT, "memcmp");
    int r = real_memcmp(a, b, n);
    emit_pair("memcmp", a, n, b, n, n, r, __builtin_return_address(0));
    return r;
}

int strcmp(const char *a, const char *b) {
    if (!real_strcmp) real_strcmp = dlsym(RTLD_NEXT, "strcmp");
    int r = real_strcmp(a, b);
    size_t na = bound_strlen(a, 4096), nb = bound_strlen(b, 4096);
    size_t rep = na > nb ? na : nb;
    emit_pair("strcmp", a, na, b, nb, rep, r, __builtin_return_address(0));
    return r;
}

int strncmp(const char *a, const char *b, size_t n) {
    if (!real_strncmp) real_strncmp = dlsym(RTLD_NEXT, "strncmp");
    int r = real_strncmp(a, b, n);
    size_t na = bound_strlen(a, n), nb = bound_strlen(b, n);
    emit_pair("strncmp", a, na, b, nb, n, r, __builtin_return_address(0));
    return r;
}

int strcasecmp(const char *a, const char *b) {
    if (!real_strcasecmp) real_strcasecmp = dlsym(RTLD_NEXT, "strcasecmp");
    int r = real_strcasecmp(a, b);
    size_t na = bound_strlen(a, 4096), nb = bound_strlen(b, 4096);
    size_t rep = na > nb ? na : nb;
    emit_pair("strcasecmp", a, na, b, nb, rep, r, __builtin_return_address(0));
    return r;
}

int strncasecmp(const char *a, const char *b, size_t n) {
    if (!real_strncasecmp) real_strncasecmp = dlsym(RTLD_NEXT, "strncasecmp");
    int r = real_strncasecmp(a, b, n);
    size_t na = bound_strlen(a, n), nb = bound_strlen(b, n);
    emit_pair("strncasecmp", a, na, b, nb, n, r, __builtin_return_address(0));
    return r;
}
