/*
 * TraceLedger (pi-ida v0.3) — Native ptrace instruction-level compare tracer.
 *
 * Captures register- and memory-level comparisons (cmp, compiler-inlined -O2
 * memcmp xor/sub idioms, and 16-byte SSE2/AVX pcmpeqb/vpcmpeqb) that bypass
 * dynamic libc LD_PRELOAD interposition.
 *
 * Build: gcc -O2 -Wall -Wextra -Werror -o native/insn_cmp_tracer native/insn_cmp_tracer.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define AT_NULL 0
#define AT_PHDR 3
#define MAX_SITES 2048
#define MAX_WIDTH 32
#define DEFAULT_MAX_HITS 16

typedef enum {
    OP_NONE = 0,
    OP_REG = 1,
    OP_XMM = 2,
    OP_IMM = 3,
    OP_MEM = 4
} op_kind_t;

typedef struct {
    op_kind_t kind;
    int reg_id;
    int idx_reg_id;
    int shift_bits;
    int scale;
    int64_t disp;
    uint8_t imm_bytes[MAX_WIDTH];
    size_t size;
} operand_spec_t;

typedef struct {
    uint64_t vaddr;
    uint64_t rt_addr;
    size_t insn_len;
    size_t width;
    char label[32];
    operand_spec_t op0;
    operand_spec_t op1;
    uint8_t orig_byte;
    int armed;
    int hits;
} cmp_site_t;

static cmp_site_t g_sites[MAX_SITES];
static size_t g_num_sites = 0;
static uint64_t g_e_phoff = 0x40;

static uint64_t get_gpr(const struct user_regs_struct *r, int reg_id) {
    switch (reg_id) {
        case 0: return r->rax;
        case 1: return r->rbx;
        case 2: return r->rcx;
        case 3: return r->rdx;
        case 4: return r->rsi;
        case 5: return r->rdi;
        case 6: return r->rbp;
        case 7: return r->rsp;
        case 8: return r->r8;
        case 9: return r->r9;
        case 10: return r->r10;
        case 11: return r->r11;
        case 12: return r->r12;
        case 13: return r->r13;
        case 14: return r->r14;
        case 15: return r->r15;
        default: return 0;
    }
}

static int read_child_mem(pid_t pid, uint64_t addr, uint8_t *buf, size_t len) {
    if (len == 0 || addr == 0) return -1;
    struct iovec local_iov = { .iov_base = buf, .iov_len = len };
    struct iovec remote_iov = { .iov_base = (void *)(uintptr_t)addr, .iov_len = len };
    ssize_t n = process_vm_readv(pid, &local_iov, 1, &remote_iov, 1, 0);
    if (n == (ssize_t)len) return 0;

    /* Fallback to PTRACE_PEEKDATA word-by-word */
    size_t off = 0;
    while (off < len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(addr + off), NULL);
        if (word == -1 && errno != 0) return -1;
        size_t chunk = (len - off < sizeof(long)) ? (len - off) : sizeof(long);
        memcpy(buf + off, &word, chunk);
        off += chunk;
    }
    return 0;
}

static int poke_byte(pid_t pid, uint64_t addr, uint8_t new_byte, uint8_t *old_out) {
    uint64_t aligned = addr & ~(uint64_t)7ULL;
    size_t byte_idx = (size_t)(addr & 7ULL);
    errno = 0;
    long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(uintptr_t)aligned, NULL);
    if (word == -1 && errno != 0) return -1;
    uint8_t bytes[8];
    memcpy(bytes, &word, 8);
    if (old_out) *old_out = bytes[byte_idx];
    bytes[byte_idx] = new_byte;
    memcpy(&word, bytes, 8);
    if (ptrace(PTRACE_POKETEXT, pid, (void *)(uintptr_t)aligned, (void *)word) == -1) {
        return -1;
    }
    return 0;
}

static int parse_operand(const char *spec, operand_spec_t *out) {
    memset(out, 0, sizeof(*out));
    if (strncmp(spec, "R:", 2) == 0) {
        out->kind = OP_REG;
        unsigned int sz = 0;
        if (sscanf(spec + 2, "%d:%d:%u", &out->reg_id, &out->shift_bits, &sz) != 3) return -1;
        out->size = sz;
        return 0;
    }
    if (strncmp(spec, "X:", 2) == 0) {
        out->kind = OP_XMM;
        unsigned int sz = 16;
        if (sscanf(spec + 2, "%d:%u", &out->reg_id, &sz) != 2) return -1;
        out->size = sz <= MAX_WIDTH ? sz : MAX_WIDTH;
        return 0;
    }
    if (strncmp(spec, "I:", 2) == 0) {
        out->kind = OP_IMM;
        const char *colon = strchr(spec + 2, ':');
        if (!colon) return -1;
        size_t hex_len = (size_t)(colon - (spec + 2));
        unsigned int sz = 0;
        if (sscanf(colon + 1, "%u", &sz) != 1 || sz > MAX_WIDTH || hex_len != sz * 2) return -1;
        out->size = sz;
        for (size_t i = 0; i < sz; i++) {
            unsigned int byte_val = 0;
            if (sscanf(spec + 2 + i * 2, "%2x", &byte_val) != 1) return -1;
            out->imm_bytes[i] = (uint8_t)byte_val;
        }
        return 0;
    }
    if (strncmp(spec, "M:", 2) == 0) {
        out->kind = OP_MEM;
        long long disp_ll = 0;
        unsigned int sz = 0;
        if (sscanf(spec + 2, "%d:%d:%d:%lld:%u",
                   &out->reg_id, &out->idx_reg_id, &out->scale, &disp_ll, &sz) != 5) {
            return -1;
        }
        out->disp = (int64_t)disp_ll;
        out->size = sz <= MAX_WIDTH ? sz : MAX_WIDTH;
        return 0;
    }
    return -1;
}

static int load_sites(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\0') continue;
        if (strncmp(line, "HDR ", 4) == 0) {
            unsigned long long phoff = 0x40;
            if (sscanf(line + 4, "%llx", &phoff) == 1) {
                g_e_phoff = (uint64_t)phoff;
            }
            continue;
        }
        if (g_num_sites >= MAX_SITES) break;
        unsigned long long vaddr = 0;
        unsigned int ilen = 0, width = 0;
        char label[32] = {0};
        char s0[160] = {0}, s1[160] = {0};
        if (sscanf(line, "%llx %u %u %31s %159s %159s",
                   &vaddr, &ilen, &width, label, s0, s1) != 6) {
            continue;
        }
        if (width == 0 || width > MAX_WIDTH) continue;
        cmp_site_t *st = &g_sites[g_num_sites];
        memset(st, 0, sizeof(*st));
        st->vaddr = (uint64_t)vaddr;
        st->insn_len = ilen;
        st->width = width;
        snprintf(st->label, sizeof(st->label), "%s", label);
        if (parse_operand(s0, &st->op0) == 0 && parse_operand(s1, &st->op1) == 0) {
            g_num_sites++;
        }
    }
    fclose(fp);
    return 0;
}

static int eval_operand(
    pid_t pid,
    const cmp_site_t *site,
    const operand_spec_t *op,
    const struct user_regs_struct *regs,
    const struct user_fpregs_struct *fpregs,
    uint8_t *out_buf
) {
    memset(out_buf, 0, site->width);
    if (op->kind == OP_IMM) {
        memcpy(out_buf, op->imm_bytes, site->width);
        return 0;
    }
    if (op->kind == OP_REG) {
        uint64_t v = get_gpr(regs, op->reg_id) >> op->shift_bits;
        size_t copy_n = site->width <= 8 ? site->width : 8;
        memcpy(out_buf, &v, copy_n);
        return 0;
    }
    if (op->kind == OP_XMM) {
        if (op->reg_id < 0 || op->reg_id >= 16) return -1;
        const uint8_t *xmm_base = (const uint8_t *)fpregs->xmm_space;
        size_t copy_n = site->width <= 16 ? site->width : 16;
        memcpy(out_buf, xmm_base + (op->reg_id * 16), copy_n);
        return 0;
    }
    if (op->kind == OP_MEM) {
        uint64_t ea = 0;
        if (op->reg_id == -2) {
            /* RIP-relative: rip at instruction end = rt_addr + insn_len */
            ea = site->rt_addr + site->insn_len;
        } else if (op->reg_id >= 0) {
            ea = get_gpr(regs, op->reg_id);
        }
        if (op->idx_reg_id >= 0) {
            ea += get_gpr(regs, op->idx_reg_id) * (uint64_t)op->scale;
        }
        ea = (uint64_t)((int64_t)ea + op->disp);
        return read_child_mem(pid, ea, out_buf, site->width);
    }
    return -1;
}

static uint64_t resolve_load_bias(pid_t pid, uint64_t min_vaddr) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/auxv", (int)pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    uint64_t pair[2];
    uint64_t bias = 0;
    while (read(fd, pair, sizeof(pair)) == (ssize_t)sizeof(pair)) {
        if (pair[0] == AT_NULL) break;
        if (pair[0] == AT_PHDR) {
            if (pair[1] >= g_e_phoff + min_vaddr) {
                bias = pair[1] - g_e_phoff - min_vaddr;
            }
            break;
        }
    }
    close(fd);
    return bias;
}

static void write_hex(FILE *fp, const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        fprintf(fp, "%02x", buf[i]);
    }
}

static void write_escaped(FILE *fp, const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            fputc('\\', fp);
            fputc(c, fp);
        } else if (c >= 0x20 && c <= 0x7e) {
            fputc(c, fp);
        }
    }
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: %s <sites_file> <log_jsonl> <min_vaddr_hex> -- <prog> [args...]\n", argv[0]);
        return 2;
    }
    const char *sites_path = argv[1];
    const char *log_path = argv[2];
    uint64_t min_vaddr = strtoull(argv[3], NULL, 16);
    int prog_idx = 4;
    if (strcmp(argv[prog_idx], "--") == 0) prog_idx++;
    if (prog_idx >= argc) return 2;

    int max_hits = DEFAULT_MAX_HITS;
    const char *mh_env = getenv("PI_INSN_MAX_HITS");
    if (mh_env && atoi(mh_env) > 0) max_hits = atoi(mh_env);

    if (load_sites(sites_path) != 0) {
        fprintf(stderr, "failed to load sites from %s\n", sites_path);
        return 2;
    }

    FILE *log_fp = fopen(log_path, "a");
    if (!log_fp) {
        perror("fopen log_path");
        return 2;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        fclose(log_fp);
        return 2;
    }
    if (child == 0) {
        const char *child_preload = getenv("PI_CHILD_PRELOAD");
        if (child_preload && child_preload[0]) {
            setenv("LD_PRELOAD", child_preload, 1);
        }
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(127);
        execv(argv[prog_idx], &argv[prog_idx]);
        _exit(127);
    }

    int status = 0;
    if (waitpid(child, &status, 0) < 0 || !WIFSTOPPED(status)) {
        fclose(log_fp);
        return 1;
    }

    uint64_t load_bias = resolve_load_bias(child, min_vaddr);
    char real_exe[4096] = {0};
    if (!realpath(argv[prog_idx], real_exe)) {
        snprintf(real_exe, sizeof(real_exe), "%s", argv[prog_idx]);
    }

    fprintf(log_fp, "{\"fn\":\"__meta__\",\"exe\":\"");
    write_escaped(log_fp, real_exe);
    fprintf(log_fp, "\",\"pid\":%d,\"load_bias\":\"0x%llx\",\"tracer\":\"ptrace_insn\"}\n",
            (int)child, (unsigned long long)load_bias);
    fflush(log_fp);

    for (size_t i = 0; i < g_num_sites; i++) {
        g_sites[i].rt_addr = load_bias + g_sites[i].vaddr;
        if (poke_byte(child, g_sites[i].rt_addr, 0xCC, &g_sites[i].orig_byte) == 0) {
            g_sites[i].armed = 1;
        }
    }

    if (ptrace(PTRACE_CONT, child, NULL, NULL) != 0) {
        fclose(log_fp);
        return 1;
    }

    int exit_code = 0;
    while (waitpid(child, &status, 0) > 0) {
        if (WIFEXITED(status)) {
            exit_code = WEXITSTATUS(status);
            break;
        }
        if (WIFSIGNALED(status)) {
            exit_code = 128 + WTERMSIG(status);
            break;
        }
        if (!WIFSTOPPED(status)) continue;

        int sig = WSTOPSIG(status);
        if (sig != SIGTRAP) {
            if (ptrace(PTRACE_CONT, child, NULL, (void *)(uintptr_t)sig) != 0) break;
            continue;
        }

        struct user_regs_struct regs;
        if (ptrace(PTRACE_GETREGS, child, NULL, &regs) != 0) {
            if (ptrace(PTRACE_CONT, child, NULL, NULL) != 0) break;
            continue;
        }

        uint64_t hit_pc = regs.rip - 1;
        cmp_site_t *hit = NULL;
        for (size_t i = 0; i < g_num_sites; i++) {
            if (g_sites[i].armed && g_sites[i].rt_addr == hit_pc) {
                hit = &g_sites[i];
                break;
            }
        }

        if (!hit) {
            if (ptrace(PTRACE_CONT, child, NULL, NULL) != 0) break;
            continue;
        }

        /* Restore original instruction byte and rewind RIP */
        poke_byte(child, hit->rt_addr, hit->orig_byte, NULL);
        hit->armed = 0;
        regs.rip = hit->rt_addr;
        ptrace(PTRACE_SETREGS, child, NULL, &regs);

        struct user_fpregs_struct fpregs;
        memset(&fpregs, 0, sizeof(fpregs));
        ptrace(PTRACE_GETFPREGS, child, NULL, &fpregs);

        uint8_t buf_a[MAX_WIDTH], buf_b[MAX_WIDTH];
        if (eval_operand(child, hit, &hit->op0, &regs, &fpregs, buf_a) == 0 &&
            eval_operand(child, hit, &hit->op1, &regs, &fpregs, buf_b) == 0) {
            int cmp_ret = memcmp(buf_a, buf_b, hit->width);
            fprintf(log_fp, "{\"fn\":\"%s\",\"pc\":\"0x%llx\",\"len\":%zu,\"ret\":%d,\"a\":\"",
                    hit->label, (unsigned long long)hit->rt_addr, hit->width, cmp_ret);
            write_hex(log_fp, buf_a, hit->width);
            fprintf(log_fp, "\",\"b\":\"");
            write_hex(log_fp, buf_b, hit->width);
            fprintf(log_fp, "\"}\n");
        }

        hit->hits++;
        if (hit->hits < max_hits) {
            if (ptrace(PTRACE_SINGLESTEP, child, NULL, NULL) == 0) {
                int ss_status = 0;
                if (waitpid(child, &ss_status, 0) > 0 && WIFSTOPPED(ss_status)) {
                    if (poke_byte(child, hit->rt_addr, 0xCC, NULL) == 0) {
                        hit->armed = 1;
                    }
                    int fwd = WSTOPSIG(ss_status);
                    if (fwd == SIGTRAP) fwd = 0;
                    if (ptrace(PTRACE_CONT, child, NULL, (void *)(uintptr_t)fwd) != 0) break;
                    continue;
                }
            }
        }
        if (ptrace(PTRACE_CONT, child, NULL, NULL) != 0) break;
    }

    fflush(log_fp);
    fclose(log_fp);
    return exit_code;
}
