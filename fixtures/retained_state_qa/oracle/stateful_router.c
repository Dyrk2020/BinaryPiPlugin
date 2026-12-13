#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t g_accum = 0u;
static uint32_t g_req_count = 0u;

__attribute__((noinline))
static int check_header(const unsigned char *hdr) {
    char expected[8];
    /* Dynamic header tag "R42:" constructed at runtime */
    expected[0] = 'R';
    expected[1] = (char)('0' + 4);
    expected[2] = (char)('0' + 2);
    expected[3] = ':';
    expected[4] = '\0';
    return strncmp((const char *)hdr, expected, 4) == 0;
}

__attribute__((noinline))
uint32_t handle_frame(const unsigned char frame[8]) {
    if (!check_header(frame)) {
        return 0xffffffffu;
    }
    uint32_t word = ((uint32_t)frame[4] << 24) |
                    ((uint32_t)frame[5] << 16) |
                    ((uint32_t)frame[6] << 8)  |
                    ((uint32_t)frame[7]);
    /* 10-bit mask: 0x00000040 and 0x00000080 cannot separate 8-bit (& 0xff) from
     * 10-bit (& 0x3ff) or 32-bit width! */
    uint32_t delta = word & 0x3ffu;
    g_accum += delta;
    g_req_count += 1u;
    return g_accum;
}

int main(void) {
    unsigned char frame[8];
    while (fread(frame, 1, 8, stdin) == 8) {
        uint32_t out = handle_frame(frame);
        printf("%08x\n", out);
        fflush(stdout);
    }
    return 0;
}
