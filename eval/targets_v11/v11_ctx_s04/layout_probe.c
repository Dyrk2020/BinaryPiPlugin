/* v11_ctx_s04: runtime offset probe, built against pi_layout.h. */
#include <stddef.h>
#include <stdio.h>
#include "pi_layout.h"

int main(void) {
    printf("__size__ %zu\n", sizeof(pi_ctx));
    printf("hdr.salt %zu %zu\n",
           (size_t)(offsetof(pi_ctx, hdr) + offsetof(pi_hdr, salt)),
           sizeof(((pi_ctx *)0)->hdr.salt));
    printf("hdr.reserved %zu %zu\n",
           (size_t)(offsetof(pi_ctx, hdr) + offsetof(pi_hdr, reserved)),
           sizeof(((pi_ctx *)0)->hdr.reserved));
    printf("node.magic %zu %zu\n",
           (size_t)(offsetof(pi_ctx, node) + offsetof(pi_node, magic)),
           sizeof(((pi_ctx *)0)->node.magic));
    printf("node.version %zu %zu\n",
           (size_t)(offsetof(pi_ctx, node) + offsetof(pi_node, version)),
           sizeof(((pi_ctx *)0)->node.version));
    printf("node.mode %zu %zu\n",
           (size_t)(offsetof(pi_ctx, node) + offsetof(pi_node, mode)),
           sizeof(((pi_ctx *)0)->node.mode));
    printf("node.pad %zu %zu\n",
           (size_t)(offsetof(pi_ctx, node) + offsetof(pi_node, pad)),
           sizeof(((pi_ctx *)0)->node.pad));
    printf("node.len %zu %zu\n",
           (size_t)(offsetof(pi_ctx, node) + offsetof(pi_node, len)),
           sizeof(((pi_ctx *)0)->node.len));
    printf("node.payload %zu %zu\n",
           (size_t)(offsetof(pi_ctx, node) + offsetof(pi_node, payload)),
           sizeof(((pi_ctx *)0)->node.payload));
    printf("node.cb %zu %zu\n",
           (size_t)(offsetof(pi_ctx, node) + offsetof(pi_node, cb)),
           sizeof(((pi_ctx *)0)->node.cb));
    printf("node.flags %zu %zu\n",
           (size_t)(offsetof(pi_ctx, node) + offsetof(pi_node, flags)),
           sizeof(((pi_ctx *)0)->node.flags));
    return 0;
}
