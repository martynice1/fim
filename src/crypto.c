#include "crypto.h"
#include <CommonCrypto/CommonDigest.h>
#include <stdio.h>

void bytes_to_hex(const unsigned char *in, size_t in_len, char *out_hex) {
    static const char *hex = "0123456789abcdef";
    for (size_t i = 0; i < in_len; i++) {
        out_hex[i * 2 + 0] = hex[(in[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = hex[in[i] & 0xF];
    }
    out_hex[in_len * 2] = '\0';
}

int sha256_file_hex(const char *path, char out_hex[65]) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);

    unsigned char buf[64 * 1024];
    size_t n = 0;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }

    if (ferror(f)) {
        fclose(f);
        return -1;
    }

    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    fclose(f);

    bytes_to_hex(digest, CC_SHA256_DIGEST_LENGTH, out_hex);
    return 0;
}
