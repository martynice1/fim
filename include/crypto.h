#pragma once
#include <stddef.h>

void bytes_to_hex(const unsigned char *in, size_t in_len, char *out_hex);
int sha256_file_hex(const char *path, char out_hex[65]);
