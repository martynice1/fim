#include "fim.h"
#include <stdio.h>
#include <string.h>

static void usage(void) {
    printf("File Integrity Monitor (C, macOS)\n\n");
    printf("Usage:\n");
    printf("  fim init  <dir> <baseline.txt> [--sign]\n");
    printf("  fim check <dir> <baseline.txt>\n\n");
    printf("Notes:\n");
    printf("  - To sign a baseline: set env FIM_KEY before running init --sign\n");
    printf("    Example: FIM_KEY='mysecret' ./fim init ./demo baseline.txt --sign\n");
    printf("  - If baseline is signed, fim check will prompt (or use FIM_KEY env).\n");
    printf("Output codes:\n");
    printf("  0 = no changes, 1 = changes found, 2 = error\n");
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(); return 2; }

    if (strcmp(argv[1], "init") == 0) {
        if (argc < 4) { usage(); return 2; }
        int sign = 0;
        if (argc >= 5 && strcmp(argv[4], "--sign") == 0) sign = 1;
        return fim_init(argv[2], argv[3], sign);
    }

    if (strcmp(argv[1], "check") == 0) {
        if (argc < 4) { usage(); return 2; }
        return fim_check(argv[2], argv[3]);
    }

    usage();
    return 2;
}
