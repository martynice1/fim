#define _POSIX_C_SOURCE 200809L

#include "fim.h"
#include "crypto.h"

#include <CommonCrypto/CommonHMAC.h>
#include <fts.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <strings.h>

typedef struct {
    char *path;      // relative path from root
    char hash[65];   // sha256 hex
    long long size;
    long long mtime;
} record_t;

typedef struct {
    record_t *items;
    size_t len;
    size_t cap;
} recvec_t;

static void vec_init(recvec_t *v) { v->items = NULL; v->len = 0; v->cap = 0; }

static void vec_free(recvec_t *v) {
    for (size_t i = 0; i < v->len; i++) free(v->items[i].path);
    free(v->items);
    v->items = NULL; v->len = 0; v->cap = 0;
}

static int vec_push(recvec_t *v, const record_t *r) {
    if (v->len == v->cap) {
        size_t ncap = (v->cap == 0) ? 256 : v->cap * 2;
        record_t *ni = (record_t *)realloc(v->items, ncap * sizeof(record_t));
        if (!ni) return -1;
        v->items = ni;
        v->cap = ncap;
    }
    v->items[v->len++] = *r; // shallow copy (path already malloc'd)
    return 0;
}

static int cmp_record_path(const void *a, const void *b) {
    const record_t *ra = (const record_t *)a;
    const record_t *rb = (const record_t *)b;
    return strcmp(ra->path, rb->path);
}

static int is_excluded_name(const char *name) {
    // keep this small & practical
    if (strcmp(name, ".git") == 0) return 1;
    if (strcmp(name, ".DS_Store") == 0) return 1;
    return 0;
}

static char *dup_rel_path(const char *abs_root, const char *abs_path) {
    size_t rlen = strlen(abs_root);
    if (strncmp(abs_root, abs_path, rlen) != 0) return NULL;

    const char *p = abs_path + rlen;
    if (*p == '/') p++;

    return strdup((*p) ? p : ".");
}

static char *realpath_or_die(const char *p) {
    char *rp = realpath(p, NULL);
    return rp; // caller checks NULL
}

static int scan_dir(const char *abs_root, const char *exclude_abs_path_or_null, recvec_t *out) {
    char *paths[2] = { (char *)abs_root, NULL };
    FTS *fts = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (!fts) return -1;

    FTSENT *ent = NULL;
    while ((ent = fts_read(fts)) != NULL) {
        if (ent->fts_info == FTS_D) {
            const char *name = ent->fts_name;
            if (is_excluded_name(name)) {
                fts_set(fts, ent, FTS_SKIP);
                continue;
            }
        }

        if (ent->fts_info != FTS_F) continue;                 // regular files only
        if (!ent->fts_statp || !S_ISREG(ent->fts_statp->st_mode)) continue;

        if (exclude_abs_path_or_null && strcmp(ent->fts_path, exclude_abs_path_or_null) == 0) {
            continue;
        }

        record_t r;
        memset(&r, 0, sizeof(r));

        r.path = dup_rel_path(abs_root, ent->fts_path);
        if (!r.path) { fts_close(fts); return -1; }

        if (sha256_file_hex(ent->fts_path, r.hash) != 0) {
            free(r.path);
            // unreadable file => treat as error (you can change this to "skip + warn")
            fts_close(fts);
            return -1;
        }

        r.size  = (long long)ent->fts_statp->st_size;
        r.mtime = (long long)ent->fts_statp->st_mtime;

        if (vec_push(out, &r) != 0) {
            free(r.path);
            fts_close(fts);
            return -1;
        }
    }

    fts_close(fts);
    return 0;
}

static void hmac_write_line(FILE *f, CCHmacContext *hctx_or_null, const char *line) {
    size_t n = strlen(line);
    if (hctx_or_null) CCHmacUpdate(hctx_or_null, line, n);
    fwrite(line, 1, n, f);
}

static int baseline_has_signature(const char *baseline_path) {
    FILE *f = fopen(baseline_path, "rb");
    if (!f) return 0;

    char *line = NULL;
    size_t cap = 0;
    int signed_baseline = 0;

    while (getline(&line, &cap, f) != -1) {
        if (strncmp(line, "# hmac-sha256 ", 14) == 0) {
            signed_baseline = 1;
            break;
        }
    }
    free(line);
    fclose(f);
    return signed_baseline;
}

static char *get_key_for_verify(void) {
    const char *env = getenv("FIM_KEY");
    if (env && env[0]) return strdup(env);

    // Simple prompt (echoed). If you want no-echo, we can upgrade this later.
    // For now: recommend using FIM_KEY env var.
    fprintf(stderr, "Enter FIM_KEY (will be echoed). Tip: use env FIM_KEY=... instead.\n> ");
    fflush(stderr);

    char buf[1024];
    if (!fgets(buf, sizeof(buf), stdin)) return NULL;
    buf[strcspn(buf, "\r\n")] = 0;
    return strdup(buf);
}
static char *split_tab(char **s) {
    if (!s || !*s) return NULL;
    char *start = *s;
    char *tab = strchr(start, '\t');
    if (tab) {
        *tab = '\0';
        *s = tab + 1;
    } else {
        *s = NULL;
    }
    return start;
}

static int load_baseline(const char *baseline_path, recvec_t *out, int *out_signed) {
    *out_signed = baseline_has_signature(baseline_path);

    char *key = NULL;
    CCHmacContext hctx;
    int hmac_on = 0;

    if (*out_signed) {
        key = get_key_for_verify();
        if (!key || !key[0]) { free(key); return -1; }
        CCHmacInit(&hctx, kCCHmacAlgSHA256, key, strlen(key));
        hmac_on = 1;
    }

    FILE *f = fopen(baseline_path, "rb");
    if (!f) { free(key); return -1; }

    char *line = NULL;
    size_t cap = 0;

    char expected_hmac_hex[65] = {0};

    while (getline(&line, &cap, f) != -1) {
        if (*out_signed && strncmp(line, "# hmac-sha256 ", 14) == 0) {
            // signature line itself is NOT included in the HMAC
            const char *hex = line + 14;
            while (*hex == ' ') hex++;
            strncpy(expected_hmac_hex, hex, 64);
            expected_hmac_hex[64] = '\0';
            expected_hmac_hex[strcspn(expected_hmac_hex, "\r\n")] = 0;
            break;
        }

        if (hmac_on) CCHmacUpdate(&hctx, line, strlen(line));

        if (line[0] == '#') continue;

        // record line: path \t hash \t size \t mtime
        char *p = line;
        char *path  = split_tab(&p);
	char *hash  = split_tab(&p);
	char *size  = split_tab(&p);
	char *mtime = split_tab(&p);

        if (!path || !hash || !size || !mtime) continue;

        // strip newline from mtime
        mtime[strcspn(mtime, "\r\n")] = 0;

        record_t r;
        memset(&r, 0, sizeof(r));
        r.path = strdup(path);
        strncpy(r.hash, hash, 64);
        r.hash[64] = '\0';
        r.size = atoll(size);
        r.mtime = atoll(mtime);

        if (!r.path || vec_push(out, &r) != 0) {
            free(r.path);
            free(line);
            fclose(f);
            free(key);
            return -1;
        }
    }

    free(line);
    fclose(f);

    if (*out_signed) {
        unsigned char mac[CC_SHA256_DIGEST_LENGTH];
        CCHmacFinal(&hctx, mac);

        char actual_hex[65];
        bytes_to_hex(mac, CC_SHA256_DIGEST_LENGTH, actual_hex);

        if (strcasecmp(actual_hex, expected_hmac_hex) != 0) {
            fprintf(stderr, "Baseline HMAC verification FAILED.\n");
            free(key);
            return -1;
        }
    }

    free(key);
    return 0;
}

static int compare_and_report(recvec_t *base, recvec_t *cur) {
    qsort(base->items, base->len, sizeof(record_t), cmp_record_path);
    qsort(cur->items,  cur->len,  sizeof(record_t), cmp_record_path);

    size_t i = 0, j = 0;
    int changes = 0;

    while (i < base->len || j < cur->len) {
        if (i < base->len && j < cur->len) {
            int c = strcmp(base->items[i].path, cur->items[j].path);
            if (c == 0) {
                if (strcmp(base->items[i].hash, cur->items[j].hash) != 0) {
                    printf("M\t%s\n", base->items[i].path);
                    changes = 1;
                }
                i++; j++;
            } else if (c < 0) {
                printf("D\t%s\n", base->items[i].path);
                changes = 1;
                i++;
            } else {
                printf("A\t%s\n", cur->items[j].path);
                changes = 1;
                j++;
            }
        } else if (i < base->len) {
            printf("D\t%s\n", base->items[i].path);
            changes = 1;
            i++;
        } else {
            printf("A\t%s\n", cur->items[j].path);
            changes = 1;
            j++;
        }
    }

    return changes ? 1 : 0;
}

int fim_init(const char *root_dir, const char *baseline_path, int sign_baseline) {
    char *abs_root = realpath_or_die(root_dir);
    if (!abs_root) {
        fprintf(stderr, "Could not resolve root directory.\n");
        return 2;
    }

    recvec_t cur;
    vec_init(&cur);

    if (scan_dir(abs_root, NULL, &cur) != 0) {
        fprintf(stderr, "Scan failed (permissions/unreadable file?).\n");
        free(abs_root);
        vec_free(&cur);
        return 2;
    }

    qsort(cur.items, cur.len, sizeof(record_t), cmp_record_path);

    FILE *f = fopen(baseline_path, "wb");
    if (!f) {
        fprintf(stderr, "Could not open baseline for writing.\n");
        free(abs_root);
        vec_free(&cur);
        return 2;
    }

    CCHmacContext hctx;
    int hmac_on = 0;
    const char *key_env = getenv("FIM_KEY");

    if (sign_baseline) {
        if (!key_env || !key_env[0]) {
            fprintf(stderr, "To sign baseline, set env FIM_KEY first.\n");
            fclose(f);
            free(abs_root);
            vec_free(&cur);
            return 2;
        }
        CCHmacInit(&hctx, kCCHmacAlgSHA256, key_env, strlen(key_env));
        hmac_on = 1;
    }

    char line[4096];
    snprintf(line, sizeof(line), "# fim-baseline v1\n");
    hmac_write_line(f, hmac_on ? &hctx : NULL, line);

    snprintf(line, sizeof(line), "# root: %s\n", abs_root);
    hmac_write_line(f, hmac_on ? &hctx : NULL, line);

    snprintf(line, sizeof(line), "# created_utc_epoch: %lld\n", (long long)time(NULL));
    hmac_write_line(f, hmac_on ? &hctx : NULL, line);

    for (size_t i = 0; i < cur.len; i++) {
        // record format: path \t sha256 \t size \t mtime
        snprintf(line, sizeof(line), "%s\t%s\t%lld\t%lld\n",
                 cur.items[i].path, cur.items[i].hash, cur.items[i].size, cur.items[i].mtime);
        hmac_write_line(f, hmac_on ? &hctx : NULL, line);
    }

    if (hmac_on) {
        unsigned char mac[CC_SHA256_DIGEST_LENGTH];
        CCHmacFinal(&hctx, mac);

        char mac_hex[65];
        bytes_to_hex(mac, CC_SHA256_DIGEST_LENGTH, mac_hex);

        snprintf(line, sizeof(line), "# hmac-sha256 %s\n", mac_hex);
        // signature line is not part of HMAC, so pass NULL
        hmac_write_line(f, NULL, line);
    }

    fclose(f);
    free(abs_root);
    vec_free(&cur);

    return 0;
}

int fim_check(const char *root_dir, const char *baseline_path) {
    char *abs_root = realpath_or_die(root_dir);
    if (!abs_root) {
        fprintf(stderr, "Could not resolve root directory.\n");
        return 2;
    }

    recvec_t base;
    vec_init(&base);
    int signed_baseline = 0;

    if (load_baseline(baseline_path, &base, &signed_baseline) != 0) {
        fprintf(stderr, "Failed to load/verify baseline.\n");
        free(abs_root);
        vec_free(&base);
        return 2;
    }

    char *exclude_abs = realpath(baseline_path, NULL); // exists in check mode
    recvec_t cur;
    vec_init(&cur);

    if (scan_dir(abs_root, exclude_abs, &cur) != 0) {
        fprintf(stderr, "Scan failed (permissions/unreadable file?).\n");
        free(exclude_abs);
        free(abs_root);
        vec_free(&base);
        vec_free(&cur);
        return 2;
    }

    int rc = compare_and_report(&base, &cur);

    free(exclude_abs);
    free(abs_root);
    vec_free(&base);
    vec_free(&cur);

    return rc;
}
