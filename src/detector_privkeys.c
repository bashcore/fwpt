#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include "detector.h"

/* This detector applies to every regular file (match_path always true);
   the real filtering happens in scan() by looking for known key headers. */
static int match_path(const char *path) {
    (void)path;
    return 1;
}

static const char *markers[] = {
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    NULL
};

static int scan(const char *path, FILE *out) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    /* skip huge files (binaries, images) - keys live in small text files */
    if (st.st_size <= 0 || st.st_size > 65536) return 0;

    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) { fclose(f); return -1; }

    size_t n = fread(buf, 1, (size_t)st.st_size, f);
    buf[n] = '\0';
    fclose(f);

    for (int i = 0; markers[i]; i++) {
        if (memmem(buf, n, markers[i], strlen(markers[i]))) {
            fprintf(out, "[PRIVKEY] %s: found %s\n", path, markers[i]);
        }
    }

    free(buf);
    return 0;
}

detector_t detector_privkeys = { "privkeys", match_path, scan };
