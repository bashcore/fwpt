#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "detector.h"

/* Applies to ELF binaries and any file without a recognizable text/markup
   extension. Text/code/markup formats (JS, CSS, SVG, JSON, ucode, etc.)
   are dense, printable, and legitimately high-entropy (minified code,
   font glyph tables, charset conversion tables) without containing any
   secret - so they're excluded outright rather than relying on the
   entropy score alone to sort them out. */
static int match_path(const char *path) {
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    size_t len = strlen(base);
    static const char *skip_ext[] = {
        ".conf", ".cfg", ".ini", ".txt", ".md", ".sh",
        ".js", ".css", ".svg", ".json", ".uc", ".html", ".htm",
        ".map", ".woff", ".woff2", ".ttf", ".xml", ".csv", ".py", ".lua",
        ".crt", ".pem", ".cer", ".der",
        NULL
    };
    for (int i = 0; skip_ext[i]; i++) {
        size_t elen = strlen(skip_ext[i]);
        if (len > elen && !strcmp(base + len - elen, skip_ext[i])) return 0;
    }
    /* Package managers store their own public signing keys and checksum
       DBs on-device (apk: /lib/apk/db/, opkg: /etc/opkg/keys/) - these are
       high-entropy base64/binary by nature but are meant to be public,
       never a secret. */
    static const char *skip_path_substr[] = {
        "/lib/apk/db/", "/etc/opkg/keys/", NULL
    };
    for (int i = 0; skip_path_substr[i]; i++) {
        if (strstr(path, skip_path_substr[i])) return 0;
    }
    return 1;
}

static double shannon_entropy(const unsigned char *buf, size_t len) {
    size_t freq[256] = {0};
    for (size_t i = 0; i < len; i++) freq[buf[i]]++;
    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (!freq[i]) continue;
        double p = (double)freq[i] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

/* A real secret embedded as text (API key, token, base64 blob, hex hash)
   uses ONLY the base64/hex alphabet - no spaces, no punctuation, no
   braces/semicolons. Minified JS/CSS/code reaches similar entropy but is
   full of punctuation and spaces, so requiring a strict alphabet filters
   it out without needing to understand the file format. */
static int is_candidate_charset(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' ||
           c == '-' || c == '_';
}

static int looks_like_secret(const unsigned char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (!is_candidate_charset(buf[i])) return 0;
    }
    return 1;
}

/* Charset/lookup tables (e.g. nls_cp437.ko) store the full printable
   range in ascending order - reject runs that are just a monotonic ramp,
   since that's a table, not a token. */
static int is_monotonic_ramp(const unsigned char *buf, size_t len) {
    size_t ascending = 0;
    for (size_t i = 1; i < len; i++) {
        if (buf[i] == buf[i - 1] + 1) ascending++;
    }
    return ascending > (len * 3) / 4; /* mostly consecutive bytes */
}

#define WIN 32
#define ENTROPY_THRESHOLD 4.5

static int scan(const char *path, FILE *out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size == 0) { close(fd); return 0; }

    void *map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) { close(fd); return -1; }

    const unsigned char *data = (const unsigned char *)map;
    size_t size = (size_t)st.st_size;
    int hits = 0;

    for (size_t off = 0; off + WIN < size; off += WIN) {
        if (!looks_like_secret(data + off, WIN)) continue;   /* not base64/hex-shaped */
        if (is_monotonic_ramp(data + off, WIN)) continue;    /* charset/lookup table */
        double h = shannon_entropy(data + off, WIN);
        if (h > ENTROPY_THRESHOLD) {
            fprintf(out, "[ENTROPY] %s @0x%zx entropy=%.2f sample=\"%.*s\"\n",
                    path, off, h, (int)WIN, data + off);
            hits++;
            if (hits >= 20) break; /* cap noisy files */
        }
    }

    munmap(map, size);
    close(fd);
    return 0;
}

detector_t detector_entropy = { "entropy", match_path, scan };
