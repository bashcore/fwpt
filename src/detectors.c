#include "fwpt.h"
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <math.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

/* ---------- PASSWD / SHADOW ---------- */
static int match_passwd(const char *path) {
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return !strcmp(base, "passwd") || !strcmp(base, "shadow");
}

static int scan_passwd(const char *path, FILE *out) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\n")] = '\0';
        char *saveptr = NULL;
        char *user = strtok_r(line, ":", &saveptr);
        char *pass = strtok_r(NULL, ":", &saveptr);
        if (!user || !pass) continue;

        if (strlen(pass) > 1 && strcmp(pass, "*") && strcmp(pass, "!") && strcmp(pass, "!!")) {
            fprintf(out, "[CRED] %s: user=%s hash_or_pass=%s\n", path, user, pass);
        }
    }
    fclose(f);
    return 0;
}

detector_t detector_passwd_shadow = { "passwd_shadow", match_passwd, scan_passwd };

/* ---------- PRIVATE KEYS ---------- */
static int match_privkeys(const char *path) {
    (void)path;
    return 1;  /* all files are candidates, filter in scan */
}

static const char *key_markers[] = {
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    NULL
};

static int scan_privkeys(const char *path, FILE *out) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    if (st.st_size <= 0 || st.st_size > 65536) return 0;

    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) { fclose(f); return -1; }

    size_t n = fread(buf, 1, (size_t)st.st_size, f);
    buf[n] = '\0';
    fclose(f);

    for (int i = 0; key_markers[i]; i++) {
        if (memmem(buf, n, key_markers[i], strlen(key_markers[i]))) {
            fprintf(out, "[PRIVKEY] %s: found %s\n", path, key_markers[i]);
        }
    }

    free(buf);
    return 0;
}

detector_t detector_privkeys = { "privkeys", match_privkeys, scan_privkeys };

/* ---------- KNOWN CONFIGS ---------- */
static const char *known_names[] = {
    "wpa_supplicant.conf",
    ".htpasswd",
    "dropbear_rsa_host_key",
    "dropbear_dss_host_key",
    "dropbear_ecdsa_host_key",
    "shadow-",
    NULL
};

static int match_known_configs(const char *path) {
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    for (int i = 0; known_names[i]; i++) {
        if (!strcmp(base, known_names[i])) return 1;
    }
    size_t len = strlen(base);
    if (len > 5 && !strcmp(base + len - 5, ".conf")) return 1;
    if (len > 4 && !strcmp(base + len - 4, ".cfg")) return 1;
    if (len > 4 && !strcmp(base + len - 4, ".ini")) return 1;
    return 0;
}

static const char *stristr(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    for (; *hay; hay++) {
        if (strncasecmp(hay, needle, nlen) == 0) return hay;
    }
    return NULL;
}

static const char *config_patterns[] = {
    "password=", "passwd=", "pwd=", "secret=", "api_key=", "apikey=",
    "token=", "psk=", "psk =", NULL
};

static int scan_known_configs(const char *path, FILE *out) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[1024];
    int lineno = 0;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        line[strcspn(line, "\n")] = '\0';
        if (line[0] == '#' || line[0] == ';') continue;

        for (int i = 0; config_patterns[i]; i++) {
            const char *hit = stristr(line, config_patterns[i]);
            if (hit) {
                fprintf(out, "[CONFIG] %s:%d: %s\n", path, lineno, line);
                break;
            }
        }
    }
    fclose(f);
    return 0;
}

detector_t detector_known_configs = { "known_configs", match_known_configs, scan_known_configs };

/* ---------- ENTROPY ---------- */
static int match_entropy(const char *path) {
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

static int is_monotonic_ramp(const unsigned char *buf, size_t len) {
    size_t ascending = 0;
    for (size_t i = 1; i < len; i++) {
        if (buf[i] == buf[i - 1] + 1) ascending++;
    }
    return ascending > (len * 3) / 4;
}

#define WIN 32
#define ENTROPY_THRESHOLD 4.5

static int scan_entropy(const char *path, FILE *out) {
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
        if (!looks_like_secret(data + off, WIN)) continue;
        if (is_monotonic_ramp(data + off, WIN)) continue;
        double h = shannon_entropy(data + off, WIN);
        if (h > ENTROPY_THRESHOLD) {
            fprintf(out, "[ENTROPY] %s @0x%zx entropy=%.2f sample=\"%.*s\"\n",
                    path, off, h, (int)WIN, data + off);
            hits++;
            if (hits >= 20) break;
        }
    }

    munmap(map, size);
    close(fd);
    return 0;
}

detector_t detector_entropy = { "entropy", match_entropy, scan_entropy };

/* ---------- REGISTRY ---------- */
detector_t *all_detectors[] = {
    &detector_passwd_shadow,
    &detector_privkeys,
    &detector_known_configs,
    &detector_entropy,
};

const int n_detectors = sizeof(all_detectors) / sizeof(all_detectors[0]);
