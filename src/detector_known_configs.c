#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include "detector.h"

static const char *known_names[] = {
    "wpa_supplicant.conf",
    ".htpasswd",
    "dropbear_rsa_host_key",
    "dropbear_dss_host_key",
    "dropbear_ecdsa_host_key",
    "shadow-",
    NULL
};

static int match_path(const char *path) {
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    for (int i = 0; known_names[i]; i++) {
        if (!strcmp(base, known_names[i])) return 1;
    }
    /* also catch generic *.conf / *.cfg / *.ini which may hold plaintext creds */
    size_t len = strlen(base);
    if (len > 5 && !strcmp(base + len - 5, ".conf")) return 1;
    if (len > 4 && !strcmp(base + len - 4, ".cfg")) return 1;
    if (len > 4 && !strcmp(base + len - 4, ".ini")) return 1;
    return 0;
}

/* case-insensitive substring search */
static const char *stristr(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    for (; *hay; hay++) {
        if (strncasecmp(hay, needle, nlen) == 0) return hay;
    }
    return NULL;
}

static const char *patterns[] = {
    "password=", "passwd=", "pwd=", "secret=", "api_key=", "apikey=",
    "token=", "psk=", "psk =", NULL
};

static int scan(const char *path, FILE *out) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[1024];
    int lineno = 0;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        line[strcspn(line, "\n")] = '\0';
        if (line[0] == '#' || line[0] == ';') continue; /* skip comments */

        for (int i = 0; patterns[i]; i++) {
            const char *hit = stristr(line, patterns[i]);
            if (hit) {
                fprintf(out, "[CONFIG] %s:%d: %s\n", path, lineno, line);
                break; /* one report per line is enough */
            }
        }
    }
    fclose(f);
    return 0;
}

detector_t detector_known_configs = { "known_configs", match_path, scan };
