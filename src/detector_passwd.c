#include <string.h>
#include <stdlib.h>
#include "detector.h"

static int match_path(const char *path) {
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return !strcmp(base, "passwd") || !strcmp(base, "shadow");
}

static int scan(const char *path, FILE *out) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        /* strip newline */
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

detector_t detector_passwd_shadow = { "passwd_shadow", match_path, scan };
