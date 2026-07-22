#define _XOPEN_SOURCE 700
#include <ftw.h>
#include <stdio.h>
#include "detector.h"
#include "walker.h"

static FILE *g_output = NULL;

static int visit(const char *path, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)sb; (void)ftwbuf;
    if (typeflag != FTW_F) return 0; /* regular files only */

    for (int i = 0; i < n_detectors; i++) {
        if (all_detectors[i]->match_path(path)) {
            all_detectors[i]->scan(path, g_output);
        }
    }
    return 0;
}

int walk_tree(const char *root, FILE *out) {
    g_output = out;
    /* FTW_PHYS: don't follow symlinks (avoid escaping the extracted tree
       via absolute symlinks that firmware filesystems often contain) */
    return nftw(root, visit, 32, FTW_PHYS);
}
