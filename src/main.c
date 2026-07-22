#include <stdio.h>
#include <string.h>
#include "walker.h"

static void usage(const char *prog) {
    fprintf(stderr,
        "fwpt - firmware pentest toolkit\n\n"
        "Usage:\n"
        "  %s creds <extracted_root_dir> [-o output.txt]\n\n"
        "Modules 'extract', 'fingerprint', 'diff', 'fuzz' not implemented yet.\n",
        prog);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }

    const char *cmd = argv[1];

    if (strcmp(cmd, "creds") == 0) {
        const char *root = argv[2];
        FILE *out = stdout;

        if (argc >= 5 && strcmp(argv[3], "-o") == 0) {
            out = fopen(argv[4], "w");
            if (!out) {
                perror("fopen");
                return 1;
            }
        }

        fprintf(stderr, "[*] scanning %s ...\n", root);
        int rc = walk_tree(root, out);
        if (out != stdout) fclose(out);

        if (rc != 0) {
            fprintf(stderr, "[!] walk failed (is the path valid?)\n");
            return 1;
        }
        fprintf(stderr, "[*] done.\n");
        return 0;
    }

    fprintf(stderr, "[!] unknown or unimplemented command: %s\n", cmd);
    usage(argv[0]);
    return 1;
}
