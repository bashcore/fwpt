#ifndef FWPT_H
#define FWPT_H

#include <stdio.h>

/* Detector structure */
typedef struct {
    const char *name;
    int (*match_path)(const char *path);
    int (*scan)(const char *path, FILE *out);
} detector_t;

/* Extern declarations for detectors */
extern detector_t detector_passwd_shadow;
extern detector_t detector_privkeys;
extern detector_t detector_known_configs;
extern detector_t detector_entropy;

/* Registry array */
extern detector_t *all_detectors[];
extern const int n_detectors;

/* Walker function */
int walk_tree(const char *root, FILE *out);

#endif
