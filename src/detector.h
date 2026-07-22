#ifndef DETECTOR_H
#define DETECTOR_H

#include <stdio.h>

typedef struct {
    const char *name;
    int (*match_path)(const char *path);
    int (*scan)(const char *path, FILE *out);
} detector_t;

extern detector_t detector_passwd_shadow;
extern detector_t detector_privkeys;
extern detector_t detector_known_configs;
extern detector_t detector_entropy;

extern detector_t *all_detectors[];
extern const int n_detectors;

#endif
