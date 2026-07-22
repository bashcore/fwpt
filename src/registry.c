#include "detector.h"

detector_t *all_detectors[] = {
    &detector_passwd_shadow,
    &detector_privkeys,
    &detector_known_configs,
    &detector_entropy,
};

const int n_detectors = sizeof(all_detectors) / sizeof(all_detectors[0]);
