#include "ScanFixedLauncherForeground.h"

/* The deployment link cannot supply either of the original endpoints. */
bool ohc_native_authority_take_launcher_foreground(ohc_native_authority *a,
    const ohc_start_role_pin *pin,ohc_fixed_launcher_foreground_input *out) {
    (void)a;(void)pin;(void)out;return false;
}
