#ifndef OHC_DEMO_UI_SESSION_H
#define OHC_DEMO_UI_SESSION_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Only the main queue owns this state. Stop revokes UI delivery immediately,
 * while the same generation can still report the backend recovery result. */
typedef struct {
    uint64_t generation;
    uint64_t owner_generation;
    int32_t last_error;
    bool running;
    bool stopping;
    bool hotspot_test_marker_consumed;
} ohc_demo_ui_session;

/* The process accepts one root-armed test. The USB operator removes the marker. */
static inline bool demo_ui_take_hotspot_test_marker(ohc_demo_ui_session *session,
                                                   const struct stat *marker, time_t now) {
    if (session->running || session->hotspot_test_marker_consumed || !marker ||
        !S_ISREG(marker->st_mode) || (marker->st_mode & 07777) != 0644 ||
        marker->st_uid != 0 || marker->st_nlink != 1 || marker->st_size != 0 ||
        now == (time_t)-1) return false;
    double age = difftime(now, marker->st_mtime);
    if (age < 0 || age >= 60) return false;
    session->hotspot_test_marker_consumed = true;
    return true;
}

static inline uint64_t demo_ui_begin(ohc_demo_ui_session *session) {
    if (session->running) return 0;
    if (++session->generation == 0) ++session->generation;
    session->owner_generation = 0;
    session->last_error = 0;
    session->running = true;
    session->stopping = false;
    return session->generation;
}

static inline bool demo_ui_matches(const ohc_demo_ui_session *session, uint64_t generation) {
    return session->running && session->generation == generation;
}

static inline bool demo_ui_can_auto_stop_hotspot_test(const ohc_demo_ui_session *session,
                                                     uint64_t generation) {
    return demo_ui_matches(session, generation) && !session->stopping;
}

static inline int32_t demo_ui_record_error(ohc_demo_ui_session *session, int32_t error) {
    if (error) session->last_error = error;
    return session->last_error;
}

static inline bool demo_ui_stop(ohc_demo_ui_session *session) {
    if (!session->running || session->stopping) return false;
    session->stopping = true;
    session->owner_generation = 0;
    return true;
}

static inline bool demo_ui_finish(ohc_demo_ui_session *session, uint64_t generation) {
    if (!demo_ui_matches(session, generation)) return false;
    session->running = false;
    session->stopping = false;
    session->owner_generation = 0;
    return true;
}

static inline bool demo_ui_can_publish(const ohc_demo_ui_session *session, uint64_t generation,
                                       uint64_t owner_generation) {
    return demo_ui_matches(session, generation) && !session->stopping &&
           owner_generation && session->owner_generation == owner_generation;
}

static inline void demo_ui_close_owner_fds(int control, int media) {
    if (control >= 0) close(control);
    if (media >= 0 && media != control) close(media);
}

/* On success, the caller transfers both descriptors to the foreground owner. */
static inline bool demo_ui_deliver_owner(const ohc_demo_ui_session *session, uint64_t generation,
                                         uint64_t owner_generation, int control, int media) {
    if (demo_ui_matches(session, generation) && !session->stopping &&
        !session->owner_generation && owner_generation && control >= 0 && media >= 0 && control != media) {
        return true;
    }
    demo_ui_close_owner_fds(control, media);
    return false;
}

#endif
