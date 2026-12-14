#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <stdbool.h>

__attribute__((noreturn)) static inline void demo_owner_run_main(bool discovery_granted) {
    /* On Darwin the default main run loop also services the dispatch main
     * queue, including before MobileWiFi has scheduled a source. */
    if (discovery_granted) CFRunLoopRun();

    /* Keep the original queue alive if the run loop returns unexpectedly. */
    dispatch_main();
}
