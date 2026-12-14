#include "DemoOwnerRunLoop.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool discoveryGranted;
static bool sourceRan;

static void checkDefaultMode(void) {
    assert(CFRunLoopGetCurrent() == CFRunLoopGetMain());
    CFStringRef mode = CFRunLoopCopyCurrentMode(CFRunLoopGetMain());
    assert(mode && CFEqual(mode, kCFRunLoopDefaultMode));
    CFRelease(mode);
}

static void performSource(void *info) {
    (void)info;
    assert(discoveryGranted);
    checkDefaultMode();
    sourceRan = true;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const bool withoutSource = strcmp(argv[1], "granted-no-source") == 0;
    discoveryGranted = withoutSource || strcmp(argv[1], "granted") == 0;
    if (!discoveryGranted && strcmp(argv[1], "legacy") != 0) return 2;

    CFRunLoopRef loop = CFRunLoopGetMain();
    CFRunLoopSourceRef source = NULL;
    if (!withoutSource) {
        CFRunLoopSourceContext context = {.perform = performSource};
        source = CFRunLoopSourceCreate(kCFAllocatorDefault, 0, &context);
        assert(source);
        CFRunLoopAddSource(loop, source, kCFRunLoopDefaultMode);
        assert(CFRunLoopContainsSource(loop, source, kCFRunLoopDefaultMode));
    }

    dispatch_queue_t queue = dispatch_get_main_queue();
    __attribute__((objc_precise_lifetime)) dispatch_source_t timer =
        dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    assert(timer);
    dispatch_source_set_event_handler(timer, ^{
        if (discoveryGranted) checkDefaultMode();
        if (discoveryGranted && !withoutSource && !sourceRan) return;
        assert(sourceRan == (discoveryGranted && !withoutSource));
        if (source) {
            CFRunLoopRemoveSource(loop, source, kCFRunLoopDefaultMode);
            CFRelease(source);
        }
        printf("demo-owner run loop %s: OK\n", argv[1]);
        exit(0);
    });
    /* Arm from a real queued task so success requires it and a later timer turn. */
    dispatch_async(queue, ^{
        if (discoveryGranted) checkDefaultMode();
        if (source) {
            CFRunLoopSourceSignal(source);
            CFRunLoopWakeUp(loop);
        }
        dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC),
                                  20 * NSEC_PER_MSEC, NSEC_PER_MSEC);
        dispatch_resume(timer);
    });
    demo_owner_run_main(discoveryGranted);
}
