#import <UIKit/UIKit.h>
#import "../theos/OHCAppleSpeakerSink.h"
#include <stdio.h>
#include <stdlib.h>

static void check(BOOL result, int line) {
    if (result) return;
    fprintf(stderr, "SPEAKER_APPLE_RENDER_FAILED line=%d\n", line);
    exit(EXIT_FAILURE);
}
#define CHECK(expr) check((expr), __LINE__)

static OHCAudioResult offer(OHCAppleSpeakerSink *sink, uint64_t ticket, OHCAudioRoute route,
        OHCAudioEncoding encoding, const uint8_t *bytes, size_t length) {
    return [sink offerGeneration:7 ticket:ticket lane:5 route:route encoding:encoding
                           rate:48000 channels:2 bytes:bytes length:length];
}

static BOOL renderHasSignal(AVAudioEngine *engine, AVAudioPCMBuffer *render) {
    CHECK([engine renderOffline:1024 toBuffer:render error:NULL] == AVAudioEngineManualRenderingStatusSuccess);
    CHECK(render.frameLength == 1024 && render.floatChannelData != NULL);
    for (AVAudioFrameCount frame = 0; frame < render.frameLength; ++frame)
        if (render.floatChannelData[0][frame] > 0.05f) return YES;
    return NO;
}

static void runFixture(void) {
    AVAudioEngine *engine = [[AVAudioEngine alloc] init];
    AVAudioFormat *format = [[AVAudioFormat alloc] initStandardFormatWithSampleRate:48000 channels:2];
    CHECK([engine enableManualRenderingMode:AVAudioEngineManualRenderingModeOffline format:format
                          maximumFrameCount:1024 error:NULL]);
    OHCAppleSpeakerSink *sink = [[OHCAppleSpeakerSink alloc] initWithGeneration:7 engine:engine];
    CHECK([sink beginGeneration:7 ticket:1]);
    uint8_t pcm[1024 * 4];
    for (unsigned index = 0; index < sizeof(pcm); index += 2) {
        pcm[index] = 0;
        pcm[index + 1] = 0x40;
    }
    /* Synthetic AAC-LC stereo silence, one frame at 48 kHz. */
    const uint8_t adts[] = {0xff, 0xf1, 0x4c, 0x80, 0x01, 0xbf, 0xfc, 0x21, 0x10, 0x04, 0x60, 0x8c, 0x1c};
    CHECK(offer(sink, 1, OHC_AUDIO_MEDIA, OHC_AUDIO_PCM16_LE, pcm, sizeof(pcm)) == OHC_AUDIO_COPIED);
    CHECK(offer(sink, 1, OHC_AUDIO_NAVIGATION, OHC_AUDIO_ADTS, adts, sizeof(adts)) == OHC_AUDIO_COPIED);
    memset(pcm, 0, sizeof(pcm));
    CHECK([sink pump]);
    /* Decode failure retires the lane and rejects this next packet. */
    CHECK(offer(sink, 1, OHC_AUDIO_NAVIGATION, OHC_AUDIO_ADTS, adts, sizeof(adts)) == OHC_AUDIO_COPIED);
    AVAudioPCMBuffer *render = [[AVAudioPCMBuffer alloc] initWithPCMFormat:engine.manualRenderingFormat frameCapacity:1024];
    CHECK(renderHasSignal(engine, render));
    [sink endGeneration:7 ticket:1 lane:5 route:OHC_AUDIO_MEDIA];
    CHECK(offer(sink, 1, OHC_AUDIO_MEDIA, OHC_AUDIO_PCM16_LE, pcm, sizeof(pcm)) == OHC_AUDIO_REJECTED);
    CHECK([sink pump]);
    CHECK(!renderHasSignal(engine, render));
    [sink endGeneration:7 ticket:1];
    CHECK(!engine.isRunning && [sink beginGeneration:7 ticket:2]);
    CHECK(offer(sink, 1, OHC_AUDIO_NAVIGATION, OHC_AUDIO_ADTS, adts, sizeof(adts)) == OHC_AUDIO_REJECTED);
    CHECK(offer(sink, 2, OHC_AUDIO_NAVIGATION, OHC_AUDIO_ADTS, adts, sizeof(adts)) == OHC_AUDIO_COPIED);
    CHECK([sink pump]);
    [[NSNotificationCenter defaultCenter] postNotificationName:AVAudioEngineConfigurationChangeNotification object:engine];
    CHECK(![sink pump]);
    [sink close];
    [sink close];
    CHECK(!engine.isRunning && ![sink beginGeneration:7 ticket:3]);
    puts("SPEAKER_APPLE_RENDER_OK");
    exit(EXIT_SUCCESS);
}

@interface OHCSpeakerFixtureDelegate : UIResponder <UIApplicationDelegate>
@end
@implementation OHCSpeakerFixtureDelegate
- (BOOL)application:(__unused UIApplication *)app didFinishLaunchingWithOptions:(__unused NSDictionary *)options {
    dispatch_async(dispatch_get_main_queue(), ^{ runFixture(); });
    return YES;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass([OHCSpeakerFixtureDelegate class])); }
}
