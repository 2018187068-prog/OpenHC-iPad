#import "OHCAppleSpeakerSink.h"
#import <AudioToolbox/AudioToolbox.h>
#include <stdatomic.h>

/* AVFoundation may invoke completions during stop. They only mark a private
 * receipt and never lock, call the owner, retain the sink, or enqueue work. */
@interface OHCSpeakerReceipt : NSObject {
@public
    atomic_bool done;
    uint64_t serial;
}
@end
@implementation OHCSpeakerReceipt
- (instancetype)init {
    if ((self = [super init])) atomic_init(&done, false);
    return self;
}
@end

typedef struct {
    const uint8_t *bytes;
    uint8_t retained[OHC_AUDIO_BYTES];
    UInt32 length, channels;
    AudioStreamPacketDescription packet;
    bool sent;
} OHCAACInput;

@interface OHCSpeakerPlayer : NSObject {
@public
    AudioConverterRef decoder;
    OHCAACInput source;
    OHCSpeakerReceipt *receipts[OHC_AUDIO_LOOKAHEAD];
}
@property(nonatomic, strong) AVAudioPlayerNode *node;
@property(nonatomic, strong) AVAudioFormat *format;
@end
@implementation OHCSpeakerPlayer
- (void)dealloc { if (decoder) AudioConverterDispose(decoder); }
@end

static const OSStatus OHC_AAC_INPUT_EMPTY = -71001;

static OSStatus supplyAAC(AudioConverterRef converter, UInt32 *packets, AudioBufferList *buffers,
                           AudioStreamPacketDescription **description, void *context) {
    (void)converter;
    OHCAACInput *input = context;
    if (input->sent || !*packets) {
        *packets = 0;
        return OHC_AAC_INPUT_EMPTY;
    }
    memcpy(input->retained, input->bytes, input->length);
    input->packet.mDataByteSize = input->length;
    input->sent = true;
    *packets = 1;
    buffers->mNumberBuffers = 1;
    buffers->mBuffers[0] = (AudioBuffer){input->channels, input->length, input->retained};
    if (description) *description = &input->packet;
    return noErr;
}

static bool makeDecoder(OHCSpeakerPlayer *player, const OHCAudioLane *lane, const uint8_t *header) {
    const UInt32 stride = lane->channels * sizeof(float);
    AudioStreamBasicDescription input = {.mSampleRate = lane->rate, .mFormatID = kAudioFormatMPEG4AAC,
        .mFramesPerPacket = 1024, .mChannelsPerFrame = lane->channels};
    AudioStreamBasicDescription output = {.mSampleRate = lane->rate, .mFormatID = kAudioFormatLinearPCM,
        .mFormatFlags = kAudioFormatFlagsNativeFloatPacked, .mBytesPerPacket = stride,
        .mFramesPerPacket = 1, .mBytesPerFrame = stride, .mChannelsPerFrame = lane->channels, .mBitsPerChannel = 32};
    if (AudioConverterNew(&input, &output, &player->decoder) != noErr) return false;
    const unsigned frequency = (header[2] >> 2) & 15;
    const uint8_t asc[] = {(uint8_t)((2u << 3) | (frequency >> 1)),
                           (uint8_t)(((frequency & 1u) << 7) | (lane->channels << 3))};
    return AudioConverterSetProperty(player->decoder, kAudioConverterDecompressionMagicCookie,
                                     sizeof(asc), asc) == noErr;
}

static AVAudioPCMBuffer *prepareBuffer(OHCSpeakerPlayer *player, const OHCAudioLane *lane) {
    const OHCAudioPacket *packet = &lane->packets[lane->head];
    if (lane->encoding != OHC_AUDIO_ADTS) {
        const AVAudioFrameCount frames = (AVAudioFrameCount)(packet->length / (2 * lane->channels));
        AVAudioPCMBuffer *buffer = [[AVAudioPCMBuffer alloc] initWithPCMFormat:player.format frameCapacity:frames];
        if (!buffer.floatChannelData) return nil;
        buffer.frameLength = frames;
        for (unsigned channel = 0; channel < lane->channels; ++channel)
            for (AVAudioFrameCount index = 0; index < frames; ++index)
                buffer.floatChannelData[channel][index] = ohc_audio_pcm_sample(
                    packet->bytes + 2 * (index * lane->channels + channel), lane->encoding);
        return buffer;
    }

    const size_t header = ohc_audio_adts(packet->bytes, packet->length, lane->rate, lane->channels);
    if (!header || (!player->decoder && !makeDecoder(player, lane, packet->bytes))) return nil;
    const UInt32 length = (UInt32)(packet->length - header);
    OHCAACInput *input = &player->source;
    input->bytes = packet->bytes + header;
    input->length = length;
    input->channels = lane->channels;
    input->sent = false;
    float decoded[1024 * OHC_AUDIO_CHANNELS];
    UInt32 frames = 1024;
    AudioBufferList output = {1, {{lane->channels, frames * lane->channels * sizeof(float), decoded}}};
    OSStatus status = AudioConverterFillComplexBuffer(player->decoder, supplyAAC, input, &frames, &output, NULL);
    input->bytes = NULL;
    if ((status != noErr && status != OHC_AAC_INPUT_EMPTY) || !input->sent || frames != 1024 ||
        output.mBuffers[0].mDataByteSize != frames * lane->channels * sizeof(float)) return nil;
    AVAudioPCMBuffer *buffer = [[AVAudioPCMBuffer alloc] initWithPCMFormat:player.format frameCapacity:frames];
    if (!buffer.floatChannelData) return nil;
    buffer.frameLength = frames;
    for (unsigned channel = 0; channel < lane->channels; ++channel)
        for (UInt32 index = 0; index < frames; ++index)
            buffer.floatChannelData[channel][index] = decoded[index * lane->channels + channel];
    return buffer;
}

@implementation OHCAppleSpeakerSink {
    OHCAudioQueue _queue;
    AVAudioEngine *_engine;
    OHCSpeakerPlayer *_players[OHC_AUDIO_LANES];
    OHCSpeakerReceipt *_invalidated;
    id _engineObserver;
}

- (instancetype)initWithGeneration:(uint64_t)generation {
    return [self initWithGeneration:generation engine:[[AVAudioEngine alloc] init]];
}

- (instancetype)initWithGeneration:(uint64_t)generation engine:(AVAudioEngine *)engine {
    if ((self = [super init])) {
        if (!generation || !engine || engine.isRunning) return nil;
        _queue.generation = generation;
        _engine = engine;
        _invalidated = [[OHCSpeakerReceipt alloc] init];
        OHCSpeakerReceipt *invalidated = _invalidated;
        _engineObserver = [[NSNotificationCenter defaultCenter]
            addObserverForName:AVAudioEngineConfigurationChangeNotification object:engine queue:nil
            usingBlock:^(__unused NSNotification *note) { atomic_store(&invalidated->done, true); }];
    }
    return self;
}

- (BOOL)isUsable {
    if (_queue.closed) return NO;
    if (atomic_load(&_invalidated->done)) {
        [self close];
        return NO;
    }
    return YES;
}

- (BOOL)isClosed { return _queue.closed; }

- (BOOL)beginGeneration:(uint64_t)generation ticket:(uint64_t)ticket {
    return [self isUsable] && ohc_audio_begin(&_queue, generation, ticket);
}

- (OHCAudioResult)offerGeneration:(uint64_t)generation ticket:(uint64_t)ticket lane:(int64_t)lane
    route:(OHCAudioRoute)route encoding:(OHCAudioEncoding)encoding rate:(unsigned)rate channels:(unsigned)channels
    bytes:(const uint8_t *)bytes length:(size_t)length {
    if (![self isUsable]) return OHC_AUDIO_REJECTED;
    return ohc_audio_offer(&_queue, generation, ticket, lane, route, encoding, rate, channels, bytes, length);
}

- (void)removePlayer:(unsigned)index {
    OHCSpeakerPlayer *player = _players[index];
    if (!player) return;
    _players[index] = nil;
    [player.node stop];
    [_engine detachNode:player.node];
}

- (OHCSpeakerPlayer *)playerForIndex:(unsigned)index lane:(const OHCAudioLane *)lane {
    if (_players[index]) return _players[index];
    OHCSpeakerPlayer *player = [[OHCSpeakerPlayer alloc] init];
    player.format = [[AVAudioFormat alloc] initStandardFormatWithSampleRate:lane->rate channels:lane->channels];
    player.node = [[AVAudioPlayerNode alloc] init];
    if (!player.format || !player.node) return nil;
    [_engine attachNode:player.node];
    _players[index] = player;
    [_engine connect:player.node to:_engine.mainMixerNode format:player.format];
    return player;
}

- (BOOL)pump {
    if (![self isUsable]) return NO;
    if (!_queue.active) return YES;
    @try {
        for (unsigned index = 0; index < OHC_AUDIO_LANES; ++index) {
            @autoreleasepool {
                OHCAudioLane *lane = &_queue.lanes[index];
                OHCSpeakerPlayer *player = _players[index];
                // Complete in queue order even if render callbacks become visible out of order.
                while (lane->scheduled) {
                    OHCSpeakerReceipt *previous = player ? player->receipts[0] : nil;
                    if (!previous || !atomic_load(&previous->done)) break;
                    if (!ohc_audio_complete(&_queue, index, _queue.generation, _queue.ticket, previous->serial)) {
                        [self close];
                        return NO;
                    }
                    for (unsigned i = 0; i < lane->scheduled; ++i) player->receipts[i] = player->receipts[i + 1];
                    player->receipts[lane->scheduled] = nil;
                }
                if (lane->ended || lane->scheduled >= OHC_AUDIO_LOOKAHEAD || !lane->count) continue;
                player = [self playerForIndex:index lane:lane];
                while (lane->scheduled < OHC_AUDIO_LOOKAHEAD && lane->count) {
                    AVAudioPCMBuffer *buffer = player ? prepareBuffer(player, lane) : nil;
                    if (!buffer) {
                        ohc_audio_end_lane(lane);
                        [self removePlayer:index];
                        break;
                    }
                    if (!_engine.isRunning && ![_engine startAndReturnError:NULL]) {
                        [self close];
                        return NO;
                    }
                    if (![self isUsable]) return NO;
                    OHCSpeakerReceipt *receipt = [[OHCSpeakerReceipt alloc] init];
                    receipt->serial = ohc_audio_schedule(&_queue, lane);
                    if (!receipt->serial) {
                        [self close];
                        return NO;
                    }
                    player->receipts[lane->scheduled - 1] = receipt;
                    [player.node scheduleBuffer:buffer completionCallbackType:AVAudioPlayerNodeCompletionDataRendered
                        completionHandler:^(__unused AVAudioPlayerNodeCompletionCallbackType type) {
                            atomic_store(&receipt->done, true);
                        }];
                }
                if (lane->scheduled && !player.node.isPlaying) [player.node play];
            }
        }
    } @catch (__unused NSException *exception) {
        [self close];
        return NO;
    }
    return [self isUsable];
}

- (void)endGeneration:(uint64_t)generation ticket:(uint64_t)ticket lane:(int64_t)lane route:(OHCAudioRoute)route {
    if (!ohc_audio_active(&_queue, generation, ticket)) return;
    OHCAudioLane *slot = ohc_audio_retire_lane(&_queue, lane, route);
    if (!slot) return;
    [self removePlayer:(unsigned)(slot - _queue.lanes)];
}

- (void)endGeneration:(uint64_t)generation ticket:(uint64_t)ticket {
    if (!ohc_audio_active(&_queue, generation, ticket)) return;
    ohc_audio_end_ticket(&_queue);
    for (unsigned index = 0; index < OHC_AUDIO_LANES; ++index) [self removePlayer:index];
    [_engine stop];
    [_engine reset];
}

- (void)close {
    if (_queue.closed) return;
    ohc_audio_close(&_queue);
    if (_engineObserver) [[NSNotificationCenter defaultCenter] removeObserver:_engineObserver];
    _engineObserver = nil;
    for (unsigned index = 0; index < OHC_AUDIO_LANES; ++index) [self removePlayer:index];
    [_engine stop];
    [_engine reset];
    _engine = nil;
}

- (void)dealloc { [self close]; }
@end
