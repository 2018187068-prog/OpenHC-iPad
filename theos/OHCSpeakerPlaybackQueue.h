#ifndef OHC_SPEAKER_PLAYBACK_QUEUE_H
#define OHC_SPEAKER_PLAYBACK_QUEUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Serialized by the owning receiver. Slots keep closed-lane tombstones until
 * ticket retirement. Completion identities are never reused within an owner. */
enum { OHC_AUDIO_LANES = 4, OHC_AUDIO_PACKETS = 4, OHC_AUDIO_BYTES = 8192,
       OHC_AUDIO_FRAMES = 2048, OHC_AUDIO_CHANNELS = 2, OHC_AUDIO_LOOKAHEAD = 2 };
typedef enum { OHC_AUDIO_MEDIA, OHC_AUDIO_NAVIGATION } OHCAudioRoute;
typedef enum { OHC_AUDIO_PCM16_LE, OHC_AUDIO_PCM16_BE, OHC_AUDIO_ADTS } OHCAudioEncoding;
typedef enum { OHC_AUDIO_REJECTED, OHC_AUDIO_COPIED, OHC_AUDIO_DROPPED } OHCAudioResult;
typedef struct { size_t length; uint8_t bytes[OHC_AUDIO_BYTES]; } OHCAudioPacket;
typedef struct {
    bool used, ended;
    int64_t lane;
    OHCAudioRoute route;
    OHCAudioEncoding encoding;
    unsigned rate, channels, head, count;
    unsigned scheduled;
    uint64_t inFlight[OHC_AUDIO_LOOKAHEAD];
    OHCAudioPacket packets[OHC_AUDIO_PACKETS];
} OHCAudioLane;
typedef struct {
    uint64_t generation, ticket, serial;
    bool active, closed;
    OHCAudioLane lanes[OHC_AUDIO_LANES];
} OHCAudioQueue;

static inline bool ohc_audio_active(const OHCAudioQueue *queue, uint64_t generation, uint64_t ticket) {
    return !queue->closed && queue->active && queue->generation == generation && queue->ticket == ticket;
}

static inline bool ohc_audio_begin(OHCAudioQueue *queue, uint64_t generation, uint64_t ticket) {
    if (queue->closed || queue->active || !generation || queue->generation != generation || ticket <= queue->ticket)
        return false;
    queue->ticket = ticket;
    queue->active = true;
    return true;
}

static inline void ohc_audio_end_ticket(OHCAudioQueue *queue) {
    memset(queue->lanes, 0, sizeof(queue->lanes));
    queue->active = false;
}

static inline void ohc_audio_close(OHCAudioQueue *queue) {
    ohc_audio_end_ticket(queue);
    queue->closed = true;
}

static inline OHCAudioLane *ohc_audio_find(OHCAudioQueue *queue, int64_t lane, OHCAudioRoute route) {
    for (unsigned i = 0; i < OHC_AUDIO_LANES; ++i) {
        OHCAudioLane *slot = &queue->lanes[i];
        if (slot->used && slot->lane == lane && slot->route == route) return slot;
    }
    return NULL;
}

static inline void ohc_audio_end_lane(OHCAudioLane *lane) {
    memset(lane->packets, 0, sizeof(lane->packets));
    lane->count = lane->head = 0;
    lane->scheduled = 0;
    memset(lane->inFlight, 0, sizeof(lane->inFlight));
    lane->ended = true;
}

static inline OHCAudioLane *ohc_audio_unused(OHCAudioQueue *queue, int64_t lane, OHCAudioRoute route) {
    for (unsigned i = 0; i < OHC_AUDIO_LANES; ++i) {
        OHCAudioLane *slot = &queue->lanes[i];
        if (slot->used) continue;
        slot->used = true;
        slot->lane = lane;
        slot->route = route;
        return slot;
    }
    return NULL;
}

static inline OHCAudioLane *ohc_audio_retire_lane(OHCAudioQueue *queue, int64_t lane, OHCAudioRoute route) {
    if (route != OHC_AUDIO_MEDIA && route != OHC_AUDIO_NAVIGATION) return NULL;
    OHCAudioLane *slot = ohc_audio_find(queue, lane, route);
    if (!slot) slot = ohc_audio_unused(queue, lane, route);
    if (!slot || slot->ended) return NULL;
    ohc_audio_end_lane(slot);
    return slot;
}

/* One AAC-LC raw block per ADTS frame. Return its raw payload offset. */
static inline size_t ohc_audio_adts(const uint8_t *bytes, size_t length, unsigned rate, unsigned channels) {
    static const unsigned rates[] = {96000, 88200, 64000, 48000, 44100, 32000, 24000,
                                    22050, 16000, 12000, 11025, 8000, 7350};
    if (length < 7 || bytes[0] != 0xff || (bytes[1] & 0xfe) != 0xf0 || (bytes[2] >> 6) != 1 ||
        (bytes[6] & 3) != 0) return 0;
    const unsigned frequency = (bytes[2] >> 2) & 15;
    const unsigned configuration = ((bytes[2] & 1u) << 2) | (bytes[3] >> 6);
    const size_t frameBytes = ((size_t)(bytes[3] & 3u) << 11) | ((size_t)bytes[4] << 3) | (bytes[5] >> 5);
    const size_t header = bytes[1] & 1u ? 7 : 9;
    return frequency < sizeof(rates) / sizeof(*rates) && rates[frequency] == rate && configuration == channels &&
           frameBytes == length && length > header ? header : 0;
}

static inline float ohc_audio_pcm_sample(const uint8_t *bytes, OHCAudioEncoding encoding) {
    const unsigned low = encoding == OHC_AUDIO_PCM16_BE ? 1 : 0;
    const unsigned raw = (unsigned)bytes[low] | ((unsigned)bytes[1 - low] << 8);
    return (float)(raw < 32768u ? (int)raw : (int)raw - 65536) / 32768.0f;
}

static inline OHCAudioResult ohc_audio_offer(OHCAudioQueue *queue, uint64_t generation, uint64_t ticket,
        int64_t lane, OHCAudioRoute route, OHCAudioEncoding encoding, unsigned rate, unsigned channels,
        const uint8_t *bytes, size_t length) {
    if (!ohc_audio_active(queue, generation, ticket) || (route != OHC_AUDIO_MEDIA && route != OHC_AUDIO_NAVIGATION) ||
        channels < 1 || channels > OHC_AUDIO_CHANNELS || rate < 8000 || rate > 96000 ||
        !bytes || !length || length > OHC_AUDIO_BYTES) return OHC_AUDIO_REJECTED;
    const size_t stride = 2 * channels;
    switch (encoding) {
        case OHC_AUDIO_PCM16_LE:
        case OHC_AUDIO_PCM16_BE:
            if (length % stride || length / stride > OHC_AUDIO_FRAMES) return OHC_AUDIO_REJECTED;
            break;
        case OHC_AUDIO_ADTS:
            if (!ohc_audio_adts(bytes, length, rate, channels)) return OHC_AUDIO_REJECTED;
            break;
        default: return OHC_AUDIO_REJECTED;
    }
    OHCAudioLane *slot = ohc_audio_find(queue, lane, route);
    if (!slot) {
        slot = ohc_audio_unused(queue, lane, route);
        if (!slot) return OHC_AUDIO_DROPPED;
        slot->encoding = encoding;
        slot->rate = rate;
        slot->channels = channels;
    }
    if (slot->ended || slot->encoding != encoding || slot->rate != rate || slot->channels != channels)
        return OHC_AUDIO_REJECTED;
    if (slot->count == OHC_AUDIO_PACKETS) return OHC_AUDIO_DROPPED;
    OHCAudioPacket *packet = &slot->packets[(slot->head + slot->count) % OHC_AUDIO_PACKETS];
    memcpy(packet->bytes, bytes, length);
    packet->length = length;
    ++slot->count;
    return OHC_AUDIO_COPIED;
}

static inline uint64_t ohc_audio_schedule(OHCAudioQueue *queue, OHCAudioLane *lane) {
    if (!queue->active || lane->ended || !lane->count || lane->scheduled >= OHC_AUDIO_LOOKAHEAD || queue->serial == UINT64_MAX) return 0;
    memset(&lane->packets[lane->head], 0, sizeof(OHCAudioPacket));
    lane->head = (lane->head + 1) % OHC_AUDIO_PACKETS;
    --lane->count;
    return lane->inFlight[lane->scheduled++] = ++queue->serial;
}

static inline bool ohc_audio_complete(OHCAudioQueue *queue, unsigned index, uint64_t generation,
                                     uint64_t ticket, uint64_t serial) {
    if (!ohc_audio_active(queue, generation, ticket) || index >= OHC_AUDIO_LANES || !serial) return false;
    OHCAudioLane *lane = &queue->lanes[index];
    if (!lane->scheduled || lane->inFlight[0] != serial) return false;
    --lane->scheduled;
    for (unsigned i = 0; i < lane->scheduled; ++i) lane->inFlight[i] = lane->inFlight[i + 1];
    lane->inFlight[lane->scheduled] = 0;
    return true;
}
#endif
