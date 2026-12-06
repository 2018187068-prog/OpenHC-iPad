#include "../theos/OHCSpeakerPlaybackQueue.h"
#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "SPEAKER_PLAYBACK_QUEUE_FAILED line=%d\n", __LINE__); return EXIT_FAILURE; \
} } while (0)

static OHCAudioResult offer(OHCAudioQueue *queue, uint64_t ticket, int lane, OHCAudioRoute route,
                            const uint8_t *bytes, size_t length) {
    return ohc_audio_offer(queue, 7, ticket, lane, route, OHC_AUDIO_PCM16_LE, 48000, 2, bytes, length);
}

int main(void) {
    OHCAudioQueue queue = {.generation = 7};
    uint8_t bytes[OHC_AUDIO_BYTES] = {0x00, 0x80, 0x00, 0x40};
    CHECK(!ohc_audio_begin(&queue, 8, 1));
    CHECK(ohc_audio_begin(&queue, 7, 1));
    CHECK(!ohc_audio_begin(&queue, 7, 2));
    CHECK(offer(&queue, 1, 5, OHC_AUDIO_MEDIA, bytes, sizeof(bytes)) == OHC_AUDIO_COPIED);
    CHECK(offer(&queue, 1, 5, OHC_AUDIO_NAVIGATION, bytes, 4) == OHC_AUDIO_COPIED);
    const OHCAudioPacket *media = &queue.lanes[0].packets[0], *navigation = &queue.lanes[1].packets[0];
    memset(bytes, 0, sizeof(bytes));
    CHECK(media->length == sizeof(bytes) && navigation->length == 4);
    CHECK(ohc_audio_pcm_sample(media->bytes, OHC_AUDIO_PCM16_LE) == -1.0f);
    CHECK(ohc_audio_pcm_sample(media->bytes + 2, OHC_AUDIO_PCM16_LE) == 0.5f);
    CHECK(ohc_audio_pcm_sample(navigation->bytes, OHC_AUDIO_PCM16_LE) == -1.0f);
    const uint8_t bigEndian[] = {0x80, 0x00};
    CHECK(ohc_audio_pcm_sample(bigEndian, OHC_AUDIO_PCM16_BE) == -1.0f);

    for (unsigned index = 1; index < OHC_AUDIO_PACKETS; ++index)
        CHECK(offer(&queue, 1, 5, OHC_AUDIO_MEDIA, bytes, sizeof(bytes)) == OHC_AUDIO_COPIED);
    CHECK(offer(&queue, 1, 5, OHC_AUDIO_MEDIA, bytes, sizeof(bytes)) == OHC_AUDIO_DROPPED);
    CHECK(media->bytes[1] == 0x80);
    CHECK(offer(&queue, 1, 6, OHC_AUDIO_MEDIA, bytes, 4) == OHC_AUDIO_COPIED);
    CHECK(offer(&queue, 1, 7, OHC_AUDIO_MEDIA, bytes, 4) == OHC_AUDIO_COPIED);
    CHECK(offer(&queue, 1, 8, OHC_AUDIO_MEDIA, bytes, 4) == OHC_AUDIO_DROPPED);
    CHECK(offer(&queue, 1, 6, OHC_AUDIO_MEDIA, bytes, 3) == OHC_AUDIO_REJECTED);

    const uint64_t previousMedia = ohc_audio_schedule(&queue, &queue.lanes[0]);
    const uint64_t previousNavigation = ohc_audio_schedule(&queue, &queue.lanes[1]);
    CHECK(previousMedia && previousNavigation && previousMedia != previousNavigation);
    const uint64_t secondMedia = ohc_audio_schedule(&queue, &queue.lanes[0]);
    CHECK(secondMedia && secondMedia != previousMedia && !ohc_audio_schedule(&queue, &queue.lanes[0]));
    CHECK(queue.lanes[0].count == OHC_AUDIO_PACKETS - 2 && media->length == 0 && media->bytes[1] == 0);
    CHECK(!ohc_audio_complete(&queue, 0, 7, 1, secondMedia));
    CHECK(ohc_audio_complete(&queue, 0, 7, 1, previousMedia));
    CHECK(queue.lanes[0].scheduled == 1 && queue.lanes[0].inFlight[0] == secondMedia);
    const uint64_t thirdMedia = ohc_audio_schedule(&queue, &queue.lanes[0]);
    CHECK(thirdMedia > secondMedia && queue.lanes[0].scheduled == OHC_AUDIO_LOOKAHEAD);
    ohc_audio_end_lane(&queue.lanes[0]);
    ohc_audio_end_lane(&queue.lanes[0]);
    CHECK(offer(&queue, 1, 5, OHC_AUDIO_MEDIA, bytes, 4) == OHC_AUDIO_REJECTED);
    CHECK(!ohc_audio_complete(&queue, 0, 7, 1, secondMedia));
    CHECK(!ohc_audio_complete(&queue, 0, 7, 1, thirdMedia));
    CHECK(ohc_audio_complete(&queue, 1, 7, 1, previousNavigation));
    CHECK(offer(&queue, 1, 5, OHC_AUDIO_NAVIGATION, bytes, 4) == OHC_AUDIO_COPIED);
    ohc_audio_end_ticket(&queue);
    CHECK(!ohc_audio_begin(&queue, 7, 1));
    CHECK(ohc_audio_begin(&queue, 7, 2));
    CHECK(offer(&queue, 1, 5, OHC_AUDIO_MEDIA, bytes, 4) == OHC_AUDIO_REJECTED);
    CHECK(offer(&queue, 2, 5, OHC_AUDIO_MEDIA, bytes, 4) == OHC_AUDIO_COPIED);
    const uint64_t nextMedia = ohc_audio_schedule(&queue, &queue.lanes[0]);
    CHECK(nextMedia && nextMedia != previousMedia);
    CHECK(!ohc_audio_complete(&queue, 0, 8, 2, nextMedia));
    CHECK(!ohc_audio_complete(&queue, 0, 7, 1, previousMedia));
    CHECK(!ohc_audio_complete(&queue, 0, 7, 2, previousMedia));
    CHECK(queue.lanes[0].inFlight[0] == nextMedia);

    /* AAC-LC, 48 kHz stereo, one block. Host only checks ADTS admission. */
    uint8_t adts[] = {0xff, 0xf1, 0x4c, 0x80, 0x01, 0xbf, 0xfc, 0x21, 0x10, 0x04, 0x60, 0x8c, 0x1c};
    CHECK(ohc_audio_adts(adts, sizeof(adts), 48000, 2) == 7);
    CHECK(!ohc_audio_adts(adts, sizeof(adts) - 1, 48000, 2));
    CHECK(!ohc_audio_adts(adts, sizeof(adts), 44100, 2));
    CHECK(!ohc_audio_adts(adts, sizeof(adts), 48000, 1));
    CHECK(ohc_audio_offer(&queue, 7, 2, 5, OHC_AUDIO_NAVIGATION, OHC_AUDIO_ADTS, 48000, 2,
                          adts, sizeof(adts)) == OHC_AUDIO_COPIED);
    CHECK(ohc_audio_retire_lane(&queue, 99, OHC_AUDIO_MEDIA));
    CHECK(!ohc_audio_retire_lane(&queue, 99, OHC_AUDIO_MEDIA));
    CHECK(offer(&queue, 2, 99, OHC_AUDIO_MEDIA, bytes, 4) == OHC_AUDIO_REJECTED);
    ohc_audio_close(&queue);
    ohc_audio_close(&queue);
    CHECK(!ohc_audio_complete(&queue, 0, 7, 2, nextMedia));
    CHECK(!ohc_audio_begin(&queue, 7, 3));
    CHECK(queue.lanes[0].scheduled == 0 && queue.lanes[0].inFlight[0] == 0 && queue.lanes[1].packets[0].length == 0);
    CHECK(offer(&queue, 2, 5, OHC_AUDIO_NAVIGATION, bytes, 4) == OHC_AUDIO_REJECTED);
    puts("SPEAKER_PLAYBACK_QUEUE_OK");
    return EXIT_SUCCESS;
}
