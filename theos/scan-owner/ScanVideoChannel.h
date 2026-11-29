#ifndef OHC_SCAN_VIDEO_CHANNEL_H
#define OHC_SCAN_VIDEO_CHANNEL_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "../OHCAnnexB.h"
/* Candidate private, compressed-AU channel only; NEVER a network protocol or
 * authorization transport. Both endpoints must receive this binding from the
 * original trusted launch transaction. A self-asserted header is not a grant.
 * No keys, raw pixels, IOSurface, addresses, audio or control cross this API.
 * Peer/profile digests are opaque commitments supplied by that transaction,
 * not hashes derived from a payload or arbitrary UI profile. */
enum { OHC_VIDEO_CHANNEL_HEADER=128 };
enum { OHC_VIDEO_RESULT_FRAME=144 };
typedef enum { OHC_VIDEO_RESULT_ENQUEUED=1, OHC_VIDEO_RESULT_REJECTED=2,
    OHC_VIDEO_RESULT_TERMINAL=3 } ohc_video_result_state;
typedef struct {
    uint8_t instance[16], peer[32], profile[32];
    uint64_t generation;
    int64_t deadline;
} ohc_video_binding;
typedef struct {
    ohc_video_binding binding;
    uint8_t *bytes;
    size_t capacity, used, expected, offset;
    uint64_t sequence;
    int64_t last_now;
    bool closed, writer, awaiting_result;
} ohc_video_channel;
typedef struct {
    ohc_video_binding binding;
    uint64_t sequence,decoded_frames,enqueued_frames,displayed_frames;
    uint32_t reason;
    ohc_video_result_state state;
} ohc_video_result;
typedef struct {
    ohc_video_binding binding;
    uint8_t bytes[OHC_VIDEO_RESULT_FRAME];
    size_t used;
    uint64_t sequence,decoded_frames,enqueued_frames,displayed_frames;
    int64_t last_now;
    bool closed;
} ohc_video_result_channel;
typedef bool (*ohc_video_unit)(void *,const uint8_t *,size_t,int64_t,bool);
typedef bool (*ohc_video_result_sink)(void *,const ohc_video_result *);
/* Caller supplies a single bounded buffer; one pending AU per endpoint. There
 * is no allocation, unbounded queue, independent timer or lease refresh here.
 * Queue exhaustion is explicit false; the original owner decides termination.
 * The input AU is borrowed; queue copies it before returning. */
bool ohc_video_channel_init(ohc_video_channel *,const ohc_video_binding *,uint8_t *,size_t,bool writer,int64_t);
bool ohc_video_channel_queue(ohc_video_channel *,const uint8_t *,size_t,int64_t,bool,int64_t);
/* Borrow pending bytes until consumed. Each successful actual socket write
 * advances offset; enqueueing here proves no decode/display/visible frame. */
const uint8_t *ohc_video_channel_pending(ohc_video_channel *,size_t *,int64_t);
bool ohc_video_channel_written(ohc_video_channel *,size_t,int64_t);
/* A writer's single slot remains occupied after the final byte until the exact
 * sequence's reverse result is validated. */
bool ohc_video_channel_acknowledged(ohc_video_channel *,uint64_t sequence,int64_t now);
/* Arbitrarily fragmented reads; callback only after complete validated Annex-B
 * AU. Exact sequence and full session/peer/profile/deadline binding required.
 * False callback or malformed/stale/late input closes and clears the channel.
 * Receiver EOF is terminal even after an exact frame boundary. */
bool ohc_video_channel_feed(ohc_video_channel *,const uint8_t *,size_t,int64_t,ohc_video_unit,void *);
void ohc_video_channel_close(ohc_video_channel *);
/* Reverse acknowledgement carries no media/key data. Each record echoes the
 * trusted immutable binding and one exact AU sequence, with cumulative decoded,
 * enqueued and visibly-presented counters kept distinct. */
bool ohc_video_result_encode(const ohc_video_result *,uint8_t out[OHC_VIDEO_RESULT_FRAME]);
bool ohc_video_result_channel_init(ohc_video_result_channel *,const ohc_video_binding *,int64_t now);
bool ohc_video_result_channel_feed(ohc_video_result_channel *,const uint8_t *,size_t,int64_t now,
    ohc_video_result_sink,void *);
void ohc_video_result_channel_close(ohc_video_result_channel *);
#endif
