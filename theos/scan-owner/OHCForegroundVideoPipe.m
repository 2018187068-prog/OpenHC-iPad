#import "OHCForegroundVideoPipe.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <string.h>
@interface OHCForegroundVideoPipe () {
    int _fd;
    BOOL _writer,_closed,_closing,_writeSuspended,_queued,_revoked,_terminalSent;
    dispatch_queue_t _queue,_ownerQueue;
    dispatch_source_t _source,_resultSource;
    ohc_video_channel _channel;
    ohc_video_result_channel _resultChannel;
    NSMutableData *_storage;
    OHCAppleVideoSink *_sink;
    OHCVideoPumpAuthorization _authorize;
    OHCVideoPumpRevocation _revoke;
    OHCVideoPumpResult _result;
    uint64_t _transferred,_wouldBlock,_partial,_shortRead;
    uint64_t _resultSequence,_resultDecoded,_resultEnqueued,_resultDisplayed;
    BOOL _resultSuspended,_resultPending,_bound,_lastAccepted;
    size_t _resultOffset;
    uint8_t _resultBytes[OHC_VIDEO_RESULT_FRAME];
    void (^_ownerResult)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,BOOL);
}
- (void)pumpWrite;
- (void)pumpRead;
- (void)pumpReadResult;
- (void)pumpResultWrite;
- (void)queueResultForSequence:(uint64_t)sequence accepted:(BOOL)accepted;
- (bool)consumeBytes:(const uint8_t *)bytes length:(size_t)n pts:(int64_t)pts gap:(bool)gap;
- (bool)acceptResult:(const ohc_video_result *)result;
- (void)terminate;
@end
static int64_t videoNow(void) {
    struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static bool consumeAU(void *context,const uint8_t *bytes,size_t n,int64_t pts,bool gap) {
    OHCForegroundVideoPipe *self=(__bridge OHCForegroundVideoPipe *)context;
    return [self consumeBytes:bytes length:n pts:pts gap:gap];
}
static bool acceptResult(void *context,const ohc_video_result *result) {
    OHCForegroundVideoPipe *self=(__bridge OHCForegroundVideoPipe *)context;
    return [self acceptResult:result];
}
@implementation OHCForegroundVideoPipe
- (bool)consumeBytes:(const uint8_t *)bytes length:(size_t)n pts:(int64_t)pts gap:(bool)gap {
    NSData *data=[NSData dataWithBytesNoCopy:(void *)bytes length:n freeWhenDone:NO];
    _lastAccepted=[_sink acceptAnnexB:data pts90k:pts discontinuity:gap];
    return _lastAccepted;
}
- (bool)acceptResult:(const ohc_video_result *)result {
    if(!_writer || !ohc_video_channel_acknowledged(&_channel,result->sequence,videoNow())) return false;
    _resultDecoded=result->decoded_frames; _resultEnqueued=result->enqueued_frames;
    _resultDisplayed=result->displayed_frames;
    /* An ACK handler may submit the next AU before returning. Its queued
     * write still runs after the reverse-result parser on the pump queue. */
    @synchronized(self){_queued=NO;}
    if(_ownerResult) _ownerResult(_channel.binding.generation,result->sequence,
        result->decoded_frames,result->enqueued_frames,result->displayed_frames,
        result->state==OHC_VIDEO_RESULT_TERMINAL);
    return true;
}
- (instancetype)initWithDescriptor:(int)fd binding:(ohc_video_binding)binding
    writer:(BOOL)writer sink:(OHCAppleVideoSink *)sink
    authorize:(OHCVideoPumpAuthorization)authorize revoke:(OHCVideoPumpRevocation)revoke
    ownerQueue:(dispatch_queue_t)ownerQueue result:(OHCVideoPumpResult)result {
    if((self=[super init])) {
        _fd=fd;_writer=writer;_sink=sink;_authorize=[authorize copy];_revoke=[revoke copy];_bound=NO;
        _ownerQueue=ownerQueue;_result=[result copy];
        if(!authorize || !revoke || !ownerQueue || !result)return nil;
        struct sockaddr_un peer={0};socklen_t n=sizeof(peer);int kind=0;socklen_t k=sizeof(kind);
        int flags=fd>=0?fcntl(fd,F_GETFL):-1,one=1;
        if(flags<0 || (writer && sink) || (!writer && !sink) ||
           getpeername(fd,(struct sockaddr *)&peer,&n) || peer.sun_family!=AF_UNIX ||
           getsockopt(fd,SOL_SOCKET,SO_TYPE,&kind,&k) || kind!=SOCK_STREAM ||
           fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,flags|O_NONBLOCK) ||
           setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))) {if(fd>=0)close(fd);_fd=-1;return nil;}
        _storage=[NSMutableData dataWithLength:OHC_VIDEO_CHANNEL_HEADER+OHC_VIDEO_MAX_AU];
        if(!ohc_video_channel_init(&_channel,&binding,_storage.mutableBytes,_storage.length,writer,videoNow())) {
            close(fd);_fd=-1;return nil;
        }
        if(!ohc_video_result_channel_init(&_resultChannel,&binding,videoNow())) {
            close(fd);_fd=-1;return nil;
        }
        _queue=dispatch_queue_create("org.openhc.scan-video-pump",DISPATCH_QUEUE_SERIAL);
        _source=dispatch_source_create(writer?DISPATCH_SOURCE_TYPE_WRITE:DISPATCH_SOURCE_TYPE_READ,(uintptr_t)fd,0,_queue);
        /* One source owns the descriptor independently of this object's
         * lifetime. A weak-self cancellation handler can lose the fd when a
         * failed assembly releases its last pipe reference before delivery. */
        if(_source)dispatch_source_set_cancel_handler(_source,^{close(fd);});
        _resultSource=dispatch_source_create(writer?DISPATCH_SOURCE_TYPE_READ:DISPATCH_SOURCE_TYPE_WRITE,(uintptr_t)fd,0,_queue);
        _writeSuspended=_source!=nil;_resultSuspended=_resultSource!=nil;
        if(!_source || !_resultSource){[self terminate];return nil;}
        __weak OHCForegroundVideoPipe *weak=self;
        dispatch_source_set_event_handler(_source,^{OHCForegroundVideoPipe *strong=weak;if(!strong)return;
            if(strong->_writer)[strong pumpWrite];else [strong pumpRead];});
        dispatch_source_set_event_handler(_resultSource,^{OHCForegroundVideoPipe *strong=weak;if(!strong)return;
            if(strong->_writer)[strong pumpReadResult];else [strong pumpResultWrite];});
        if(writer) {
            _writeSuspended=YES; _resultSuspended=NO; dispatch_resume(_resultSource);
        } /* Reader remains suspended until bound; an already readable fd
           * must not race the original binding. */
    } else if(fd>=0)close(fd);
    return self;
}
- (BOOL)authorized {
    @synchronized(self){if(_closing || _closed || !_bound || _fd<0)return NO;}
    int64_t now=videoNow();
    return now>=0 && now<_channel.binding.deadline &&
        _authorize(_channel.binding.generation,_channel.binding.deadline);
}
- (BOOL)bindOwnerGeneration:(uint64_t)generation deadline:(int64_t)deadline
          profileCommitment:(NSData *)profileCommitment {
    if(!profileCommitment || profileCommitment.length!=32 || generation!=_channel.binding.generation ||
       deadline!=_channel.binding.deadline || memcmp(profileCommitment.bytes,_channel.binding.profile,32)) return NO;
    @synchronized(self){if(_closing || _closed)return NO;if(_bound)return YES;_bound=YES;}
    if(!_writer)dispatch_async(_queue,^{
        if(self->_source && self->_writeSuspended){self->_writeSuspended=NO;dispatch_resume(self->_source);}
    });
    return YES;
}
- (void)revokeOwnerGeneration:(uint64_t)generation {
    if(generation==_channel.binding.generation)[self close];
}
- (void)setOwnerResultHandler:(void (^)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,BOOL))handler {
    @synchronized(self){_ownerResult=[handler copy];}
}
- (BOOL)acceptUnit:(OHCBAccessUnit *)unit {
    if(!_writer || !unit || unit.length<=0 || unit.length>OHC_VIDEO_MAX_AU ||
       unit.offset<0 || unit.offset>unit.data.size || unit.length>unit.data.size-unit.offset) {[self close];return NO;}
    @synchronized(self) {if(_closing || _closed || _queued){_closing=YES;dispatch_async(_queue,^{[self terminate];});return NO;}_queued=YES;}
    NSMutableData *copy=[NSMutableData dataWithLength:(NSUInteger)unit.length];uint8_t *p=copy.mutableBytes;
    for(int32_t i=0;i<unit.length;i++)p[i]=(uint8_t)[unit.data getIndex:unit.offset+i];
    int64_t pts=unit.pts90k;BOOL gap=unit.gapBefore!=nil;
    dispatch_async(_queue,^{
        if(![self authorized] || !ohc_video_channel_queue(&self->_channel,p,copy.length,pts,gap,videoNow())) {
            memset(p,0,copy.length);@synchronized(self){self->_queued=NO;}[self terminate];return;
        }
        memset(p,0,copy.length);
        if(self->_writeSuspended){self->_writeSuspended=NO;dispatch_resume(self->_source);}
    });
    return YES;
}
- (void)pumpWrite {
    if(![self authorized]){[self terminate];return;}
    size_t n=0;const uint8_t *bytes=ohc_video_channel_pending(&_channel,&n,videoNow());
    if(_channel.closed){[self terminate];return;}
    if(!n)return;
    if(n>65536)n=65536;ssize_t sent=send(_fd,bytes,n,0);
    if(sent<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) {
        @synchronized(self){_wouldBlock++;}return;
    }
    if(sent<=0 || !ohc_video_channel_written(&_channel,(size_t)sent,videoNow())) {[self terminate];return;}
    if((size_t)sent<n)@synchronized(self){_partial++;}
    if(!_channel.used) {
        @synchronized(self){_transferred++;}
        [self publishTerminal:NO];
        if(!_writeSuspended){dispatch_suspend(_source);_writeSuspended=YES;}
    }
}
- (void)pumpReadResult {
    if(![self authorized]){[self terminate];return;}
    uint8_t bytes[OHC_VIDEO_RESULT_FRAME];ssize_t count=recv(_fd,bytes,sizeof(bytes),0);
    if(count<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) {
        @synchronized(self){_wouldBlock++;}return;
    }
    if(count<=0){memset(bytes,0,sizeof(bytes));[self terminate];return;}
    if(!ohc_video_result_channel_feed(&_resultChannel,bytes,(size_t)count,videoNow(),acceptResult,(__bridge void *)self)) {
        memset(bytes,0,sizeof(bytes));[self terminate];return;
    }
    memset(bytes,0,sizeof(bytes));
}
- (void)queueResultForSequence:(uint64_t)sequence accepted:(BOOL)accepted {
    if(_writer || _resultPending || !sequence) { [self terminate]; return; }
    ohc_video_result result={.binding=_channel.binding,.sequence=sequence,
        .decoded_frames=_sink.decodedFrames,.enqueued_frames=_sink.enqueuedFrames,
        .displayed_frames=0,.reason=accepted?0:1,
        .state=accepted?OHC_VIDEO_RESULT_ENQUEUED:OHC_VIDEO_RESULT_REJECTED};
    if(!ohc_video_result_encode(&result,_resultBytes)){[self terminate];return;}
    _resultSequence=sequence; _resultDecoded=result.decoded_frames;
    _resultEnqueued=result.enqueued_frames; _resultDisplayed=result.displayed_frames;
    _resultOffset=0;_resultPending=YES;
    if(_resultSuspended){_resultSuspended=NO;dispatch_resume(_resultSource);}
}
- (void)pumpResultWrite {
    if(![self authorized]){[self terminate];return;}
    if(!_resultPending) {
        if(!_resultSuspended){dispatch_suspend(_resultSource);_resultSuspended=YES;}
        return;
    }
    size_t left=sizeof(_resultBytes)-_resultOffset;
    ssize_t sent=send(_fd,_resultBytes+_resultOffset,left,0);
    if(sent<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) {
        @synchronized(self){_wouldBlock++;}return;
    }
    if(sent<=0){[self terminate];return;}
    if((size_t)sent<left)@synchronized(self){_partial++;}
    _resultOffset+=(size_t)sent;
    if(_resultOffset==sizeof(_resultBytes)) {
        memset(_resultBytes,0,sizeof(_resultBytes));_resultOffset=0;_resultPending=NO;
        if(!_resultSuspended){dispatch_suspend(_resultSource);_resultSuspended=YES;}
        if(_ownerResult) _ownerResult(_channel.binding.generation,_resultSequence,
            _resultDecoded,_resultEnqueued,_resultDisplayed,NO);
        [self publishTerminal:NO];
    }
}
- (void)pumpRead {
    if(![self authorized]){[self terminate];return;}
    uint8_t bytes[65536];ssize_t count=recv(_fd,bytes,sizeof(bytes),0);
    if(count<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) {
        @synchronized(self){_wouldBlock++;}return;
    }
    if(count<=0){memset(bytes,0,sizeof(bytes));[self terminate];return;}
    if(count<(ssize_t)sizeof(bytes))@synchronized(self){_shortRead++;}
    uint64_t oldSequence=_channel.sequence;
    BOOL ok=ohc_video_channel_feed(&_channel,bytes,(size_t)count,videoNow(),consumeAU,(__bridge void *)self);
    memset(bytes,0,sizeof(bytes));
    if(!ok){[self terminate];return;}
    if(_channel.sequence>oldSequence) {
        @synchronized(self){_transferred+=_channel.sequence-oldSequence;}
        [self queueResultForSequence:_channel.sequence accepted:_lastAccepted];
    }
}
- (void)publishTerminal:(BOOL)terminal {
    OHCVideoPumpResult callback=_result;uint64_t generation=_channel.binding.generation;
    if(!callback || !_ownerQueue)return; /* partially initialized final release */
    uint64_t transferred,decoded=_writer?_resultDecoded:_sink.decodedFrames;
    uint64_t enqueued=_writer?_resultEnqueued:_sink.enqueuedFrames;
    @synchronized(self){transferred=_transferred;if(terminal){if(_terminalSent)return;_terminalSent=YES;}}
    dispatch_async(_ownerQueue,^{callback(generation,transferred,decoded,enqueued,terminal);});
}
- (void)terminate {
    @synchronized(self){if(_closed)return;_closed=YES;}
    ohc_video_channel_close(&_channel);
    ohc_video_result_channel_close(&_resultChannel);memset(_resultBytes,0,sizeof(_resultBytes));
    /* The channel has wiped its only AU storage; release the bounded 10 MiB
     * backing allocation at terminal teardown instead of pinning it to the UI. */
    _storage=nil;
    if(_source) {
        _fd=-1; /* cancellation now exclusively owns the captured fd */
        if(_writeSuspended){_writeSuspended=NO;dispatch_resume(_source);}
        dispatch_source_cancel(_source);_source=nil;
    } else if(_fd>=0){close(_fd);_fd=-1;}
    if(_resultSource) {
        if(_resultSuspended){_resultSuspended=NO;dispatch_resume(_resultSource);}
        dispatch_source_cancel(_resultSource);_resultSource=nil;
    }
    [_sink close];
    if(!_revoked){_revoked=YES;OHCVideoPumpRevocation callback=_revoke;uint64_t g=_channel.binding.generation;if(callback)callback(g);}
    [self publishTerminal:YES];
}
- (void)close {
    if(!_queue){[self terminate];return;}
    @synchronized(self){if(_closing || _closed)return;_closing=YES;}
    dispatch_async(_queue,^{[self terminate];});
}
- (uint64_t)transferredUnits {@synchronized(self){return _transferred;}}
- (uint64_t)decodedFrames {return _sink.decodedFrames;}
- (uint64_t)enqueuedFrames {return _sink.enqueuedFrames;}
- (uint64_t)wouldBlockOperations {@synchronized(self){return _wouldBlock;}}
- (uint64_t)partialOperations {@synchronized(self){return _partial;}}
- (uint64_t)shortReadOperations {@synchronized(self){return _shortRead;}}
- (uint64_t)bufferedBytes {@synchronized(self){return _channel.closed?0:_writer?_channel.used-_channel.offset:_channel.used;}}
- (void)dealloc {
    /* Final release cannot enqueue a block retaining a deallocating self.
     * Existing queued operations/event handlers retain their live receiver;
     * therefore final release has no concurrent receiver operation to await.
     * Teardown works inline even on the pump queue, with no dispatch_sync.
     * Cancellation owns the fd independently; terminal delivery copies only
     * callbacks/scalars, never this object. */
    [self terminate];
}
@end
