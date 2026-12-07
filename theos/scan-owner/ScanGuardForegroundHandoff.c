#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanGuardForegroundHandoff.h"
#include "ScanPrivateDescriptors.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now) || now.tv_sec<0 ||
       (uint64_t)now.tv_sec>(UINT64_MAX-999999999)/1000000000)return 0;
    return (uint64_t)now.tv_sec*1000000000+(uint64_t)now.tv_nsec;
}
static bool pin_live(const ohc_guard_foreground_pin *pin) {
    uint64_t now=now_ns();
    return pin && now && now<pin->deadline_ns &&
        pin->deadline_ns/1000000==(uint64_t)pin->guard.binding.launch.deadline &&
        ohc_guard_provision_pins_valid(&pin->guard,(int64_t)(now/1000000));
}
bool ohc_guard_foreground_pin_matches(const ohc_guard_foreground_pin *pin,
    const ohc_guard_provision_pins *guard) {
    return guard && pin_live(pin) && guard->version==pin->guard.version &&
        guard->size==pin->guard.size && guard->attempt==pin->guard.attempt &&
        ohc_native_bindings_equal(&guard->binding,&pin->guard.binding) &&
        !memcmp(guard->guard_incarnation,pin->guard.guard_incarnation,16);
}
static void encode64(uint8_t *dst,uint64_t n) {
    for(unsigned i=0;i<8;++i)dst[i]=(uint8_t)(n>>(i*8));
}
enum { FRAME_SIZE=24+OHC_RECOVERY_RECORD_SIZE };
static bool frame(const ohc_guard_foreground_pin *pin,uint8_t out[FRAME_SIZE]) {
    if(!pin_live(pin))return false;
    memcpy(out,"OHCACT01",8);
    encode64(out+8,pin->guard.attempt);
    encode64(out+16,pin->deadline_ns);
    ohc_recovery_record binding={.sequence=1,.binding=pin->guard.binding};
    memcpy(binding.guard_incarnation,pin->guard.guard_incarnation,16);
    return ohc_recovery_record_encode(&binding,out+24);
}
bool ohc_guard_foreground_prepare(int fd) {
    int flags=fcntl(fd,F_GETFL);
    if(flags<0 || !ohc_private_connected_stream(fd) || fcntl(fd,F_SETFD,FD_CLOEXEC) ||
       fcntl(fd,F_SETFL,flags|O_NONBLOCK))return false;
#ifdef __APPLE__
    int enabled=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&enabled,sizeof(enabled)))return false;
#endif
    return true;
}
static bool quiet(int fd) {
    uint8_t extra;
    return recv(fd,&extra,1,MSG_DONTWAIT|MSG_PEEK)<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
}
bool ohc_guard_foreground_issuer_live(int fd,bool (*verify)(int,void *),void *context) {
    return verify && quiet(fd) && verify(fd,context) && quiet(fd);
}
bool ohc_guard_foreground_offer_issuer(int fd,const ohc_guard_foreground_pin *pin) {
    uint8_t bytes[FRAME_SIZE];
    if(!frame(pin,bytes) || !quiet(fd))return false;
    memcpy(bytes,"OHCISS01",8);
#ifdef __APPLE__
    const int flags=MSG_DONTWAIT;
#else
    const int flags=MSG_DONTWAIT|MSG_NOSIGNAL;
#endif
    return send(fd,bytes,sizeof(bytes),flags)==(ssize_t)sizeof(bytes) && pin_live(pin);
}
bool ohc_guard_foreground_take_issuer(int fd,const ohc_guard_foreground_pin *pin,
    bool (*verify)(int,void *),void *context) {
    uint8_t actual[FRAME_SIZE],expected[FRAME_SIZE];
    if(!verify || !frame(pin,expected) || !verify(fd,context))return false;
    memcpy(expected,"OHCISS01",8);
    return recv(fd,actual,sizeof(actual),MSG_DONTWAIT)==(ssize_t)sizeof(actual) &&
        !memcmp(actual,expected,sizeof(actual)) &&
        ohc_guard_foreground_issuer_live(fd,verify,context) && pin_live(pin);
}

bool ohc_guard_foreground_publish(int fd,const ohc_guard_foreground_pin *pin,
    const ohc_native_candidate *s,const ohc_recovery_journal *journal,const ohc_native_sample *sample) {
    uint8_t bytes[FRAME_SIZE];
    if(!frame(pin,bytes) || !s || !s->authority || !journal || !journal->writable || journal->failed ||
       s->state!=OHC_N_ACTIVE || s->revoked || !sample || sample->fence!=OHC_N_FENCE_ARMED ||
       sample->original!=OHC_N_CHILD_RUNNING ||
       !ohc_native_sample_matches(sample,&pin->guard.binding,pin->guard.guard_incarnation,s->query) ||
       !ohc_native_bindings_equal(&s->binding,&pin->guard.binding) ||
       memcmp(s->guard_incarnation,pin->guard.guard_incarnation,16))return false;
    const ohc_recovery_record *last=&journal->last;
    if(last->state!=OHC_N_ACTIVE || last->child!=OHC_R_RUNNING || last->revoked || last->intent ||
       !ohc_native_bindings_equal(&last->binding,&s->binding) || memcmp(last->guard_incarnation,s->guard_incarnation,16) ||
       ohc_native_fixed_original_state(s->authority)!=OHC_N_CHILD_RUNNING || !pin_live(pin))return false;
#ifdef __APPLE__
    const int flags=MSG_DONTWAIT;
#else
    const int flags=MSG_DONTWAIT|MSG_NOSIGNAL;
#endif
    /* Fail closed on backpressure or partial delivery. Never wait on UI/IPC
     * while the Guard owns the lease and the recovery journal. */
    return send(fd,bytes,sizeof(bytes),flags)==(ssize_t)sizeof(bytes) && pin_live(pin);
}
bool ohc_guard_foreground_live(const ohc_guard_foreground_receiver *r) {
    uint8_t extra;
    if(!r || !r->accepted || !pin_live(&r->pin))return false;
    return recv(r->fd,&extra,1,MSG_DONTWAIT|MSG_PEEK)<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
}
ohc_guard_foreground_result ohc_guard_foreground_poll(ohc_guard_foreground_receiver *r) {
    uint8_t actual[FRAME_SIZE],expected[FRAME_SIZE];
    if(!r || r->attempted)return OHC_GUARD_FOREGROUND_DENIED;
    if(!frame(&r->pin,expected)) {
        r->attempted=true;
        return OHC_GUARD_FOREGROUND_DENIED;
    }
    ssize_t got=recv(r->fd,actual,sizeof(actual),MSG_DONTWAIT);
    if(got<0 && (errno==EAGAIN || errno==EWOULDBLOCK) && pin_live(&r->pin))
        return OHC_GUARD_FOREGROUND_PENDING;
    r->attempted=true;
    if(got!=(ssize_t)sizeof(actual) || memcmp(actual,expected,sizeof(actual)))
        return OHC_GUARD_FOREGROUND_DENIED;
    r->accepted=true;
    r->accepted=ohc_guard_foreground_live(r);
    return r->accepted?OHC_GUARD_FOREGROUND_ACCEPTED:OHC_GUARD_FOREGROUND_DENIED;
}
