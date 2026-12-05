#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../theos/scan-owner/ScanStartRoleIssuer.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>

/* Only this standalone fixture supplies an affirmative authority. The second
 * link below uses the actual deny provider, even with complete input pins. */
struct ohc_native_authority { ohc_start_role_pin pin; int directory; };
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect effect) {
    (void)a;(void)effect;return false;
}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {
    (void)a;return OHC_N_CHILD_UNKNOWN;
}
#ifdef OHC_START_ROLE_TEST_AUTHORITY
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    if(!a || !b)return false;
    *b=a->pin.binding;return true;
}
bool ohc_native_authority_recovery(ohc_native_authority *a,int *dir,uint8_t guard[16]) {
    if(!a || !dir || !guard)return false;
    *dir=a->directory;memcpy(guard,a->pin.guard,16);return true;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t query,ohc_native_sample *s) {
    (void)a;(void)query;(void)s;return false;
}
#endif
static ohc_native_authority trusted_fixture(int64_t lifetime) {
    int64_t now=ohc_lease_now();assert(now>=0);
    ohc_native_authority a={.directory=open(".",O_RDONLY|O_CLOEXEC)};
    assert(a.directory>=0);
    a.pin=(ohc_start_role_pin){.binding={
        .launch={.instance={1},.caller_token={2},.guard_token={3},.generation=4,
            .policy_epoch=5,.connection=6,.deadline=now+lifetime},
        .video={.instance={1},.peer={7},.profile={8},.generation=4,.deadline=now+lifetime}},
        .guard={9},.attempt=10};
    return a;
}
static ohc_lease_channel original_lease(const ohc_start_role_pin *pin,int *guard) {
    int fd[2];assert(socketpair(AF_UNIX,SOCK_STREAM,0,fd)==0);
    *guard=fd[1];
    return (ohc_lease_channel){.fd=fd[0],.generation=pin->binding.launch.generation,
        .deadline=pin->binding.launch.deadline};
}
static void closed_fd(int fd) {
    errno=0;assert(fcntl(fd,F_GETFD)<0 && errno==EBADF);
}
static void eof(int fd) {
    struct pollfd p={.fd=fd,.events=POLLIN};
    assert(poll(&p,1,1000)==1);
    char byte;assert(read(fd,&byte,1)==0);
}

#ifdef OHC_START_ROLE_TEST_AUTHORITY
static void deny_owner(ohc_start_owner_roles r) {
    assert(r.control==-1 && r.media==-1 && r.lease==-1);
}
static void deny_foreground(ohc_start_foreground_roles r) {
    assert(r.control==-1 && r.media==-1);
}
static void check_fd(int fd) {
    assert(fd>=8 && fcntl(fd,F_GETFD)==FD_CLOEXEC);
    int flags=fcntl(fd,F_GETFL);
    assert(flags>=0 && (flags&O_NONBLOCK));
}
static void route(int from,int to,char expected) {
    char actual=0;
    assert(write(from,&expected,1)==1);
    struct pollfd p={.fd=to,.events=POLLIN};assert(poll(&p,1,1000)==1);
    assert(read(to,&actual,1)==1 && actual==expected);
}
static void split_and_once(bool foreground_first) {
    ohc_native_authority a=trusted_fixture(5000), other=a;
    int guard=-1;ohc_lease_channel lease=original_lease(&a.pin,&guard);
    ohc_start_role_issuer *issuer=ohc_start_role_issuer_create(&a,&a.pin,&lease);
    assert(issuer && lease.fd==-1 && lease.failed);
    /* The moved channel cannot provision a second issuer. */
    assert(!ohc_start_role_issuer_create(&a,&a.pin,&lease));
    ohc_start_role_pin wrong=a.pin;wrong.attempt++;
    deny_owner(ohc_start_role_take_owner(issuer,&a,&wrong));
    wrong=a.pin;wrong.guard[0]++;
    deny_foreground(ohc_start_role_take_foreground(issuer,&a,&wrong));
    wrong=a.pin;wrong.binding.video.profile[0]++;
    deny_owner(ohc_start_role_take_owner(issuer,&a,&wrong));
    wrong=a.pin;wrong.binding.launch.deadline++;wrong.binding.video.deadline++;
    deny_foreground(ohc_start_role_take_foreground(issuer,&a,&wrong));
    deny_owner(ohc_start_role_take_owner(issuer,&other,&a.pin));
    ohc_start_foreground_roles f;
    ohc_start_owner_roles o;
    if(foreground_first) {
        f=ohc_start_role_take_foreground(issuer,&a,&a.pin);
        o=ohc_start_role_take_owner(issuer,&a,&a.pin);
    } else {
        o=ohc_start_role_take_owner(issuer,&a,&a.pin);
        f=ohc_start_role_take_foreground(issuer,&a,&a.pin);
    }
    int all[]={o.control,o.media,o.lease,f.control,f.media};
    for(size_t i=0;i<sizeof(all)/sizeof(*all);i++) {
        check_fd(all[i]);assert(all[i]!=guard);
        for(size_t j=0;j<i;j++)assert(all[i]!=all[j]);
    }
    deny_owner(ohc_start_role_take_owner(issuer,&a,&a.pin));
    deny_foreground(ohc_start_role_take_foreground(issuer,&a,&a.pin));
    ohc_start_role_issuer_revoke(issuer);
    ohc_start_role_issuer_destroy(issuer);
    /* Transferred roles belong to their recipients and are not touched by
     * revoking custody. Both pairs and the original Guard peer still work. */
    route(f.control,o.control,'C');route(o.media,f.media,'M');route(f.media,o.media,'R');
    ohc_lease_frame frame={.op=OHC_L_TAKEOVER,.sequence=1,.generation=a.pin.binding.launch.generation,
        .deadline=a.pin.binding.launch.deadline}, seen={0};
    assert(ohc_lease_write(o.lease,&frame,1000) && ohc_lease_read(guard,&seen,1000));
    assert(seen.op==frame.op && seen.sequence==frame.sequence && seen.generation==frame.generation &&
           seen.deadline==frame.deadline);
    for(size_t i=0;i<sizeof(all)/sizeof(*all);i++)assert(close(all[i])==0);
    eof(guard);close(guard);close(a.directory);
}
static void stop_untaken(int reason) {
    ohc_native_authority a=trusted_fixture((reason==1 || reason==4)?750:5000);
    ohc_start_role_pin original=a.pin;
    int guard=-1;ohc_lease_channel lease=original_lease(&original,&guard);
    ohc_start_role_issuer *issuer=ohc_start_role_issuer_create(&a,&original,&lease);assert(issuer);
    ohc_start_foreground_roles f=ohc_start_role_take_foreground(issuer,&a,&original);
    check_fd(f.control);check_fd(f.media);
    if(reason==0) {
        ohc_start_role_issuer_revoke(issuer);ohc_start_role_issuer_revoke(issuer);
    } else if(reason==1 || reason==4) {
        int64_t now;
        while((now=ohc_lease_now())<original.binding.launch.deadline) {
            assert(now>=0);
            (void)poll(NULL,0,(int)(original.binding.launch.deadline-now));
        }
        if(reason==1)assert(!ohc_start_role_issuer_refresh(issuer));
    } else if(reason==2) {
        a.pin.guard[0]++;
    } else {
        a.pin.binding.launch.connection++;
    }
    deny_owner(ohc_start_role_take_owner(issuer,&a,&original));
    assert(!ohc_start_role_issuer_refresh(issuer));
    /* Check before destroy: expiration/revocation itself drops custody. */
    eof(guard);eof(f.control);eof(f.media);
    ohc_start_role_issuer_destroy(issuer);
    close(f.control);close(f.media);close(guard);close(a.directory);
}
static void revoke_after_owner(void) {
    ohc_native_authority a=trusted_fixture(5000);
    int guard=-1;ohc_lease_channel lease=original_lease(&a.pin,&guard);
    ohc_start_role_issuer *issuer=ohc_start_role_issuer_create(&a,&a.pin,&lease);assert(issuer);
    ohc_start_owner_roles o=ohc_start_role_take_owner(issuer,&a,&a.pin);
    check_fd(o.control);check_fd(o.media);check_fd(o.lease);
    ohc_start_role_issuer_revoke(issuer);
    deny_foreground(ohc_start_role_take_foreground(issuer,&a,&a.pin));
    eof(o.control);eof(o.media);
    route(o.lease,guard,'L');
    ohc_start_role_issuer_destroy(issuer);
    close(o.lease);close(o.control);close(o.media);eof(guard);close(guard);close(a.directory);
}
static void reject_lease_metadata(void) {
    for(int i=0;i<4;i++) {
        ohc_native_authority a=trusted_fixture(5000);
        int guard=-1;ohc_lease_channel lease=original_lease(&a.pin,&guard);
        ohc_start_role_pin pin=a.pin;
        if(i==0)lease.generation++;
        if(i==1)lease.deadline++;
        if(i==2)lease.sequence++;
        if(i==3)pin.guard[0]++;
        const int source=lease.fd;
        assert(!ohc_start_role_issuer_create(&a,&pin,&lease));
        assert(lease.fd==-1 && lease.failed);
        closed_fd(source);eof(guard);close(guard);close(a.directory);
    }
}
static void partial_setup_closes_fds(void) {
    ohc_native_authority a=trusted_fixture(5000);
    int guard=-1;ohc_lease_channel lease=original_lease(&a.pin,&guard);
    int moved=fcntl(lease.fd,F_DUPFD_CLOEXEC,8);assert(moved>=8);
    assert(close(lease.fd)==0);lease.fd=moved;
    struct rlimit original, limited;
    assert(getrlimit(RLIMIT_NOFILE,&original)==0 && original.rlim_cur>=32);
    limited=original;if(limited.rlim_cur>64)limited.rlim_cur=64;
    assert(setrlimit(RLIMIT_NOFILE,&limited)==0);
    int fillers[64];size_t n=0;
    while(n<sizeof(fillers)/sizeof(*fillers)) {
        int fd=fcntl(moved,F_DUPFD_CLOEXEC,8);
        if(fd<0) {assert(errno==EMFILE);break;}
        fillers[n++]=fd;
    }
    assert(n>=2);
    /* Fill low holes too: exactly two available slots, both >= 8. This
     * permits the first control pair but not the second (media) pair. */
    int low[8];size_t m=0;
    while(m<sizeof(low)/sizeof(*low)) {
        int fd=fcntl(moved,F_DUPFD_CLOEXEC,0);
        if(fd<0) {assert(errno==EMFILE);break;}
        low[m++]=fd;
    }
    int slot1=fillers[--n],slot2=fillers[--n];
    assert(close(slot1)==0 && close(slot2)==0);
    assert(!ohc_start_role_issuer_create(&a,&a.pin,&lease));
    assert(lease.fd==-1 && lease.failed);
    closed_fd(slot1);closed_fd(slot2);closed_fd(moved);
    assert(setrlimit(RLIMIT_NOFILE,&original)==0);
    while(n)assert(close(fillers[--n])==0);
    while(m)assert(close(low[--m])==0);
    eof(guard);close(guard);close(a.directory);
}
#endif
int main(void) {
#ifdef OHC_START_ROLE_TEST_AUTHORITY
    split_and_once(true);split_and_once(false);
    for(int i=0;i<5;i++)stop_untaken(i);
    revoke_after_owner();
    reject_lease_metadata();partial_setup_closes_fds();
#else
    ohc_native_authority a=trusted_fixture(5000);
    int guard=-1;ohc_lease_channel lease=original_lease(&a.pin,&guard);
    const int source=lease.fd;
    assert(!ohc_native_authority_acquire());
    assert(!ohc_start_role_issuer_create(&a,&a.pin,&lease));
    assert(lease.fd==-1 && lease.failed);
    closed_fd(source);eof(guard);close(guard);close(a.directory);
#endif
    return 0;
}
