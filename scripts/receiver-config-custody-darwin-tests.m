#import "../theos/scan-owner/ScanOwnerConfiguration.h"
#include "../theos/scan-owner/ScanOwnerConfigurationGate.h"
#import "../theos/scan-owner/ScanOwnerKeychainIdentity.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include "../theos/scan-owner/ScanPrivateStackPeerIdentity.h"
#import "../theos/scan-owner/ScanOwnerSignedMedia.h"
#import "../theos/scan-owner/ScanOwnerProtectedTrust.h"
#import "../theos/scan-owner/ScanDeviceNearbyNetwork.h"
#include "../theos/scan-owner/ScanOwnerExecConfig.h"
#include "../theos/scan-owner/ScanConfigRecordFD.h"
#include "../theos/scan-owner/ScanConfigSnapshotInert.h"
#include "../theos/scan-owner/ScanConfigRoleTransferInert.h"
#include "../theos/scan-owner/ScanPrivateDescriptors.h"
#include "receiver-recovery-test-support.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"config recipient line=%d\n",__LINE__); abort(); } } while (0)

/* Deliberately not linked Kotlin objects. The exact generated header types the
 * selectors called by the real gate; these objects only supply synthetic values. */
@interface ConfigFields : NSObject <OHCNearbyNetwork>
@end
@implementation ConfigFields
- (int64_t)lifetimeMillis { return 10000; }
- (NSString *)selfAuthId { return @"x"; }
- (int32_t)videoWidth { return 32; }
- (int32_t)videoHeight { return 32; }
- (BOOL)touchInput { return YES; }
- (BOOL)keyInput { return NO; }
- (BOOL)mediaKeyInput { return NO; }
- (BOOL)textInput { return NO; }
- (OHCBWifiNetworkConfig *)poll { abort(); }
- (int)openListener { abort(); }
- (NSString *)acceptedPeerIPv4 { abort(); }
// Preflight only checks the selector; a side-effectful call must fail the fixture.
- (BOOL)bindReportedStationMAC:(NSString *)mac generation:(int64_t)g deadline:(int64_t)d {
    (void)mac;(void)g;(void)d;abort();
}
- (BOOL)permitsNearbySocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline {
    (void)fd; (void)generation; (void)deadline; abort();
}
- (BOOL)permitsSpeakerSocket:(int)fd generation:(int64_t)g deadline:(int64_t)d ticket:(int32_t)ticket
    dataSessionId:(NSString *)session listener:(int64_t)listener accepted:(int64_t)accepted {
    (void)fd;(void)g;(void)d;(void)ticket;(void)session;(void)listener;(void)accepted;abort();
}
- (BOOL)close { abort(); }
@end

static int64_t fakeKeychainTime, fakeKeychainReadTime;
static unsigned keychainReads, mediaConstructions;
static ohc_start_trust_policy installedPolicy;
static bool policyAvailable, ownerMatches;
bool ohc_start_trust_policy_load(ohc_start_trust_policy *out) {
    *out=policyAvailable?installedPolicy:(ohc_start_trust_policy){0};
    return policyAvailable;
}
bool ohc_start_trust_policy_has_receiver_config(const ohc_start_trust_policy *policy) {
    const uint8_t zero[OHC_START_CONFIG_DIGEST_SIZE]={0};
    return memcmp(policy->receiver_config_digest,zero,sizeof(zero))!=0;
}
bool ohc_private_stack_identity_self(ohc_private_stack_peer_identity *owner) {
    *owner=(ohc_private_stack_peer_identity){.code_hash={9}};
    if(!ownerMatches)owner->code_hash[0]=8;
    return true;
}
int64_t ohc_lease_now(void) { return fakeKeychainTime; }

BOOL ohc_owner_with_keychain_identity(NSString *accessGroup,const uint8_t *digest,
        BOOL (^consume)(const uint8_t *,NSUInteger)) {
    CHECK(accessGroup.length && digest &&
          !memcmp(digest,installedPolicy.receiver_config_digest,OHC_START_CONFIG_DIGEST_SIZE));
    keychainReads++;
    const uint8_t asset[] = {0x51};
    fakeKeychainTime = fakeKeychainReadTime;
    return consume(asset,sizeof(asset));
}

OHCBHiSightConfig *ohc_owner_signed_media_profile(const ohc_start_media_parameters *media) {
    CHECK(media->screen_width==32 && media->screen_height==32 && media->video_width==32 &&
          media->video_height==32 && media->fps==30 && media->dpi==160 && media->gop==60 &&
          !media->bitrate && media->device_type==4);
    mediaConstructions++;
    return (id)[ConfigFields new];
}

OHCScanOwnerConfiguration *ohc_owner_configuration_from_local_controller(ohc_native_binding original,
        const uint8_t *asset,size_t size,int64_t lifetime,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
        OHCBHiSightConfig *profile,NSData *commitment) {
    CHECK(size==1 && asset[0]==0x51 && original.launch.deadline==400 && (lifetime==300 || lifetime==OHC_LEASE_MAX_MS));
    CHECK(trust && network && profile && (id)profile!=(id)network &&
          commitment.length==sizeof(original.video.profile) &&
          !memcmp(commitment.bytes,original.video.profile,sizeof(original.video.profile)));
    return (id)network;
}

static void keychain_budget(ohc_native_binding binding) {
    binding.launch.deadline = 400;
    static const uint8_t digest[32] = {1};
    ConfigFields *fields = [ConfigFields new];
    OHCScanOwnerConfiguration *(^load)(int64_t) = ^(int64_t lifetime) {
        return ohc_owner_configuration_from_keychain(binding,@"synthetic",digest,lifetime,
            (id)fields,fields,(id)fields,[NSData data]);
    };
    fakeKeychainTime = 102;
    fakeKeychainReadTime = 103;
    installedPolicy=(ohc_start_trust_policy){.epoch=binding.launch.policy_epoch,
        .hash={[OHC_START_OWNER]={9}}};
    CHECK(load(300)==nil && keychainReads==0); // missing policy
    policyAvailable=true;
    CHECK(load(300)==nil && keychainReads==0); // missing profile
    installedPolicy.has_media_parameters=true;
    installedPolicy.video_width=installedPolicy.video_height=32;
    installedPolicy.media=(ohc_start_media_parameters){32,32,32,32,30,160,60,0,4};
    memcpy(installedPolicy.media_peer,binding.video.peer,sizeof(binding.video.peer));
    memcpy(installedPolicy.media_profile,binding.video.profile,sizeof(binding.video.profile));
    CHECK(load(300)==nil && keychainReads==0); // missing digest
    installedPolicy.receiver_config_digest[0]=2;
    CHECK(load(300)==nil && keychainReads==0); // wrong asset
    memcpy(installedPolicy.receiver_config_digest,digest,sizeof(digest));
    CHECK(load(300)==nil && keychainReads==0); // wrong Owner image
    ownerMatches=true;
    ++installedPolicy.epoch;
    CHECK(load(300)==nil && keychainReads==0); // wrong epoch
    installedPolicy.epoch=binding.launch.policy_epoch;
    installedPolicy.media_profile[0]^=1;
    CHECK(load(300)==nil && keychainReads==0); // wrong media commitment
    installedPolicy.media_profile[0]^=1;
    CHECK(load(297)==nil && keychainReads==0 && !mediaConstructions);
    CHECK(load(300)==(id)fields && keychainReads==1);
    fakeKeychainTime = 399;
    fakeKeychainReadTime = 400;
    CHECK(load(300)==nil && keychainReads==2);
    CHECK(load(300)==nil && keychainReads==2);
    fakeKeychainTime = 110;
    fakeKeychainReadTime = 109;
    CHECK(load(300)==nil && keychainReads==3);
    CHECK(mediaConstructions==3);
    puts("OWNER_KEYCHAIN_CONFIGURATION_ORIGINAL_BUDGET_OK;POLICY_REFUSALS_BEFORE_KEYCHAIN;SYNTHETIC_POLICY_AND_KEYCHAIN");
}

static struct ohc_native_authority issuer;
static ohc_native_binding expectedDeviceBinding;
static bool registeredCustody, deviceNetworkAvailable, protectedTrustAvailable;
static int64_t networkEndsAt, trustEndsAt;
static unsigned networkReads, trustReads;

OHCScanOwnerConfiguration *ohc_test_device_owner_configuration_acquire(ohc_native_authority *,const ohc_native_binding *);

bool ohc_device_owner_config_digest(ohc_native_authority *a,const ohc_native_binding *b,uint8_t *out) {
    if(!registeredCustody || a!=&issuer || !b || !ohc_native_bindings_equal(b,&expectedDeviceBinding))return false;
    memcpy(out,installedPolicy.receiver_config_digest,OHC_START_CONFIG_DIGEST_SIZE);
    return true;
}
id<OHCNearbyNetwork> ohc_device_nearby_network(const ohc_native_binding *binding) {
    CHECK(ohc_native_bindings_equal(binding,&expectedDeviceBinding));
    networkReads++;
    if(networkEndsAt)fakeKeychainTime=networkEndsAt;
    return deviceNetworkAvailable?[ConfigFields new]:nil;
}
id<OHCBTrustStore> ohc_owner_open_device_trust(void) {
    trustReads++;
    if(trustEndsAt)fakeKeychainTime=trustEndsAt;
    return protectedTrustAvailable?(id)[ConfigFields new]:nil;
}

static void device_configuration(ohc_native_binding binding) {
    binding.launch.deadline=binding.video.deadline=400;
    expectedDeviceBinding=binding;
    const unsigned initialReads=keychainReads;
    fakeKeychainTime=102;
    fakeKeychainReadTime=103;
    CHECK(!ohc_test_device_owner_configuration_acquire(&issuer,&binding) && !networkReads && !trustReads);
    registeredCustody=true;
    CHECK(!ohc_test_device_owner_configuration_acquire(&issuer,&binding) && networkReads==1 && !trustReads);
    deviceNetworkAvailable=true;
    networkEndsAt=400;
    CHECK(!ohc_test_device_owner_configuration_acquire(&issuer,&binding) && networkReads==2 && !trustReads);
    fakeKeychainTime=102;networkEndsAt=0;
    CHECK(!ohc_test_device_owner_configuration_acquire(&issuer,&binding) && networkReads==3 && trustReads==1);
    protectedTrustAvailable=true;
    trustEndsAt=400;
    CHECK(!ohc_test_device_owner_configuration_acquire(&issuer,&binding) && trustReads==2 && keychainReads==initialReads);
    fakeKeychainTime=102;trustEndsAt=0;
    CHECK(ohc_test_device_owner_configuration_acquire(&issuer,&binding)!=nil && keychainReads==initialReads+1);
    puts("DEVICE_OWNER_PROVIDER_GATES_OK;SYNTHETIC_CUSTODY_NETWORK_AND_KEYCHAIN");
}

static ohc_config_role_receiver recipient;
static ohc_inert_config_snapshot custody;
static bool refuse;
static unsigned snapshots;
static int64_t custodyClock=103;
static int64_t config_time(void *ctx) { return *(const int64_t *)ctx; }

bool ohc_owner_configuration_custody(ohc_native_authority *authority,const ohc_native_binding *binding,
        bool owner,const fe35_bridge_input *offer,fe35_bridge_input *checked) {
    if(authority!=&issuer || owner || !offer)return false;
    uint8_t record[]={1,1,'x',5,0,0,0,0,0,5,0,0,0,0,0,5,0,0,0,0,0};
    if(strcmp(offer->device_id,"x") || offer->root_key_size!=5)return false;
    memcpy(record+4,offer->root_key,5);memcpy(record+10,offer->const_a,5);memcpy(record+16,offer->const_b,5);
    bool ready=ohc_inert_config_guard(&custody,binding,config_time(&custodyClock),record,sizeof(record)) &&
        fe35_bridge_input_decode(custody.record,custody.size,checked);
    fe35_bridge_input_wipe(record,sizeof(record));
    return ready;
}

OHCScanOwnerConfiguration *ohc_owner_configuration_acquire(ohc_native_authority *authority,
        const ohc_native_binding *requested) {
    CHECK(authority==&issuer && snapshots==0);
    int64_t now=103; /* Fixed test clock; the original deadline is never renewed. */
    int fd=ohc_config_role_receive(&recipient,getppid(),requested,now);
    CHECK(fd>=0);
    ohc_config_read_evidence evidence;
    /* Independently supplied; refusal changes only the opaque commitment. */
    uint8_t commitment[32];memset(commitment,refuse?6:5,sizeof(commitment));
    ConfigFields *fields=[ConfigFields new];
    OHCScanOwnerConfiguration *config=ohc_owner_configuration_from_owned_bridge_fd(recipient.original,fd,
        config_time,&now,(id)fields,(id)fields,(id)fields,fields,(id)fields,
        [NSData dataWithBytes:commitment length:sizeof(commitment)],&evidence);
    fprintf(stderr,"CONFIG_CUSTODY_READ stage=%u bytes_stored=%zu recv_errno=%d close_errno=%d\n",
        (unsigned)evidence.stage,evidence.bytes_stored,evidence.recv_errno,evidence.close_errno);
    CHECK(evidence.stage==OHC_CONFIG_READ_COMPLETE_EOF && !evidence.close_errno);
    CHECK(fcntl(fd,F_GETFD)==-1 && errno==EBADF);
    CHECK(config!=nil);snapshots++;
    return config;
}

static void get_byte(int fd,int expected) {
    struct pollfd ready={.fd=fd,.events=POLLIN};char byte=0;
    CHECK(poll(&ready,1,2000)==1);
    CHECK(recv(fd,&byte,1,MSG_DONTWAIT)==(expected<0?0:1));
    CHECK(expected<0 || byte==expected);
}
static void put_byte(char byte) { CHECK(send(5,&byte,1,MSG_DONTWAIT)==1); }

static int64_t unexpected_clock(void *unused) { (void)unused;abort(); }

static void reject_datagram(ohc_native_binding binding) {
    int pair[2];
    CHECK(socketpair(AF_UNIX,SOCK_DGRAM,0,pair)==0);
    ohc_config_read_evidence evidence;
    CHECK(!ohc_owner_configuration_from_owned_bridge_fd(binding,pair[0],unexpected_clock,NULL,
        nil,nil,nil,nil,nil,nil,&evidence));
    CHECK(evidence.stage==OHC_CONFIG_READ_INVALID_ARGUMENT && !evidence.bytes_stored && !evidence.close_errno);
    CHECK(fcntl(pair[0],F_GETFD)==-1 && errno==EBADF);
    CHECK(close(pair[1])==0);
}

int main(int argc,char **argv) {
    alarm(5);
    CHECK(argc==3 && (!strcmp(argv[1],"accept") || !strcmp(argv[1],"refuse")));
    char *end;long keeper=strtol(argv[2],&end,10);
    CHECK(keeper>0 && keeper<=INT_MAX && *end=='\0' && getppid()==(pid_t)keeper);
    CHECK(ohc_private_connected_stream(3) && ohc_private_connected_stream(5));
    /* The fixture's fixed authority is pinned before reading any SCM payload.
     * Spawn ancestry and an exclusive endpoint are not kernel exec identity. */
    issuer.binding=test_record().binding;
    reject_datagram(issuer.binding);
    keychain_budget(issuer.binding);
    device_configuration(issuer.binding);
    const uint8_t pinned[]={1,1,'x',5,1,2,3,4,5,5,6,7,8,9,10,5,11,12,13,14,15};
    CHECK(ohc_inert_config_pin(&custody,&issuer.binding,103,pinned,sizeof(pinned)));
    recipient=(ohc_config_role_receiver){.endpoint=4,.expected_custodian=(pid_t)keeper,.original=issuer.binding};
    refuse=!strcmp(argv[1],"refuse");
    get_byte(5,'G');
    CHECK(ohc_owner_configuration_preflight(&issuer,&recipient.original,103)==!refuse);
    CHECK(snapshots==1 && recipient.consumed && close(4)==0);
    ohc_inert_config_discard(&custody);
    if(refuse) put_byte('D');
    else {
        get_byte(3,'P');
        char probe;
        CHECK(recv(3,&probe,1,MSG_PEEK|MSG_DONTWAIT)==-1 && (errno==EAGAIN || errno==EWOULDBLOCK));
        put_byte('R');
        get_byte(3,-1);put_byte('E');get_byte(5,'Q');
    }
    CHECK(close(3)==0 && close(5)==0);
    return 0;
}
