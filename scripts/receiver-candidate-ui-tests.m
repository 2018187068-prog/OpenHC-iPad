#import "../theos/scan-ui/ReceiverController.h"
#import "../theos/scan-owner/ScanOwnerForeground.h"
#import <QuartzCore/QuartzCore.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>
#include "../theos/scan-owner/ScanReceiverViewState.h"
static unsigned checks;
#define R(c) do{++checks;if(!(c)){fprintf(stderr,"RECEIVER_CANDIDATE_UI_FAILED line=%u check=%u\n",(unsigned)__LINE__,checks);exit(2);}}while(0)
static int64_t socketNow(void) {
    struct timespec t={0};R(clock_gettime(CLOCK_MONOTONIC,&t)==0);
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static void awaitSocket(BOOL (^done)(void)) {
    /* Test watchdog only; no product deadline, retry or admission changes. */
    CFTimeInterval end=CACurrentMediaTime()+2;
    while(!done() && CACurrentMediaTime()<end)
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.002]];
    R(done());
}
static void socketFrame(int fd,NSString *kind,uint64_t generation,int64_t deadline) {
    NSMutableDictionary *event=[@{@"kind":kind,@"generation":@(generation),@"deadlineMillis":@(deadline)} mutableCopy];
    if([kind isEqualToString:@"PAIRING_READY"]){event[@"qr"]=@"TEST_ONLY_QR";event[@"pin"]=@"123456";}
    NSData *body=[NSJSONSerialization dataWithJSONObject:event options:0 error:NULL];
    R(body && body.length<=4096);
    uint32_t n=(uint32_t)body.length;
    uint8_t prefix[4]={(uint8_t)(n>>24),(uint8_t)(n>>16),(uint8_t)(n>>8),(uint8_t)n};
    R(send(fd,prefix,2,MSG_DONTWAIT)==2);
    NSMutableData *rest=[NSMutableData dataWithBytes:prefix+2 length:2];[rest appendData:body];
    R(send(fd,rest.bytes,rest.length,MSG_DONTWAIT)==(ssize_t)rest.length);
}
static void foregroundSockets(void) {
    for(unsigned scenario=0;scenario<3;scenario++) {
        int fd[2];R(socketpair(AF_UNIX,SOCK_STREAM,0,fd)==0);
        OHCScanOwnerForeground *client=[[OHCScanOwnerForeground alloc] initWithConnectedDescriptor:fd[0]];R(client!=nil);
        const uint64_t generation=700+scenario;
        const int64_t deadline=socketNow()+10000; /* synthetic absolute owner frame */
        __block unsigned started=0,pairing=0,cleared=0,withdrawn=0;
        __block BOOL visible=NO;
        __block ohc_owner_start_fence fence;ohc_owner_fence_init(&fence);ohc_owner_fence_close(&fence);
        client.publication=^(NSString *kind,uint64_t g,NSString *qr,NSString *pin){
            R(NSThread.isMainThread);R(g==generation);
            if([kind isEqualToString:@"STARTED"]){R(!qr && !pin);R(ohc_owner_fence_bind(&fence,g));started++;}
            else if([kind isEqualToString:@"PAIRING_READY"]){R([qr isEqualToString:@"TEST_ONLY_QR"] && [pin isEqualToString:@"123456"]);pairing++;visible=YES;}
            else if([kind isEqualToString:@"CLEAR_PAIRING"]){R(!qr && !pin);cleared++;visible=NO;}
            else if([kind isEqualToString:@"WITHDRAWN"]){R(!qr && !pin);withdrawn++;visible=NO;}
            else R(NO);
        };
        [client start];
        const int peer=fd[1];
        __block NSMutableData *command=[NSMutableData data];
        awaitSocket(^BOOL{
            char bytes[16];ssize_t n=recv(peer,bytes,sizeof(bytes),MSG_DONTWAIT);
            if(n>0)[command appendBytes:bytes length:(NSUInteger)n];
            return command.length>=6;
        });
        R([command isEqualToData:[@"START\n" dataUsingEncoding:NSASCIIStringEncoding]]);
        socketFrame(fd[1],@"STARTED",generation,deadline);
        awaitSocket(^BOOL{return started==1;});R(fence.generation==generation && fence.closed && !visible);
        /* Ordered stale frame precedes valid publication: draining proves rejection. */
        socketFrame(fd[1],@"PAIRING_READY",generation-1,deadline);
        socketFrame(fd[1],@"PAIRING_READY",generation,deadline);
        awaitSocket(^BOOL{return pairing==1;});R(started==1 && visible && !withdrawn && !cleared);
        if(scenario==0){close(fd[1]);fd[1]=-1;} /* real EOF */
        else if(scenario==1)[client stop];
        else socketFrame(fd[1],@"PAIRING_READY",generation,deadline+1); /* renewal rejected */
        awaitSocket(^BOOL{return withdrawn!=0;});
        R(!visible && cleared && pairing==1 && started==1 && fence.closed);
        R(!ohc_owner_start_allowed(&fence)); /* local withdrawal is not recovery */
        client.publication=nil;
        if(fd[1]>=0)close(fd[1]);
    }
    puts("RECEIVER_FOREGROUND_SOCKET_CASES_OK=3");
}
void OHCCheckReceiverCandidateUI(void) {
    R(NSThread.isMainThread);
    R([OHCScanOwnerForeground productionClient]==nil);
    OHCReceiverController *c=[OHCReceiverController new];[c loadViewIfNeeded];
    R(c.qrView.hidden && !c.qrView.image && !c.pinLabel.text);
    [c startReceiver];
    R([c.statusLabel.text containsString:@"TRUSTED_LAUNCH_FD_CALLER_RECOVERY_UNVERIFIED"]);
    R(c.startButton.enabled && !c.stopButton.enabled);
    R(c.qrView.hidden && !c.qrView.image && !c.pinLabel.text);
    [c stopReceiver];[c stopReceiver];R(!c.stopButton.enabled && c.qrView.hidden && c.startButton.enabled);
    [c invalidateForBackground];[c startReceiver];R(!c.startButton.enabled && c.qrView.hidden);
    [c resumeForeground];[c startReceiver];R(c.startButton.enabled && !c.stopButton.enabled && c.qrView.hidden);
    printf("RECEIVER_CANDIDATE_UI_DENY_ASSERTIONS_OK=%u\n",checks);
    foregroundSockets();
    printf("RECEIVER_FOREGROUND_SOCKET_ASSERTIONS_OK=%u\n",checks);
}
