#include "DemoDarwin.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void ancillary(int fd,char byte,const int *fds,unsigned count) {
    union { struct cmsghdr header; unsigned char bytes[CMSG_SPACE(4*sizeof(int))]; } control={0};
    struct iovec iov={&byte,1};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,
        .msg_controllen=CMSG_SPACE(count*sizeof(int))};
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));
    memcpy(CMSG_DATA(c),fds,count*sizeof(int));
    assert(sendmsg(fd,&msg,0)==1);
}

int main(void) {
    int s[2],a[2],b[2],passed[2];
    ohc_demo_event out,transfer={.stage=OHC_DEMO_STAGE_OWNER_CONNECTED,.video={.generation=774}};
    assert(!demo_socketpair(s));
    assert(demo_channel_live(s[0]));
    int32_t arm_ack=0,received=-1;
    assert(!demo_write(s[1],&arm_ack,sizeof(arm_ack),demo_now()+100));
    assert(demo_channel_live(s[0])); /* Readable ACK is not a revoked Owner. */
    assert(recv(s[0],&received,sizeof(received),0)==sizeof(received) && received==arm_ack);
    close(s[1]);
    assert(!demo_channel_live(s[0]));
    close(s[0]);
    assert(!demo_socketpair(s) && !demo_socketpair(a) && !demo_socketpair(b));
    assert(demo_read_event(s[0],&out,passed,demo_now()+5)==-1 && errno==ETIMEDOUT);
    int fds[]={a[1],b[1]};
    pid_t pid=fork();assert(pid>=0);
    if(!pid) {
        close(s[0]);ancillary(s[1],'D',fds,2);
        assert(!demo_write(s[1],&transfer,7,demo_now()+1000));
        usleep(20000);
        assert(!demo_write(s[1],(char *)&transfer+7,sizeof(transfer)-7,demo_now()+1000));
        _exit(0);
    }
    close(s[1]);
    assert(demo_read_event(s[0],&out,passed,demo_now()+1000)==1 && out.video.generation==774);
    assert(fcntl(passed[0],F_GETFD)&FD_CLOEXEC);assert(fcntl(passed[1],F_GETFD)&FD_CLOEXEC);
    assert(!demo_write(passed[0],"A",1,demo_now()+100));
    assert(!demo_write(passed[1],"B",1,demo_now()+100));
    char data;
    assert(read(a[0],&data,1)==1 && data=='A');assert(read(b[0],&data,1)==1 && data=='B');
    close(passed[0]);close(passed[1]);
    int status;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(demo_read_event(s[0],&out,passed,demo_now()+100)==0);close(s[0]);

    for(int test=0;test<5;test++) {
        assert(!demo_socketpair(s));
        ohc_demo_event frame=transfer;
        if(test==0)ancillary(s[1],'D',fds,1);
        if(test==1)assert(!demo_write(s[1],"D",1,demo_now()+100));
        if(test==2) {ancillary(s[1],'D',fds,2);frame.stage=OHC_DEMO_STAGE_IDLE;}
        if(test==3)ancillary(s[1],'D',fds,2);
        if(test==4) {
            assert(!demo_write(s[1],"D",1,demo_now()+100));
            ancillary(s[1],'Z',fds,2); /* descriptors attached inside payload */
        }
        assert(!demo_write(s[1],&frame,test==3?5:sizeof(frame),demo_now()+100));close(s[1]);
        assert(demo_read_event(s[0],&out,passed,demo_now()+100)==-1 && errno==EPROTO);
        assert(passed[0]==-1 && passed[1]==-1);close(s[0]);
    }
    /* If any rejected frame leaked a copy, close of all real writers would
     * not yield EOF on both peers. */
    close(a[1]);close(b[1]);
    assert(read(a[0],&data,1)==0 && read(b[0],&data,1)==0);
    close(a[0]);close(b[0]);
    puts("Demo stream/descriptor fixtures passed");
}
