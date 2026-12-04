#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "../theos/scan-no-radio-once/Grant.h"
#include "receiver-recovery-test-support.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned calls,fail_at;
static int sync_check(int fd) {
    if(++calls==fail_at){errno=EIO;return -1;}
    return fsync(fd);
}
#define fsync sync_check
#include "../theos/scan-no-radio-once/Grant.c"
#undef fsync

static int64_t times[2];
static unsigned sample;
static int64_t clock_ms(void) {assert(sample<2);return times[sample++];}
static bool consume(int dir,const ohc_once_terms *p,int64_t first,int64_t last) {
    times[0]=first;times[1]=last;sample=0;
    return ohc_once_consume(dir,p,clock_ms);
}
static int directory(int root,const char *name) {
    int dir=openat(root,name,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    assert(dir>=0);return dir;
}
static int fresh(int root,const char *name) {
    assert(!mkdirat(root,name,0700));return directory(root,name);
}
static void marker(int dir,const char *name) {
    int fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    assert(fd>=0 && !close(fd));
}
static void no_marker(int dir,const char *name) {
    struct stat st;
    assert(fstatat(dir,name,&st,AT_SYMLINK_NOFOLLOW)==-1 && errno==ENOENT);
}
static void race(int root,const char *name,const ohc_once_terms *p) {
    int dir=fresh(root,name);
    assert(ohc_once_publish(dir,p) && !close(dir));
    int gate[2];assert(!pipe(gate));
    pid_t workers[8];
    for(unsigned i=0;i<8;i++) {
        workers[i]=fork();assert(workers[i]>=0);
        if(!workers[i]) {
            char byte;
            assert(!close(gate[1]) && read(gate[0],&byte,1)==0 && !close(gate[0]));
            int work=directory(root,name);
            bool receipt=consume(work,p,100,101);
            assert(!close(work));_exit(receipt?0:1);
        }
    }
    assert(!close(gate[0]) && !close(gate[1]));
    unsigned wins=0;
    for(unsigned i=0;i<8;i++) {
        int status;assert(waitpid(workers[i],&status,0)==workers[i] && WIFEXITED(status));
        assert(WEXITSTATUS(status)<=1);wins+=WEXITSTATUS(status)==0;
    }
    assert(wins==1);
    dir=directory(root,name);
    assert(!consume(dir,p,100,101) && !ohc_once_publish(dir,p) && !close(dir));
}

int main(int argc,char **argv) {
    assert(argc==2);umask(077);
    int root=open(argv[1],O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);assert(root>=0);
    ohc_once_terms p={.boot={1,2,3},.scope=OHC_ONCE_NO_RADIO,.signed_at=100,
        .binding=test_record().binding};
    int dir=fresh(root,"terms-check");
    assert(!consume(dir,&p,100,101) && ohc_once_publish(dir,&p) && !ohc_once_publish(dir,&p));
    for(unsigned i=0;i<6;i++) {
        ohc_once_terms wrong=p;
        switch(i) {
            case 0:wrong.boot[0]++;break;
            case 1:wrong.scope++;break;
            case 2:wrong.binding.launch.instance[0]++;wrong.binding.video.instance[0]++;break;
            case 3:wrong.signed_at--;break;
            case 4:wrong.binding.launch.deadline++;wrong.binding.video.deadline++;break;
            case 5:wrong.signed_at=wrong.binding.launch.deadline;break;
        }
        assert(!consume(dir,&wrong,100,101));no_marker(dir,"spent");
    }
    assert(!consume(dir,&p,99,100) && !consume(dir,&p,-1,101));no_marker(dir,"spent");
    assert(consume(dir,&p,100,101) && !consume(dir,&p,100,101) && !close(dir));

    for(unsigned i=0;i<3;i++) {
        static const char *const names[]={"late","rollback","clock-unknown"};
        int64_t last[]={p.binding.launch.deadline,100,-1};
        dir=fresh(root,names[i]);assert(ohc_once_publish(dir,&p));
        assert(!consume(dir,&p,101,last[i]) && !close(dir));
        dir=directory(root,names[i]);assert(!consume(dir,&p,100,101) && !close(dir));
    }
    for(unsigned i=1;i<=2;i++) {
        static const char *const publish[]={"publish-file-sync","publish-dir-sync"};
        static const char *const spend[]={"spend-file-sync","spend-dir-sync"};
        dir=fresh(root,publish[i-1]);calls=0;fail_at=i;
        assert(!ohc_once_publish(dir,&p) && calls==i);no_marker(dir,"published");
        assert(!close(dir));dir=directory(root,publish[i-1]);fail_at=0;
        assert(!ohc_once_publish(dir,&p) && !consume(dir,&p,100,101) && !close(dir));

        dir=fresh(root,spend[i-1]);assert(ohc_once_publish(dir,&p));calls=0;fail_at=i;
        assert(!consume(dir,&p,100,101) && calls==i && sample==1 && !close(dir));
        dir=directory(root,spend[i-1]);fail_at=0;
        assert(!consume(dir,&p,100,101) && !ohc_once_publish(dir,&p) && !close(dir));
    }
    dir=fresh(root,"partial");marker(dir,"published");marker(dir,"terms");
    assert(!consume(dir,&p,100,101) && !ohc_once_publish(dir,&p) && !close(dir));
    dir=fresh(root,"bad-link");assert(ohc_once_publish(dir,&p) && !symlinkat("missing",dir,"spent"));
    assert(!consume(dir,&p,100,101) && !close(dir));
    dir=fresh(root,"bad-mode");assert(ohc_once_publish(dir,&p) && !fchmodat(dir,"terms",0644,0));
    assert(!consume(dir,&p,100,101) && !close(dir));
    dir=fresh(root,"unknown-spent");assert(ohc_once_publish(dir,&p));marker(dir,"spent");
    assert(!consume(dir,&p,100,101) && !close(dir));
    race(root,"race",&p);
    assert(!close(root));
    puts("NO_RADIO_STORAGE_POSIX_OK;EXCLUSIVE_PROCESS_RACE=8;NO_JOB_OR_AUTHORITY");
}
