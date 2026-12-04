/* Test-only access to the private UID check for unprivileged POSIX runners.
 * The public deployment entry has no alternate owner value. */
#include "../theos/scan-owner/ScanOwnerStateDirectory.c"
#include <assert.h>
#include <stdio.h>

static const char *const paths[]={"var","var/lib","var/lib/openhc","var/lib/openhc/owner"};

static int first_free(int root) {
    int fd=dup(root);assert(fd>=0 && close(fd)==0);return fd;
}

static void reject(int root,uid_t owner,int free_fd) {
    assert(open_directory(root,owner)==-1);
    assert(first_free(root)==free_fd);
}

int main(int argc,char **argv) {
    assert(argc==2);
    int root=open(argv[1],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    assert(root>=0 && fchmod(root,0700)==0);
    uid_t owner=geteuid();
    int free_fd=first_free(root);
    assert(ohc_owner_state_directory_open(-1)==-1 && errno==EBADF);
    for(unsigned i=0;i<4;i++) {
        assert(open_directory(root,owner)==-1 && errno==ENOENT);
        assert(first_free(root)==free_fd);
        struct stat st;
        assert(fstatat(root,paths[i],&st,AT_SYMLINK_NOFOLLOW)==-1 && errno==ENOENT);
        mode_t mode=i==3?0700:0755;
        assert(mkdirat(root,paths[i],mode)==0 && fchmodat(root,paths[i],mode,0)==0);
    }
    int leaf=open_directory(root,owner);assert(leaf>=0 && leaf!=root);
    int flags=fcntl(leaf,F_GETFD);assert(flags>=0 && (flags&FD_CLOEXEC));
    assert((fcntl(leaf,F_GETFL)&O_ACCMODE)==O_RDONLY);
    struct stat a,b;
    assert(fstat(leaf,&a)==0 && fstatat(root,paths[3],&b,AT_SYMLINK_NOFOLLOW)==0);
    assert(a.st_dev==b.st_dev && a.st_ino==b.st_ino);
    static const char sibling[]="var/lib/openhc/no-radio-once";
    assert(open_leaf(root,owner,"no-radio-once")==-1 && errno==ENOENT);
    assert(symlinkat("owner",root,sibling)==0);
    assert(open_leaf(root,owner,"no-radio-once")==-1);
    assert(unlinkat(root,sibling,0)==0 && mkdirat(root,sibling,0700)==0);
    int isolated=open_leaf(root,owner,"no-radio-once");
    assert(isolated>=0 && fstat(isolated,&b)==0 && (a.st_dev!=b.st_dev || a.st_ino!=b.st_ino));
    assert(close(isolated)==0);
    assert(fstatat(leaf,"recovery.lock",&b,AT_SYMLINK_NOFOLLOW)==-1 && errno==ENOENT);
    assert(fstatat(leaf,"recovery.journal",&b,AT_SYMLINK_NOFOLLOW)==-1 && errno==ENOENT);
    assert(close(leaf)==0 && first_free(root)==free_fd);
    leaf=ohc_owner_state_directory_open(root);
    if(owner==0)assert(leaf>=0 && close(leaf)==0);
    else assert(leaf==-1 && errno==EPERM);
    reject(root,owner^1u,free_fd);

    assert(fchmod(root,0777)==0);reject(root,owner,free_fd);assert(fchmod(root,0700)==0);
    assert(fchmodat(root,paths[0],0400,0)==0);reject(root,owner,free_fd);
    assert(fchmodat(root,paths[0],0755,0)==0);
    for(unsigned i=0;i<4;i++) {
        const char *path=paths[i];
        assert(fchmodat(root,path,i==3?0755:0775,0)==0);
        reject(root,owner,free_fd);
        assert(fchmodat(root,path,i==3?0700:0755,0)==0);
        /* A link into the *correct*, safe tree must still fail at every hop. */
        assert(renameat(root,path,root,"relocated")==0);
        const char *const targets[]={"relocated","../relocated","../../relocated","../../../relocated"};
        assert(symlinkat(targets[i],root,path)==0);
        assert(fstatat(root,path,&b,0)==0 && S_ISDIR(b.st_mode));
        reject(root,owner,free_fd);
        assert(unlinkat(root,path,0)==0);
        int file=openat(root,path,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);assert(file>=0);
        assert(ohc_owner_state_directory_open(file)==-1 && errno==ENOTDIR);
        assert(close(file)==0);
        reject(root,owner,free_fd);
        assert(unlinkat(root,path,0)==0 && renameat(root,"relocated",root,path)==0);
    }
    assert(fcntl(root,F_GETFD)>=0 && close(root)==0);
    return 0;
}
