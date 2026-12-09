#define _GNU_SOURCE
#include "DemoDarwin.h"
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int supplied[2], activation_error;
static size_t supplied_count;
static bool missing_activation;
static uid_t node_owner;

static int fixture_activate(const char *name, int **fds, size_t *count) {
    assert(!strcmp(name,OHC_DEMO_SOCKET_NAME));
    *count=supplied_count;
    if (*count) {
        *fds=malloc(*count*sizeof(**fds));
        assert(*fds);
        memcpy(*fds,supplied,*count*sizeof(**fds));
    }
    return activation_error;
}

static void *fixture_dlsym(void *handle, const char *symbol) {
    assert(handle==RTLD_DEFAULT);
    if (!strcmp(symbol,"launch_activate_socket"))
        return missing_activation ? NULL : (void *)fixture_activate;
    return dlsym(handle,symbol);
}

static int fixture_lstat(const char *path, struct stat *node) {
    if (lstat(path,node)) return -1;
    node->st_uid=node_owner; /* Exercise both cases without requiring root. */
    return 0;
}

#define dlsym fixture_dlsym
#define lstat fixture_lstat
#define main demo_launcher_main
#include "../theos/demo-local/DemoLauncher.c"
#undef main
#undef lstat
#undef dlsym

static int endpoint(const char *path, int type) {
    int fd=socket(AF_UNIX,type,0);
    assert(fd>=0);
    struct sockaddr_un addr={.sun_family=AF_UNIX};
    assert(strlen(path)<sizeof(addr.sun_path));
    strcpy(addr.sun_path,path);
    socklen_t size=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+strlen(path)+1);
    assert(!bind(fd,(struct sockaddr *)&addr,size));
    assert(!chmod(path,0666));
    return fd;
}

static void closed(int fd) {
    assert(fcntl(fd,F_GETFD)==-1 && errno==EBADF);
}

static void refused(const char *path, const char *canonical, const char *expected, int error) {
    const char *stage=NULL;
    assert(inherited_listener(path,canonical,&stage)==-1 && errno==error);
    assert(stage && !strcmp(stage,expected));
    for (size_t i=0;i<supplied_count;i++) closed(supplied[i]);
}

int main(void) {
    char directory[]="/tmp/ohc-demo-launcher.XXXXXX";
    assert(mkdtemp(directory));
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    assert(snprintf(path,sizeof(path),"%s/control.sock",directory)<(int)sizeof(path));

    missing_activation=true;
    refused(path,path,"activation-symbol",ENOSYS);
    missing_activation=false;
    activation_error=ENOENT;
    refused(path,path,"activation",ENOENT);
    activation_error=0;
    refused(path,path,"activation-fds",EPROTO);

    int server=endpoint(path,SOCK_STREAM);
    supplied_count=1;
    supplied[0]=dup(server);
    assert(supplied[0]>=0);
    refused(path,path,"not-listening",EPROTO);
    assert(!listen(server,4));

    supplied_count=2;
    supplied[0]=dup(server);
    supplied[1]=dup(server);
    assert(supplied[0]>=0 && supplied[1]>=0);
    refused(path,path,"activation-fds",EPROTO);
    supplied_count=1;

    supplied[0]=dup(server);
    assert(supplied[0]>=0);
    refused("/different.sock","/different.sock","address",EPROTO);
    node_owner=501;
    supplied[0]=dup(server);
    assert(supplied[0]>=0);
    refused(path,path,"socket-owner",EPROTO);
    node_owner=0;
    assert(!chmod(path,0600));
    supplied[0]=dup(server);
    assert(supplied[0]>=0);
    refused(path,path,"socket-mode",EPROTO);
    assert(!chmod(path,0666));

    const char *stage=NULL;
    supplied[0]=dup(server);
    assert(supplied[0]>=0);
    assert(inherited_listener(path,"/different.sock",&stage)==supplied[0]);
    assert(fcntl(supplied[0],F_GETFD)>=0);
    assert(!close(supplied[0]));

    /* A second accepted spelling must still name the same fixed node. */
    char alias[sizeof(path)];
    assert(snprintf(alias,sizeof(alias),"%s/./control.sock",directory)<(int)sizeof(alias));
    supplied[0]=dup(server);
    assert(supplied[0]>=0);
    assert(inherited_listener(alias,path,&stage)==supplied[0]);
    assert(!close(supplied[0]));
    assert(!unlink(path));
    supplied[0]=dup(server);
    assert(supplied[0]>=0);
    refused(path,path,"lstat",ENOENT);

    int file=open(path,O_WRONLY|O_CREAT|O_EXCL,0666);
    assert(file>=0 && !close(file));
    supplied[0]=dup(server);
    assert(supplied[0]>=0);
    refused(path,path,"socket-node",EPROTO);
    assert(!unlink(path) && !close(server));

    supplied[0]=endpoint(path,SOCK_DGRAM);
    refused(path,path,"socket-type",EPROTO);
    assert(!unlink(path) && !rmdir(directory));
    puts("Demo Launcher check-in: valid stream listener, rejection stages and descriptor ownership passed");
    return 0;
}
