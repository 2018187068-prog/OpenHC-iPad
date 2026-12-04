#include "InertProcess.h"
#include <unistd.h>
int main(int argc,char **argv) {
    (void)argv;
    if(argc!=1)return 2;
    int result=id_child(ID_FD);
    (void)close(ID_FD);
    return result;
}
