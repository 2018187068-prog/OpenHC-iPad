#ifndef OPENHC_NEARBY_SOCKET_INTERFACE_H
#define OPENHC_NEARBY_SOCKET_INTERFACE_H

/* Index zero is reserved for existing unscoped callers. This is only a routing
 * constraint; the original network still attests the live station separately. */
static inline bool ohc_nearby_socket_on_interface(int fd,unsigned index) {
    if(!index)return true;
#if defined(__APPLE__) && defined(IP_BOUND_IF)
    unsigned actual=0;
    socklen_t size=sizeof(actual);
    return !getsockopt(fd,IPPROTO_IP,IP_BOUND_IF,&actual,&size) &&
        size==sizeof(actual) && actual==index;
#else
    (void)fd;return false;
#endif
}
static inline bool ohc_nearby_scope_socket(int fd,unsigned index) {
    if(!index)return true;
#if defined(__APPLE__) && defined(IP_BOUND_IF)
    return !setsockopt(fd,IPPROTO_IP,IP_BOUND_IF,&index,sizeof(index)) &&
        ohc_nearby_socket_on_interface(fd,index);
#else
    (void)fd;return false;
#endif
}
#endif
