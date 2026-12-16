#pragma once
#include <stdbool.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>

#define AP_DIRECTORY "/private/var/db/openhc-wifid-ap"
#define AP_SOCKET AP_DIRECTORY "/read.sock"
#define AP_FAILURE AP_DIRECTORY "/ipc-failure"
#define AP_READER "/var/jb/usr/libexec/openhc-ap-read"
#define AP_DAEMON "/usr/sbin/wifid"
#define AP_REQUEST "AP1\n"

bool ap_directory(void);
bool ap_endpoint(struct stat *info);
bool ap_same_endpoint(const struct stat *before);
bool ap_peer(int fd, const char *expected);
bool ap_nonblocking(int fd);
bool ap_receive(int fd, void *buffer, size_t size);
extern const struct sockaddr_un ap_address;
