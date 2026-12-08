#ifndef OHC_SCAN_TARGET_RECOVERY_FACTS_OS_H
#define OHC_SCAN_TARGET_RECOVERY_FACTS_OS_H
/* Private OS link boundary. Only the standalone fixture replaces these OS
 * reads. No executable, label, path, opcode or provider comes from IPC. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { OHC_T_JOB_DAEMON, OHC_T_JOB_TOOL, OHC_T_JOB_LE, OHC_T_JOB_STACK, OHC_T_JOB_LEGACY_RECOVERY, OHC_T_JOB_COUNT, OHC_T_JOB_START=OHC_T_JOB_COUNT };
#define OHC_T_JOB_BYTES 16384
#define OHC_T_PID_LIMIT 4096
#define OHC_T_PATH_BYTES 4096
#define OHC_T_STACK_PROGRAM "/var/jb/usr/bin/BTdaemon"
#define OHC_T_SOCKET "/tmp/BTstack"

typedef struct { int status; size_t size; char bytes[OHC_T_JOB_BYTES]; } ohc_t_job_output;
typedef struct { uint32_t pid, parent, uid; uint64_t start_s, start_us; } ohc_t_process;
typedef struct { uint32_t pid, uid, version; char path[OHC_T_PATH_BYTES]; } ohc_t_peer;

bool ohc_t_os_job(unsigned, int64_t, ohc_t_job_output *);
bool ohc_t_os_pids(uint32_t [OHC_T_PID_LIMIT], size_t *, int64_t);
bool ohc_t_os_path(uint32_t, char [OHC_T_PATH_BYTES], int64_t);
bool ohc_t_os_process(uint32_t, int64_t, ohc_t_process *);
bool ohc_t_os_stack_path(char [OHC_T_PATH_BYTES], int64_t);
int ohc_t_os_connect(uint32_t, int64_t); /* refuses launchd ownership/activation */
bool ohc_t_os_peer(int, int64_t, ohc_t_peer *);
bool ohc_t_os_io(int, void *, size_t, bool sending, int64_t);
void ohc_t_os_close(int);
#endif
