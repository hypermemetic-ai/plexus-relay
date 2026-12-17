// RELAY-12's Linux timing wrapper, used only by profile-terminal.mjs.
// Keep the underlying sync call, its result and errno intact.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static int logfd = -1;
static int (*real_fsync)(int);
static int (*real_fdatasync)(int);

__attribute__((constructor)) static void setup(void) {
    real_fsync = dlsym(RTLD_NEXT, "fsync");
    real_fdatasync = dlsym(RTLD_NEXT, "fdatasync");
    const char* file = getenv("SYNC_TRACE_FILE");
    if (file) logfd = open(file, O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC, 0600);
}
static long long nanos(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}
static int timed(int fd, int (*actual)(int), char kind) {
    long long start = nanos();
    int rc = actual(fd), saved = errno;
    long long end = nanos();
    if (logfd >= 0) {
        char proc[64], path[PATH_MAX+1], msg[PATH_MAX+128];
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(proc, path, sizeof(path)-1);
        if (n < 0) n = 0;
        path[n] = 0;
        int bytes = snprintf(msg, sizeof(msg), "%lld %lld %d %d %c %s\n", start, end, getpid(), rc, kind, path);
        if (bytes > 0 && (size_t)bytes < sizeof(msg)) (void)write(logfd, msg, bytes);
    }
    errno = saved;
    return rc;
}
int fsync(int fd) { return timed(fd, real_fsync, 'f'); }
int fdatasync(int fd) { return timed(fd, real_fdatasync, 'd'); }
