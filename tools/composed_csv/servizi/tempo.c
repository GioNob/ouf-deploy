/* Solo CLOCK_REALTIME. Il byte condiviso esprime ore, mai una data host. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static volatile unsigned char *ore;
static int osservato = -1;

/* Conferma solo quando il processo principale legge effettivamente l'ora. */
static void conferma(unsigned char n) {
    if (__atomic_load_n(&osservato, __ATOMIC_RELAXED) == n || getpid() != 1) return;
    if (__atomic_exchange_n(&osservato, n, __ATOMIC_RELAXED) == n) return;
    int fd = open("/tmp/d166-clock", O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW, 0600);
    if (fd >= 0) {
        char valore[2] = {'0'+n/10, '0'+n%10};
        write(fd, valore, 2);
        close(fd);
    }
}
__attribute__((constructor)) static void inizializza(void) {
    int fd = open("/tempo/ore", O_RDONLY);
    if (fd < 0) _exit(110);
    ore = mmap(NULL, 1, PROT_READ, MAP_SHARED, fd, 0);
    if (ore == MAP_FAILED) _exit(111);
    close(fd);
}

int clock_gettime(clockid_t id, struct timespec *ts) {
    int rc = syscall(SYS_clock_gettime, id, ts);
    if (!rc && ore && (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE))
    {
        unsigned char n = *ore;
        ts->tv_sec += n * 3600;
        conferma(n);
    }
    return rc;
}

int gettimeofday(struct timeval *tv, void *zone) {
    int rc = syscall(SYS_gettimeofday, tv, zone);
    if (!rc && ore) {
        unsigned char n = *ore;
        tv->tv_sec += n * 3600;
        conferma(n);
    }
    return rc;
}

time_t time(time_t *out) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts)) return -1;
    if (out) *out = ts.tv_sec;
    return ts.tv_sec;
}
