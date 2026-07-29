/* Line-rate host-path filler for the r12 core scenario. One binary, two
 * roles. It carries no dataset bytes and touches no pod network: it raises
 * the storage host's physical fabric egress to the line-rate ceiling beside
 * the pod-network service load so the composed peak reaches 100 Gbit/s.
 *
 *   filler recv PORT STOP_FILE LOG_FILE
 *   filler send TARGET_IP PORT STREAMS STOP_FILE
 *
 * recv: accepts every connection, drains with a large recv into a reused
 *   buffer, and every two seconds appends "utc=... filler_rx_bps=N".
 * send: opens STREAMS connections and pushes a zero page buffer with
 *   MSG_ZEROCOPY-free plain send in a tight loop until STOP_FILE appears.
 * Stop is checked on a coarse byte interval, never per syscall, so the
 * stat never bounds throughput. */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define BUFSZ (4 << 20)

static volatile int g_stop;
static char g_stop_path[4096];
static _Atomic long long g_bytes;

static int stop_now(void) {
    struct stat st;
    return g_stop || stat(g_stop_path, &st) == 0;
}

static void utc(char *out, size_t n) {
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(out, n, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

static void *drain(void *arg) {
    int fd = (int)(long)arg;
    char *buf = malloc(BUFSZ);
    if (!buf) return NULL;
    for (;;) {
        ssize_t r = recv(fd, buf, BUFSZ, 0);
        if (r <= 0) break;
        atomic_fetch_add(&g_bytes, r);
    }
    free(buf);
    close(fd);
    return NULL;
}

static int run_recv(int argc, char **argv) {
    if (argc != 5) { fprintf(stderr, "recv PORT STOP LOG\n"); return 64; }
    int port = atoi(argv[2]);
    snprintf(g_stop_path, sizeof g_stop_path, "%s", argv[3]);
    FILE *log = fopen(argv[4], "w");
    if (!log) { perror("log"); return 1; }
    remove(g_stop_path);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof addr) ||
        listen(srv, 128)) { perror("bind/listen"); return 1; }
    struct timeval tv = {1, 0};
    setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    long long prev = 0;
    char ts[32];
    time_t next = time(NULL) + 2;
    while (!stop_now()) {
        struct sockaddr_in cli;
        socklen_t cl = sizeof cli;
        int c = accept(srv, (struct sockaddr *)&cli, &cl);
        if (c >= 0) {
            int rb = 16 << 20;
            setsockopt(c, SOL_SOCKET, SO_RCVBUF, &rb, sizeof rb);
            pthread_t th;
            pthread_create(&th, NULL, drain, (void *)(long)c);
            pthread_detach(th);
        }
        if (time(NULL) >= next) {
            long long now = atomic_load(&g_bytes);
            utc(ts, sizeof ts);
            fprintf(log, "utc=%s filler_rx_bps=%lld\n", ts, (now - prev) / 2);
            fflush(log);
            prev = now;
            next += 2;
        }
    }
    fclose(log);
    return 0;
}

static void *push(void *arg) {
    struct sockaddr_in *addr = arg;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return NULL;
    int sb = 16 << 20, one = 1;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (connect(fd, (struct sockaddr *)addr, sizeof *addr)) {
        close(fd);
        return NULL;
    }
    char *buf = calloc(1, BUFSZ);
    long long since = 0;
    while (1) {
        ssize_t s = send(fd, buf, BUFSZ, 0);
        if (s <= 0) break;
        since += s;
        if (since >= (256 << 20)) { if (stop_now()) break; since = 0; }
    }
    free(buf);
    close(fd);
    return NULL;
}

static int run_send(int argc, char **argv) {
    if (argc != 6) { fprintf(stderr, "send IP PORT STREAMS STOP\n"); return 64; }
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(atoi(argv[3]));
    inet_pton(AF_INET, argv[2], &addr.sin_addr);
    int streams = atoi(argv[4]);
    snprintf(g_stop_path, sizeof g_stop_path, "%s", argv[5]);
    remove(g_stop_path);
    pthread_t th[256];
    if (streams > 256) streams = 256;
    for (int i = 0; i < streams; i++)
        pthread_create(&th[i], NULL, push, &addr);
    for (int i = 0; i < streams; i++)
        pthread_join(th[i], NULL);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: filler recv|send ...\n"); return 64; }
    if (!strcmp(argv[1], "recv")) return run_recv(argc, argv);
    if (!strcmp(argv[1], "send")) return run_send(argc, argv);
    fprintf(stderr, "unknown role %s\n", argv[1]);
    return 64;
}
