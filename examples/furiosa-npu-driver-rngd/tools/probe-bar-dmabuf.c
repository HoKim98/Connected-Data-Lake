// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

struct bar_info {
    uint64_t physical;
    uint64_t size;
} __attribute__((packed));
struct bar_region {
    uint64_t offset;
    uint64_t size;
    int32_t fd;
} __attribute__((packed));

#define BAR_GET_INFO _IOWR('N', 0, struct bar_info)
#define BAR_EXPORT_DMABUF _IOWR('N', 1, struct bar_region)

int main(void) {
    const size_t length = 4096;
    int bar = open("/dev/rngd/npu0bar4", O_RDWR | O_CLOEXEC);
    if (bar < 0) { perror("bar open"); return 1; }
    struct bar_info info = {0};
    if (ioctl(bar, BAR_GET_INFO, &info) < 0) { perror("bar info"); return 2; }
    printf("BAR_INFO physical=0x%llx size=%llu\n",
           (unsigned long long)info.physical, (unsigned long long)info.size);
    struct bar_region region = { .offset = 256ULL * 1024 * 1024 + 8192,
                                 .size = length, .fd = -1 };
    if (info.size < region.offset + region.size) return 3;
    if (ioctl(bar, BAR_EXPORT_DMABUF, &region) < 0) {
        perror("bar export dmabuf"); return 4;
    }
    printf("BAR_DMABUF_FD=%d offset=%llu size=%llu\n", region.fd,
           (unsigned long long)region.offset, (unsigned long long)region.size);
    if (region.fd < 0) return 5;
    volatile uint8_t *map = mmap(NULL, length, PROT_READ | PROT_WRITE,
                                 MAP_SHARED, region.fd, 0);
    if (map == MAP_FAILED) { perror("dmabuf mmap"); return 6; }
    uint8_t saved[4096];
    for (size_t i = 0; i < length; ++i) saved[i] = map[i];
    uint64_t hash = 1469598103934665603ULL;
    for (size_t i = 0; i < length; ++i) hash = (hash ^ saved[i]) * 1099511628211ULL;
    printf("BAR_DMABUF_INITIAL_FNV64=%016llx\n", (unsigned long long)hash);
    for (size_t i = 0; i < length; ++i) map[i] = (uint8_t)((i * 31u + 73u) & 255u);
    int exact = 1;
    for (size_t i = 0; i < length; ++i)
        if (map[i] != (uint8_t)((i * 31u + 73u) & 255u)) exact = 0;
    printf("BAR_DMABUF_WRITE_READ_EXACT=%d\n", exact);
    for (size_t i = 0; i < length; ++i) map[i] = saved[i];
    int restored = 1;
    for (size_t i = 0; i < length; ++i) if (map[i] != saved[i]) restored = 0;
    printf("BAR_DMABUF_RESTORED=%d\n", restored);
    munmap((void *)map, length);
    close(region.fd);
    close(bar);
    return exact && restored ? 0 : 7;
}
