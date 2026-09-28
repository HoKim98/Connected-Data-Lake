// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

struct p2pmem_info {
    char bdf[16];
    uint64_t physical;
    uint64_t size;
} __attribute__((packed));

#define GET_INFO _IOWR('N', 0, struct p2pmem_info)
#define GET_DISTANCE _IOWR('N', 1, char[16])

int main(void) {
    const size_t length = 4096;
    int fd = open("/dev/rngd/npu0p2pmem", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("p2pmem open"); return 1; }
    struct p2pmem_info info = {0};
    if (ioctl(fd, GET_INFO, &info) < 0) { perror("p2pmem info"); return 2; }
    printf("P2PMEM_INFO bdf=%s physical=0x%llx size=%llu\n", info.bdf,
           (unsigned long long)info.physical, (unsigned long long)info.size);
    if (info.size < length || info.physical == 0) return 3;
    char target[16] = {0};
    memcpy(target, info.bdf, sizeof(target));
    int distance = ioctl(fd, GET_DISTANCE, target);
    printf("P2PMEM_SELF_DISTANCE=%d\n", distance);
    if (distance < 0) { perror("p2pmem distance"); return 6; }
    volatile uint8_t *map = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) { perror("p2pmem mmap"); return 4; }
    printf("P2PMEM_MMAP_OK length=%zu\n", length);
    uint8_t saved[4096];
    for (size_t i = 0; i < length; ++i) saved[i] = map[i];
    uint64_t initial = 1469598103934665603ULL;
    for (size_t i = 0; i < length; ++i) initial = (initial ^ saved[i]) * 1099511628211ULL;
    printf("P2PMEM_INITIAL_FNV64=%016llx\n", (unsigned long long)initial);
    for (size_t i = 0; i < length; ++i) map[i] = (uint8_t)((i * 29u + 71u) & 255u);
    int exact = 1;
    for (size_t i = 0; i < length; ++i)
        if (map[i] != (uint8_t)((i * 29u + 71u) & 255u)) exact = 0;
    printf("P2PMEM_WRITE_READ_EXACT=%d\n", exact);
    for (size_t i = 0; i < length; ++i) map[i] = saved[i];
    int restored = 1;
    for (size_t i = 0; i < length; ++i) if (map[i] != saved[i]) restored = 0;
    printf("P2PMEM_RESTORED=%d\n", restored);
    munmap((void *)map, length);
    close(fd);
    return exact && restored ? 0 : 5;
}
