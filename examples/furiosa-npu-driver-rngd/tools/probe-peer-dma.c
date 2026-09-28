// SPDX-License-Identifier: GPL-2.0
// A two-card Linux KVM/VFIO probe. Save and restore both HBM spans.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <unistd.h>

#define FROM_DEVICE _IOWR('N', 3, struct pdma_desc)
#define TO_DEVICE _IOWR('N', 2, struct pdma_desc)
#define SET_GROUP _IOC(_IOC_READ | _IOC_WRITE, 'N', 5, 8)
#define UNSET_GROUP _IO('N', 6)
#define ATS_ENABLE _IOWR('R', 1, unsigned long)
#define INWARD UINT64_C(0xc020000000)
#define PHYSICAL (INWARD + (UINT64_C(256) << 20))
#define HBM_BASE UINT64_C(0xc000000000)
#define LENGTH 4096

struct pdma_desc {
    uint64_t src, dst;
    uint32_t size, flags;
} __attribute__((packed));
struct peer_desc {
    uint32_t file_id, npu_id;
    uint64_t dram_addr, dram_size;
} __attribute__((packed));
struct dmar_group {
    uint32_t local_file_id;
    uint16_t ats, remote_num;
    struct peer_desc remote[1];
} __attribute__((packed));

static uint8_t save_a[LENGTH], save_b[LENGTH], pattern_a[LENGTH], pattern_b[LENGTH], seen[LENGTH];

static int transfer(int fd, int write, uint8_t *bytes) {
    struct pdma_desc desc = {
        .src = write ? (uintptr_t)bytes : PHYSICAL,
        .dst = write ? PHYSICAL : (uintptr_t)bytes,
        .size = LENGTH,
    };
    ssize_t count = ioctl(fd, write ? TO_DEVICE : FROM_DEVICE, &desc);
    if (count != LENGTH) {
        fprintf(stderr, "LOCAL_DMA_WRITE_%d count=%zd errno=%d\n", write, count, errno);
        return -1;
    }
    return 0;
}

int main(void) {
    int local_a = -1, local_b = -1, group_fd = -1, remote = -1;
    int saved_a = 0, saved_b = 0, result = 1, group_active = 0;
    local_a = open("/dev/rngd/npu0ch0", O_RDWR);
    local_b = open("/dev/rngd/npu1ch0", O_RDWR);
    group_fd = open("/dev/rngd/npu0dmar", O_RDWR);
    remote = open("/dev/rngd/npu0ch0r", O_RDWR);
    if (local_a < 0 || local_b < 0 || group_fd < 0 || remote < 0) {
        fprintf(stderr, "PEER_OPEN errno=%d\n", errno); goto out;
    }
    if (transfer(local_a, 0, save_a)) goto out;
    saved_a = 1;
    if (transfer(local_b, 0, save_b)) goto out;
    saved_b = 1;
    for (size_t i = 0; i < LENGTH; ++i) {
        pattern_a[i] = (uint8_t)(i * 73u + 19u);
        pattern_b[i] = (uint8_t)(i * 29u + 101u);
    }
    if (transfer(local_a, 1, pattern_a)) goto out;

    struct dmar_group group = {
        .local_file_id = 0, .ats = 0, .remote_num = 1,
        .remote = {{.file_id = 1, .npu_id = 1}},
    };
    if (ioctl(group_fd, SET_GROUP, &group)) {
        fprintf(stderr, "PEER_GROUP_SET errno=%d\n", errno); goto out;
    }
    group_active = 1;
    uint64_t peer = group.remote[0].dram_addr + (INWARD - HBM_BASE);
    printf("PEER_GROUP_READY mapped=%#llx size=%#llx transfer=%#llx\n",
           (unsigned long long)group.remote[0].dram_addr,
           (unsigned long long)group.remote[0].dram_size,
           (unsigned long long)peer);
    fflush(stdout);
    unsigned long ats = 0;
    if (ioctl(remote, ATS_ENABLE, &ats)) {
        fprintf(stderr, "PEER_ATS_ZERO errno=%d\n", errno); goto out;
    }
    struct iovec vector = {.iov_base = (void *)(uintptr_t)peer, .iov_len = LENGTH};
    ssize_t count = preadv(remote, &vector, 1, (off_t)INWARD);
    printf("PEER_LOCAL_TO_REMOTE bytes=%zd errno=%d\n", count, count < 0 ? errno : 0);
    fflush(stdout);
    if (count != LENGTH) goto out;
    if (transfer(local_b, 0, seen) || memcmp(pattern_a, seen, LENGTH)) {
        fprintf(stderr, "PEER_FORWARD_PAYLOAD_MISMATCH\n"); goto out;
    }
    puts("PEER_FORWARD_EXACT=1"); fflush(stdout);

    if (transfer(local_b, 1, pattern_b)) goto out;
    count = pwritev(remote, &vector, 1, (off_t)INWARD);
    printf("PEER_REMOTE_TO_LOCAL bytes=%zd errno=%d\n", count, count < 0 ? errno : 0);
    fflush(stdout);
    if (count != LENGTH) goto out;
    if (transfer(local_a, 0, seen) || memcmp(pattern_b, seen, LENGTH)) {
        fprintf(stderr, "PEER_REVERSE_PAYLOAD_MISMATCH\n"); goto out;
    }
    puts("PEER_REVERSE_EXACT=1"); fflush(stdout);
    result = 0;

out:
    if (saved_b && transfer(local_b, 1, save_b)) result = 1;
    if (saved_a && transfer(local_a, 1, save_a)) result = 1;
    if (saved_a && saved_b && result == 0) {
        puts("PEER_HBM_RESTORED=1"); fflush(stdout);
    }
    if (group_active && ioctl(group_fd, UNSET_GROUP, 0)) {
        fprintf(stderr, "PEER_GROUP_UNSET errno=%d\n", errno); result = 1;
    }
    if (remote >= 0) close(remote);
    if (group_fd >= 0) close(group_fd);
    if (local_b >= 0) close(local_b);
    if (local_a >= 0) close(local_a);
    return result;
}
