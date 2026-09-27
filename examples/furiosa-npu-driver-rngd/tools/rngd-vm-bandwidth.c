// SPDX-License-Identifier: GPL-2.0
/*
 * Diagnostic for the driver's local PLDA user-buffer path. Execute only in
 * the reserved Linux VFIO guest. Each physical HBM extent is saved before
 * writing and restored after completed commands; ambiguous submissions are
 * reported without a restoration claim.
 *
 * Build: cc -O2 -static -Wall -Wextra -o rngd-vm-bandwidth rngd-vm-bandwidth.c
 */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/io_uring.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define HBM_TEST_ADDRESS UINT64_C(0xc020000000)
#define PF_HBM_OFFSET UINT64_C(0x10000000)
#define TRANSFER_BYTES (128u * 1024u * 1024u)
#define CHANNEL_BYTES (TRANSFER_BYTES / 4u)
#define URING_ROUNDS 8u

struct pdma_desc {
    uint64_t src;
    uint64_t dst;
    uint32_t size;
    uint32_t flags;
} __attribute__((packed));

#define TO_DEVICE _IOWR('N', 2, struct pdma_desc)
#define FROM_DEVICE _IOWR('N', 3, struct pdma_desc)

struct scatter_io {
    uint64_t count;
    uint64_t desc_addr;
} __attribute__((packed));

struct scatter_desc {
    uint64_t src;
    uint64_t dst;
    uint64_t size;
} __attribute__((packed));

struct ring {
    int fd;
    void *sq_map;
    size_t sq_bytes;
    void *cq_map;
    size_t cq_bytes;
    struct io_uring_sqe *sqes;
    size_t sqes_bytes;
    volatile unsigned *sq_head;
    volatile unsigned *sq_tail;
    volatile unsigned *sq_mask;
    volatile unsigned *sq_array;
    volatile unsigned *cq_head;
    volatile unsigned *cq_tail;
    volatile unsigned *cq_mask;
    struct io_uring_cqe *cqes;
};

static void ring_close(struct ring *ring) {
    if (ring->sqes && ring->sqes != MAP_FAILED)
        munmap(ring->sqes, ring->sqes_bytes);
    if (ring->cq_map && ring->cq_map != MAP_FAILED && ring->cq_map != ring->sq_map)
        munmap(ring->cq_map, ring->cq_bytes);
    if (ring->sq_map && ring->sq_map != MAP_FAILED)
        munmap(ring->sq_map, ring->sq_bytes);
    if (ring->fd >= 0) close(ring->fd);
    memset(ring, 0, sizeof(*ring));
    ring->fd = -1;
}

static int ring_open(struct ring *ring) {
    memset(ring, 0, sizeof(*ring));
    ring->fd = -1;
    struct io_uring_params params = {0};
    ring->fd = syscall(__NR_io_uring_setup, 8u, &params);
    if (ring->fd < 0) return -1;
    ring->sq_bytes = params.sq_off.array + params.sq_entries * sizeof(unsigned);
    ring->cq_bytes = params.cq_off.cqes + params.cq_entries * sizeof(struct io_uring_cqe);
    if (params.features & IORING_FEAT_SINGLE_MMAP) {
        if (ring->cq_bytes > ring->sq_bytes) ring->sq_bytes = ring->cq_bytes;
        ring->cq_bytes = ring->sq_bytes;
    }
    ring->sq_map = mmap(NULL, ring->sq_bytes, PROT_READ | PROT_WRITE,
                        MAP_SHARED, ring->fd, IORING_OFF_SQ_RING);
    if (ring->sq_map == MAP_FAILED) goto fail;
    ring->cq_map = params.features & IORING_FEAT_SINGLE_MMAP
        ? ring->sq_map
        : mmap(NULL, ring->cq_bytes, PROT_READ | PROT_WRITE,
               MAP_SHARED, ring->fd, IORING_OFF_CQ_RING);
    if (ring->cq_map == MAP_FAILED) goto fail;
    ring->sqes_bytes = params.sq_entries * sizeof(struct io_uring_sqe);
    ring->sqes = mmap(NULL, ring->sqes_bytes, PROT_READ | PROT_WRITE,
                      MAP_SHARED, ring->fd, IORING_OFF_SQES);
    if (ring->sqes == MAP_FAILED) goto fail;
    char *sq = ring->sq_map;
    char *cq = ring->cq_map;
    ring->sq_head = (volatile unsigned *)(sq + params.sq_off.head);
    ring->sq_tail = (volatile unsigned *)(sq + params.sq_off.tail);
    ring->sq_mask = (volatile unsigned *)(sq + params.sq_off.ring_mask);
    ring->sq_array = (volatile unsigned *)(sq + params.sq_off.array);
    ring->cq_head = (volatile unsigned *)(cq + params.cq_off.head);
    ring->cq_tail = (volatile unsigned *)(cq + params.cq_off.tail);
    ring->cq_mask = (volatile unsigned *)(cq + params.cq_off.ring_mask);
    ring->cqes = (struct io_uring_cqe *)(cq + params.cq_off.cqes);
    return 0;
fail:
    ring_close(ring);
    return -1;
}

static int ring_scatter_write(struct ring *ring, const int channels[4],
                              const struct scatter_desc descriptors[4],
                              unsigned round) {
    unsigned tail = __atomic_load_n(ring->sq_tail, __ATOMIC_ACQUIRE);
    unsigned head = __atomic_load_n(ring->sq_head, __ATOMIC_ACQUIRE);
    if (tail - head > 4) return -1;
    for (unsigned channel = 0; channel < 4; ++channel) {
        unsigned index = (tail + channel) & *ring->sq_mask;
        struct io_uring_sqe *sqe = &ring->sqes[index];
        memset(sqe, 0, sizeof(*sqe));
        sqe->opcode = IORING_OP_URING_CMD;
        sqe->flags = IOSQE_ASYNC;
        sqe->fd = channels[channel];
        sqe->cmd_op = 1; /* vendor local scatter host-to-HBM */
        sqe->user_data = (uint64_t)(round * 4 + channel);
        struct scatter_io header = {
            .count = 1,
            .desc_addr = (uint64_t)(uintptr_t)&descriptors[channel],
        };
        memcpy((char *)sqe + 48, &header, sizeof(header));
        ring->sq_array[index] = index;
    }
    __atomic_store_n(ring->sq_tail, tail + 4, __ATOMIC_RELEASE);
    unsigned completed = 0;
    int result = 0;
    while (completed < 4) {
        int rc = syscall(__NR_io_uring_enter, ring->fd,
                         completed ? 0u : 4u, 4u - completed,
                         IORING_ENTER_GETEVENTS, NULL, 0u);
        if (rc < 0 && errno != EINTR) {
            perror("io_uring_enter");
            return -2; /* Submission state is uncertain; skip restoration. */
        }
        unsigned cq_head = __atomic_load_n(ring->cq_head, __ATOMIC_ACQUIRE);
        unsigned cq_tail = __atomic_load_n(ring->cq_tail, __ATOMIC_ACQUIRE);
        while (cq_head != cq_tail && completed < 4) {
            struct io_uring_cqe cqe = ring->cqes[cq_head & *ring->cq_mask];
            if (cqe.res != 0 || cqe.user_data / 4 != round) {
                fprintf(stderr, "PDMA_URING_CQE round=%u user_data=%" PRIu64 " res=%d\n",
                        round, (uint64_t)cqe.user_data, cqe.res);
                result = -1;
            }
            ++cq_head;
            ++completed;
        }
        __atomic_store_n(ring->cq_head, cq_head, __ATOMIC_RELEASE);
    }
    return result;
}

static double now_seconds(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value)) {
        perror("clock_gettime");
        exit(2);
    }
    return (double)value.tv_sec + (double)value.tv_nsec / 1000000000.0;
}

static int transfer_at(int fd, int to_device, void *buffer, uint32_t size,
                       uint64_t address, const char *phase) {
    struct pdma_desc request = {0};
    if (to_device) {
        request.src = (uint64_t)(uintptr_t)buffer;
        request.dst = address;
    } else {
        request.src = address;
        request.dst = (uint64_t)(uintptr_t)buffer;
    }
    request.size = size;
    double start = now_seconds();
    ssize_t result = ioctl(fd, to_device ? TO_DEVICE : FROM_DEVICE, &request);
    double seconds = now_seconds() - start;
    printf("PDMA_BANDWIDTH phase=%s bytes=%u result=%zd errno=%d seconds=%.6f mib_per_s=%.3f\n",
           phase, size, result, result < 0 ? errno : 0, seconds,
           seconds > 0.0 ? ((double)size / 1048576.0) / seconds : 0.0);
    fflush(stdout);
    return result == (ssize_t)size ? 0 : -1;
}

static int transfer(int fd, int to_device, void *buffer, uint32_t size,
                    const char *phase) {
    return transfer_at(fd, to_device, buffer, size, HBM_TEST_ADDRESS, phase);
}

static int scatter_bandwidth(int first_fd, uint8_t *saved,
                             uint8_t *written, uint8_t *observed) {
    /* Vendor ioctl2/3 use raw inward HBM, while uring opcode 1 adds the
     * PF's 256 MiB BAR4 offset. Save and restore that exact physical span. */
    const uint64_t physical = HBM_TEST_ADDRESS + PF_HBM_OFFSET;
    int channels[4] = {first_fd, -1, -1, -1};
    struct ring ring;
    struct scatter_desc descriptors[4];
    int result = 0;
    int ring_ready = 0;
    if (transfer_at(first_fd, 0, saved, TRANSFER_BYTES,
                    physical, "uring_save")) {
        fprintf(stderr, "PDMA_URING_SAVE_FAILED\n");
        return 1;
    }
    for (unsigned channel = 1; channel < 4; ++channel) {
        char path[40];
        snprintf(path, sizeof(path), "/dev/rngd/npu0ch%u", channel);
        channels[channel] = open(path, O_RDWR | O_CLOEXEC);
        if (channels[channel] < 0) {
            perror(path);
            result = 1;
            goto close_channels;
        }
    }
    if (ring_open(&ring)) {
        perror("io_uring_setup");
        result = 1;
        goto close_channels;
    }
    ring_ready = 1;
    for (unsigned channel = 0; channel < 4; ++channel) {
        descriptors[channel].src =
            (uint64_t)(uintptr_t)(written + channel * CHANNEL_BYTES);
        descriptors[channel].dst =
            HBM_TEST_ADDRESS + (uint64_t)channel * CHANNEL_BYTES;
        descriptors[channel].size = CHANNEL_BYTES;
    }
    double start = now_seconds();
    int uncertain = 0;
    for (unsigned round = 0; round < URING_ROUNDS; ++round) {
        int rc = ring_scatter_write(&ring, channels, descriptors, round);
        if (rc) {
            fprintf(stderr, "PDMA_URING_ROUND_FAILED round=%u code=%d\n", round, rc);
            uncertain = rc == -2;
            result = 1;
            break;
        }
    }
    double seconds = now_seconds() - start;
    uint64_t completed = result ? 0 : (uint64_t)TRANSFER_BYTES * URING_ROUNDS;
    printf("PDMA_URING_BANDWIDTH channels=4 rounds=%u completed_bytes=%" PRIu64
           " seconds=%.6f mib_per_s=%.3f\n", URING_ROUNDS,
           completed, seconds,
           seconds > 0.0 ? ((double)completed / 1048576.0) / seconds : 0.0);
    fflush(stdout);
    if (!result) {
        if (transfer_at(first_fd, 0, observed, TRANSFER_BYTES,
                        physical, "uring_verify")) {
            result = 1;
        } else if (memcmp(written, observed, TRANSFER_BYTES)) {
            size_t first = 0;
            while (first < TRANSFER_BYTES && written[first] == observed[first])
                ++first;
            fprintf(stderr,
                    "PDMA_URING_MISMATCH first_offset=%zu channel=%zu "
                    "hbm=%#" PRIx64 " expected=%#x observed=%#x\n",
                    first, first / CHANNEL_BYTES,
                    physical + first,
                    (unsigned)written[first], (unsigned)observed[first]);
            result = 1;
        } else {
            puts("PDMA_URING_EXACT=1");
        }
    }
    if (uncertain) {
        fprintf(stderr, "PDMA_URING_RESTORE_SKIPPED_UNCERTAIN\n");
    } else if (transfer_at(first_fd, 1, saved, TRANSFER_BYTES,
                           physical, "uring_restore")) {
        fprintf(stderr, "PDMA_URING_RESTORE_FAILED\n");
        result = 1;
    } else {
        if (transfer_at(first_fd, 0, observed, TRANSFER_BYTES,
                        physical, "uring_restore_verify") ||
            memcmp(saved, observed, TRANSFER_BYTES)) {
            fprintf(stderr, "PDMA_URING_RESTORE_VERIFY_FAILED\n");
            result = 1;
        } else {
            puts("PDMA_URING_RESTORED=1");
        }
    }
    if (ring_ready) ring_close(&ring);
close_channels:
    for (unsigned channel = 1; channel < 4; ++channel)
        if (channels[channel] >= 0) close(channels[channel]);
    return result;
}

int main(void) {
    int fd = open("/dev/rngd/npu0ch0", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open channel"); return 1; }
    uint8_t *saved = malloc(TRANSFER_BYTES);
    uint8_t *written = malloc(TRANSFER_BYTES);
    uint8_t *observed = malloc(TRANSFER_BYTES);
    if (!saved || !written || !observed) {
        perror("allocating transfer buffers");
        free(saved); free(written); free(observed); close(fd);
        return 1;
    }
    for (uint32_t i = 0; i < TRANSFER_BYTES; ++i) {
        written[i] = (uint8_t)(i * 73u + (i >> 20) * 37u
                               + (i >> 12) * 13u + 19u);
    }
    int result = 0;
    int wrote = 0;
    if (transfer(fd, 0, saved, TRANSFER_BYTES, "save")) {
        fprintf(stderr, "PDMA_BANDWIDTH_SAVE_FAILED\n");
        result = 1;
        goto done;
    }
    wrote = 1; /* A failed write may still have changed part of HBM. */
    if (transfer(fd, 1, written, TRANSFER_BYTES, "write")) {
        fprintf(stderr, "PDMA_BANDWIDTH_WRITE_FAILED\n");
        result = 1;
        goto restore;
    }
    if (transfer(fd, 0, observed, TRANSFER_BYTES, "verify")) {
        fprintf(stderr, "PDMA_BANDWIDTH_READ_FAILED\n");
        result = 1;
        goto restore;
    }
    if (memcmp(written, observed, TRANSFER_BYTES)) {
        fprintf(stderr, "PDMA_BANDWIDTH_MISMATCH\n");
        result = 1;
    } else {
        puts("PDMA_BANDWIDTH_EXACT=1");
    }
restore:
    if (wrote && transfer(fd, 1, saved, TRANSFER_BYTES, "restore")) {
        fprintf(stderr, "PDMA_BANDWIDTH_RESTORE_FAILED\n");
        result = 1;
    } else if (wrote) {
        if (transfer(fd, 0, observed, TRANSFER_BYTES, "restore_verify") ||
            memcmp(saved, observed, TRANSFER_BYTES)) {
            fprintf(stderr, "PDMA_BANDWIDTH_RESTORE_VERIFY_FAILED\n");
            result = 1;
        } else {
            puts("PDMA_BANDWIDTH_RESTORED=1");
        }
    }
    if (!result && scatter_bandwidth(fd, saved, written, observed)) result = 1;
done:
    free(saved); free(written); free(observed); close(fd);
    return result;
}
