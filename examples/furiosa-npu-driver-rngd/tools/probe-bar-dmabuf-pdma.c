// SPDX-License-Identifier: GPL-2.0
// One-card Linux VFIO guest probe for BAR4 exported DMA-BUF attachment.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/io_uring.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define LENGTH 4096u
#define INWARD UINT64_C(0xc020000000)
#define PHYSICAL (INWARD + (UINT64_C(256) << 20))
struct pdma_desc { uint64_t src, dst; uint32_t size, flags; } __attribute__((packed));
struct scatter_desc { uint64_t src, dst, len; } __attribute__((packed));
struct dmabuf_cmd { int32_t fd; uint32_t count; uint64_t desc_addr; } __attribute__((packed));
#define TO_DEVICE _IOWR('N', 2, struct pdma_desc)
#define FROM_DEVICE _IOWR('N', 3, struct pdma_desc)
struct bar_region { uint64_t offset, size; int32_t fd; } __attribute__((packed));
#define BAR_EXPORT_DMABUF _IOWR('N', 1, struct bar_region)

struct ring {
    int fd;
    void *sq, *cq;
    size_t sq_bytes, cq_bytes;
    struct io_uring_sqe *sqes;
    size_t sqes_bytes;
    volatile unsigned *sq_head, *sq_tail, *sq_mask, *sq_array;
    volatile unsigned *cq_head, *cq_tail, *cq_mask;
    struct io_uring_cqe *cqes;
};

static int ring_open(struct ring *r) {
    memset(r, 0, sizeof(*r)); r->fd = -1;
    struct io_uring_params p = {.flags = IORING_SETUP_IOPOLL};
    r->fd = syscall(__NR_io_uring_setup, 8u, &p);
    if (r->fd < 0) return -1;
    r->sq_bytes = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    r->cq_bytes = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        if (r->cq_bytes > r->sq_bytes) r->sq_bytes = r->cq_bytes;
        r->cq_bytes = r->sq_bytes;
    }
    r->sq = mmap(NULL, r->sq_bytes, PROT_READ | PROT_WRITE, MAP_SHARED,
                 r->fd, IORING_OFF_SQ_RING);
    if (r->sq == MAP_FAILED) return -1;
    r->cq = (p.features & IORING_FEAT_SINGLE_MMAP) ? r->sq :
        mmap(NULL, r->cq_bytes, PROT_READ | PROT_WRITE, MAP_SHARED,
             r->fd, IORING_OFF_CQ_RING);
    if (r->cq == MAP_FAILED) return -1;
    r->sqes_bytes = p.sq_entries * sizeof(struct io_uring_sqe);
    r->sqes = mmap(NULL, r->sqes_bytes, PROT_READ | PROT_WRITE,
                   MAP_SHARED, r->fd, IORING_OFF_SQES);
    if (r->sqes == MAP_FAILED) return -1;
    char *sq = r->sq, *cq = r->cq;
    r->sq_head = (void *)(sq + p.sq_off.head);
    r->sq_tail = (void *)(sq + p.sq_off.tail);
    r->sq_mask = (void *)(sq + p.sq_off.ring_mask);
    r->sq_array = (void *)(sq + p.sq_off.array);
    r->cq_head = (void *)(cq + p.cq_off.head);
    r->cq_tail = (void *)(cq + p.cq_off.tail);
    r->cq_mask = (void *)(cq + p.cq_off.ring_mask);
    r->cqes = (void *)(cq + p.cq_off.cqes);
    return 0;
}

static int command(struct ring *r, int channel, unsigned opcode,
                   int dmabuf, struct scatter_desc *desc) {
    unsigned tail = __atomic_load_n(r->sq_tail, __ATOMIC_ACQUIRE);
    unsigned index = tail & *r->sq_mask;
    struct io_uring_sqe *sqe = &r->sqes[index];
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_URING_CMD;
    sqe->flags = IOSQE_ASYNC;
    sqe->fd = channel;
    sqe->cmd_op = opcode;
    sqe->user_data = opcode;
    struct dmabuf_cmd header = {dmabuf, 1, (uintptr_t)desc};
    memcpy((char *)sqe + 48, &header, sizeof(header));
    r->sq_array[index] = index;
    __atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
    int submitted = 0;
    for (;;) {
        int n = syscall(__NR_io_uring_enter, r->fd,
                        submitted ? 0u : 1u, submitted ? 1u : 0u,
                        submitted ? IORING_ENTER_GETEVENTS : 0u,
                        NULL, 0u);
        if (n < 0 && errno != EINTR) return -errno;
        submitted = 1;
        unsigned head = __atomic_load_n(r->cq_head, __ATOMIC_ACQUIRE);
        unsigned end = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
        if (head != end) {
            struct io_uring_cqe cqe = r->cqes[head & *r->cq_mask];
            __atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
            return cqe.res;
        }
        usleep(1000);
    }
}

static int local(int channel, int write, uint8_t *bytes) {
    struct pdma_desc d = {
        .src = write ? (uintptr_t)bytes : PHYSICAL,
        .dst = write ? PHYSICAL : (uintptr_t)bytes,
        .size = LENGTH,
    };
    return ioctl(channel, write ? TO_DEVICE : FROM_DEVICE, &d) == LENGTH ? 0 : -1;
}

static int sync_buf(int fd, uint64_t flags) {
    struct dma_buf_sync sync = {.flags = flags};
    return ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync);
}

int main(void) {
    int channel = -1, bar = -1, buffer = -1, result = 1, saved = 0, saved_export = 0;
    uint8_t *mapping = MAP_FAILED;
    uint8_t original[LENGTH], export_original[LENGTH], pattern[LENGTH], next[LENGTH], observed[LENGTH];
    struct ring ring = {.fd = -1};
    channel = open("/dev/rngd/npu0ch0", O_RDWR);
    bar = open("/dev/rngd/npu0bar4", O_RDWR);
    if (channel < 0 || bar < 0) { perror("open channel or BAR4"); goto out; }
    struct bar_region region = {.offset = (UINT64_C(256) << 20) + 8192,
                                .size = LENGTH, .fd = -1};
    if (ioctl(bar, BAR_EXPORT_DMABUF, &region)) { perror("BAR_EXPORT_DMABUF"); goto out; }
    buffer = region.fd;
    mapping = mmap(NULL, LENGTH, PROT_READ | PROT_WRITE, MAP_SHARED, buffer, 0);
    if (mapping == MAP_FAILED) { perror("mmap dma-buf"); goto out; }
    memcpy(export_original, mapping, LENGTH);
    saved_export = 1;
    if (ring_open(&ring)) { perror("io_uring_setup or mmap"); goto out; }
    if (local(channel, 0, original)) { perror("save HBM"); goto out; }
    saved = 1;
    for (size_t i = 0; i < LENGTH; ++i) {
        pattern[i] = (uint8_t)(i * 17u + 93u);
        next[i] = (uint8_t)(i * 31u + 7u);
    }
    if (sync_buf(buffer, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE)) goto out;
    memcpy(mapping, pattern, LENGTH);
    if (sync_buf(buffer, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE)) goto out;
    struct scatter_desc to_hbm = {.src = 0, .dst = INWARD, .len = LENGTH};
    int rc = command(&ring, channel, 4, buffer, &to_hbm);
    printf("BAR_DMABUF_ATTACH_WRITE_CQE=%d\n", rc); fflush(stdout);
    if (rc != 0 || local(channel, 0, observed) || memcmp(pattern, observed, LENGTH)) goto out;
    puts("BAR_DMABUF_ATTACH_WRITE_EXACT=1"); fflush(stdout);
    if (local(channel, 1, next)) goto out;
    struct scatter_desc from_hbm = {.src = INWARD, .dst = 0, .len = LENGTH};
    rc = command(&ring, channel, 3, buffer, &from_hbm);
    printf("BAR_DMABUF_ATTACH_READ_CQE=%d\n", rc); fflush(stdout);
    if (rc != 0) goto out;
    if (sync_buf(buffer, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ)) goto out;
    int equal = memcmp(next, mapping, LENGTH) == 0;
    if (sync_buf(buffer, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ)) goto out;
    if (!equal) goto out;
    puts("BAR_DMABUF_ATTACH_READ_EXACT=1"); fflush(stdout);
    result = 0;
out:
    if (saved && local(channel, 1, original)) { perror("restore HBM"); result = 1; }
    if (saved_export) memcpy(mapping, export_original, LENGTH);
    if (saved && saved_export && result == 0) { puts("BAR_DMABUF_HBM_RESTORED=1"); fflush(stdout); }
    if (mapping != MAP_FAILED) munmap(mapping, LENGTH);
    if (buffer >= 0) close(buffer);
    if (bar >= 0) close(bar);
    if (channel >= 0) close(channel);
    if (ring.sqes && ring.sqes != MAP_FAILED) munmap(ring.sqes, ring.sqes_bytes);
    if (ring.cq && ring.cq != MAP_FAILED && ring.cq != ring.sq) munmap(ring.cq, ring.cq_bytes);
    if (ring.sq && ring.sq != MAP_FAILED) munmap(ring.sq, ring.sq_bytes);
    if (ring.fd >= 0) close(ring.fd);
    return result;
}
