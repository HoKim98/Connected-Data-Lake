// SPDX-License-Identifier: GPL-2.0
/*
 * Build with: cc -O2 -static -Wall -Wextra -o rngd-vm-probe rngd-vm-probe.c
 * Run only inside the VFIO Linux VM with one reserved RNGD function.
 * It saves and restores every device-memory byte it changes.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define NPU_ID _IO('N', 4)
#define ADMIN _IOWR('N', 2, struct admin_cmd)
#define TO_DEVICE _IOWR('N', 2, struct pdma_desc)
#define FROM_DEVICE _IOWR('N', 3, struct pdma_desc)
#define COPY_PE_FW _IOWR('N', 4, struct fw_desc)
#define SET_GROUP _IOWR('N', 5, struct dmar_group)
#define UNSET_GROUP _IO('N', 6)
#define HBM_TEST_ADDRESS UINT64_C(0xc020000000)

struct admin_cmd {
    uint32_t sqe[31];
    uint32_t cqe[31];
} __attribute__((packed));

struct pdma_desc {
    uint64_t src;
    uint64_t dst;
    uint32_t size;
    uint32_t flags;
} __attribute__((packed));

struct fw_desc {
    uint32_t pe_ids;
    uint32_t size;
    uint64_t data;
} __attribute__((packed));

struct dmar_group {
    uint32_t local_file_id;
    uint16_t ats;
    uint16_t remote_num;
} __attribute__((packed));

static int fail(const char *where) {
    fprintf(stderr, "%s: %s\n", where, strerror(errno));
    return 1;
}

static int admin_snapshot(void) {
    int fd = open("/dev/rngd/npu0bar0", O_RDONLY);
    if (fd < 0) return fail("opening BAR0 for admin snapshot");
    void *mapping = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0x100000);
    int saved = errno;
    close(fd);
    errno = saved;
    if (mapping == MAP_FAILED) return fail("mapping admin BAR0 page");
    volatile uint32_t *words = mapping;
    printf("ADMIN_STATE SQ_HEAD=%u SQ_TAIL=%u CQ_HEAD=%u CQ_TAIL=%u HW_ERROR=%#x\n",
           words[0x408 / 4], words[0x400 / 4],
           words[0x168 / 4], words[0x164 / 4], words[0x3fc / 4]);
    if (munmap(mapping, 4096)) return fail("unmapping admin BAR0 page");
    return 0;
}

static int attribute(const char *name, char *value, size_t capacity) {
    char path[180];
    int length = snprintf(path, sizeof(path),
        "/sys/class/rngd_mgmt/rngd!npu0mgmt/%s", name);
    if (length < 0 || (size_t)length >= sizeof(path)) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, value, capacity - 1);
    int saved = errno;
    close(fd);
    errno = saved;
    if (n <= 0) return -1;
    value[n] = 0;
    return 0;
}

static int command(int fd, uint16_t id, uint32_t first, int count,
                   struct admin_cmd *response) {
    memset(response, 0, sizeof(*response));
    response->sqe[0] = id;
    response->sqe[1] = (uint32_t)count;
    if (count) response->sqe[2] = first;
    return ioctl(fd, ADMIN, response);
}

static ssize_t dma(int fd, int direction, void *buffer, uint64_t address,
                   uint32_t length) {
    struct pdma_desc desc = {0};
    if (direction == 0) {
        desc.src = (uint64_t)(uintptr_t)buffer;
        desc.dst = address;
    } else {
        desc.src = address;
        desc.dst = (uint64_t)(uintptr_t)buffer;
    }
    desc.size = length;
    return ioctl(fd, direction == 0 ? TO_DEVICE : FROM_DEVICE, &desc);
}

static int retire_groups(void) {
    int fd = open("/dev/rngd/npu0mgmt", O_RDWR);
    if (fd < 0) return fail("opening management node for PE deinit");
    int outcome = 0;
    const uint32_t masks[] = {0x0f, 0xf0};
    for (size_t index = 0; index < sizeof(masks) / sizeof(masks[0]); ++index) {
        uint32_t mask = masks[index];
        struct admin_cmd reply;
        if (command(fd, 103, mask, 1, &reply)) {
            fprintf(stderr, "PE_DEINIT mask=%#x errno=%d\n", mask, errno);
            outcome = 1;
            continue;
        }
        int16_t status = (int16_t)(reply.cqe[0] >> 16);
        printf("PE_DEINIT mask=%#x status=%d payload=%u\n",
               mask, status, reply.cqe[1]);
        if (status) outcome = 1;
    }
    close(fd);
    return outcome;
}

static int roundtrip(int fd, uint64_t address, uint32_t length,
                     int firmware_ioctl) {
    unsigned char *saved = malloc(length);
    unsigned char *written = malloc(length);
    unsigned char *observed = malloc(length);
    if (!saved || !written || !observed) {
        free(saved); free(written); free(observed);
        return fail("allocating DMA buffers");
    }
    if (dma(fd, 1, saved, address, length) != (ssize_t)length) {
        free(saved); free(written); free(observed);
        return fail("saving device memory");
    }
    for (uint32_t i = 0; i < length; ++i) written[i] = (unsigned char)(i * 73u + 19u);
    int result = 0;
    if (firmware_ioctl) {
        struct fw_desc desc = {1, length, (uint64_t)(uintptr_t)written};
        if (ioctl(fd, COPY_PE_FW, &desc) != (ssize_t)length) {
            result = fail("firmware upload ioctl");
        }
    } else if (dma(fd, 0, written, address, length) != (ssize_t)length) {
        result = fail("writing test bytes");
    }
    if (!result) {
        if (dma(fd, 1, observed, address, length) != (ssize_t)length) {
            result = fail("reading test bytes");
        } else if (memcmp(written, observed, length)) {
            fprintf(stderr, "DMA payload mismatch\n");
            result = 1;
        }
    }
    /* Restore after any write attempt, including a partial DMA failure. */
    if (dma(fd, 0, saved, address, length) != (ssize_t)length) {
        result = fail("restoring device memory");
    }
    free(saved); free(written); free(observed);
    return result;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--diagnose")) return admin_snapshot();
    if (argc == 2 && !strcmp(argv[1], "--retire")) return retire_groups();
    if (argc != 1) {
        fprintf(stderr, "usage: %s [--diagnose|--retire]\n", argv[0]);
        return 2;
    }
    char value[4096];
    const char *names[] = {
        "busname", "device_sn", "device_uuid", "fw_version",
        "device_state", "pe_occupancy", "version", "npu_clocks",
        "npu_governor"
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (attribute(names[i], value, sizeof(value))) return fail(names[i]);
        printf("ATTRIBUTE %s=%s", names[i], value);
        if (!strcmp(names[i], "device_state") && strcmp(value, "0\n")) {
            fprintf(stderr, "device_state is not healthy\n");
            return 1;
        }
        if (!strcmp(names[i], "device_uuid") && strlen(value) != 37) {
            fprintf(stderr, "device_uuid is not canonical UUID text\n");
            return 1;
        }
        if (!strcmp(names[i], "npu_clocks") || !strcmp(names[i], "npu_governor")) {
            int lines = 0;
            for (char *p = value; *p; ++p) lines += *p == '\n';
            if (lines != 8) {
                fprintf(stderr, "%s has %d lines\n", names[i], lines);
                return 1;
            }
        }
    }
    puts("SMI_FIELDS=1");

    int mgmt = open("/dev/rngd/npu0mgmt", O_RDWR);
    if (mgmt < 0) return fail("opening management node");
    if (ioctl(mgmt, NPU_ID, 0) != 0) return fail("NPU ID ioctl");
    struct admin_cmd reply;
    if (command(mgmt, 108, 0, 0, &reply) || reply.cqe[1] < 1 || reply.cqe[2] != 1)
        return fail("device-alive admin ioctl");
    if (command(mgmt, 116, 0, 1, &reply) || reply.cqe[1] < 1)
        return fail("serial admin ioctl");
    if (command(mgmt, 112, 0, 0, &reply) || reply.cqe[1] < 4)
        return fail("UUID admin ioctl");
    puts("ADMIN_IOCTL=1");

    int mapping = open("/dev/rngd/npu0dmar", O_RDWR);
    if (mapping < 0) return fail("opening dmar group node");
    struct dmar_group local_group = {0};
    if (ioctl(mapping, SET_GROUP, &local_group)) return fail("setting local dmar group");
    if (ioctl(mapping, UNSET_GROUP, 0)) return fail("clearing local dmar group");
    close(mapping);
    puts("DMAR_GROUP_IOCTL=1");

    int channel = open("/dev/rngd/npu0ch0", O_RDWR);
    if (channel < 0) return fail("opening PDMA channel");
    if (roundtrip(channel, HBM_TEST_ADDRESS, 4096, 0)) return 1;
    puts("DMA_ROUNDTRIP=1");

    uint64_t region = UINT64_C(0x0e700000);
    uint32_t region_size = 16u * 1024u * 1024u;
    if (!command(mgmt, 128, 7, 1, &reply) && reply.cqe[1] == 3) {
        region = (uint64_t)reply.cqe[2] | ((uint64_t)reply.cqe[3] << 32);
        region_size = reply.cqe[4];
    }
    if (!region_size || region_size > 16u * 1024u * 1024u ||
        region + region_size > 512u * 1024u * 1024u) {
        fprintf(stderr, "invalid PE firmware region\n");
        return 1;
    }
    if (roundtrip(channel, UINT64_C(0xc000000000) + region, 64, 1)) return 1;
    puts("FIRMWARE_UPLOAD_IOCTL=1");
    close(channel);
    close(mgmt);
    return 0;
}
