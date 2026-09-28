// SPDX-License-Identifier: GPL-2.0
// Linux guest probe for the installed 2026.3.1 remote PDMA ATS ioctl.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define RNGD_REMOTE_ATS _IOWR('R', 1, unsigned long)

int main(void) {
    int fd = open("/dev/rngd/npu0ch0r", O_RDWR);
    if (fd < 0) { perror("open remote channel"); return 1; }
    unsigned long enabled = 1;
    if (ioctl(fd, RNGD_REMOTE_ATS, &enabled) != 0) {
        perror("ATS enable"); close(fd); return 2;
    }
    enabled = 2;
    errno = 0;
    if (ioctl(fd, RNGD_REMOTE_ATS, &enabled) != -1 || errno != EINVAL) {
        fprintf(stderr, "ATS invalid value errno=%d\n", errno);
        close(fd); return 3;
    }
    enabled = 0;
    if (ioctl(fd, RNGD_REMOTE_ATS, &enabled) != 0) {
        perror("ATS disable"); close(fd); return 4;
    }
    if (close(fd) != 0) { perror("close remote channel"); return 5; }
    puts("REMOTE_ATS_IOCTL_1_2_0_OK");
    return 0;
}
