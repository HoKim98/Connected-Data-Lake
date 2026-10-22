/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_SIGBPF_H
#define _UAPI_LINUX_SIGBPF_H

#include <linux/ioctl.h>
#include <linux/types.h>

struct sigbpf_request {
	__aligned_u64 arguments[5];
	__aligned_u64 output;
	__u32 member;
	__u32 channel;
};

#define SIGBPF_IOC_STEP _IOWR('S', 1, struct sigbpf_request)

#endif
