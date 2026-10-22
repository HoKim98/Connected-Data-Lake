/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _LINUX_SIGBPF_H
#define _LINUX_SIGBPF_H

#include <linux/types.h>

struct sigbpf_ops {
	u64 (*hold)(u64 state, u64 input, u64 auxiliary, u64 metadata, u64 lane);
	u64 (*paired)(u64 state, u64 input, u64 auxiliary, u64 metadata, u64 lane);
	u32 channel;
	u32 reserved;
};

int sigbpf_step(unsigned int member, const u64 arguments[5], u64 *output);
int sigbpf_channel_step(unsigned int channel, unsigned int member,
			const u64 arguments[5], u64 *output);

#endif
