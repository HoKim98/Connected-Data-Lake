/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef SIGBPF_ATTACH_H
#define SIGBPF_ATTACH_H
#include <stddef.h>
#include <stdint.h>

/*
 * Returns an attached struct-ops map descriptor, or a negative errno.
 * Closing the descriptor retires this channel after its readers complete.
 */
int sigbpf_attach_image(const void *image, size_t bytes, uint32_t member,
			uint32_t channel, char *log, size_t log_bytes);
int sigbpf_invoke_image(int device, uint32_t member, uint32_t channel,
			const uint64_t arguments[5], uint64_t *output);
int sigbpf_detach_image(int descriptor);
#endif
