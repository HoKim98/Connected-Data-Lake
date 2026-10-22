/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef POLYTIME_SIGBPF_SIGNAL_H
#define POLYTIME_SIGBPF_SIGNAL_H
#ifdef __KERNEL__
#include <linux/types.h>
typedef u8 sg_u8;
typedef u16 sg_u16;
typedef u32 sg_u32;
typedef u64 sg_u64;
typedef s16 sg_i16;
typedef s32 sg_i32;
#else
#include <stdint.h>
#include <stddef.h>
typedef uint8_t sg_u8;
typedef uint16_t sg_u16;
typedef uint32_t sg_u32;
typedef uint64_t sg_u64;
typedef int16_t sg_i16;
typedef int32_t sg_i32;
#endif

#define SIGBPF_ARGUMENTS 5
#define SIGBPF_OUTPUT 5
#define SIGBPF_TERMS 4

enum sigbpf_status {
	SIGBPF_ACCEPTED = 0,
	SIGBPF_SIGNAL = 1,
	SIGBPF_INSTRUCTION = 2,
	SIGBPF_RESOURCE = 3,
	SIGBPF_SCHEMA = 4
};

struct sigbpf_condition {
	sg_u64 mask;
	sg_u64 value;
	sg_u32 argument;
	sg_u32 reserved;
};

/* A projection selects bits after a logical right shift. */
struct sigbpf_projection {
	sg_u64 mask;
	sg_u32 value;
	sg_u32 shift;
};

/* When all conditions hold, XOR(projections) equals expected. */
struct sigbpf_rule {
	struct sigbpf_condition conditions[SIGBPF_TERMS];
	struct sigbpf_projection projections[SIGBPF_TERMS];
	sg_u64 expected;
	sg_u32 condition_count;
	sg_u32 projection_count;
};

struct sigbpf_options {
	sg_u32 nodes;
	sg_u32 paths;
	sg_u32 steps;
	sg_u32 reserved;
};

struct sigbpf_result {
	sg_u32 status;
	sg_u32 instruction;
	sg_u32 rule;
	sg_u32 nodes;
	sg_u32 paths;
	sg_u32 steps;
	sg_u64 arguments[SIGBPF_ARGUMENTS];
	sg_u64 output;
};

struct sigbpf_memory {
	void *context;
	void *(*allocate)(void *context, size_t bytes);
	void (*release)(void *context, void *allocation);
};

/* An instruction image uses the Linux little-endian, eight-byte encoding.
 * r1 addresses the five scalar arguments, r10 addresses a private stack.
 * All input bits are symbolic; accepted means every input satisfies every
 * rule. Resource exhaustion and unsupported effects have distinct outcomes.
 */
int sigbpf_admit(const unsigned char *image, sg_u32 count,
		 const struct sigbpf_rule *rules, sg_u32 rule_count,
		 const struct sigbpf_options *options,
		 const struct sigbpf_memory *memory,
		 struct sigbpf_result *result);
void sigbpf_hold_rule(struct sigbpf_rule *rule);
void sigbpf_pair_rule(struct sigbpf_rule *rule);
#endif
