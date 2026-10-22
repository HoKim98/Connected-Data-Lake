// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/compat.h>
#include <linux/filter.h>
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/xarray.h>
#include "../signal.h"
#include "sigbpf.h"
#include "uapi.h"

static DEFINE_MUTEX(sigbpf_lock);
static struct sigbpf_ops __rcu *active;
static DEFINE_XARRAY(channels);

static void *signal_allocate(void *context, size_t bytes)
{
	return kvzalloc(bytes, GFP_KERNEL_ACCOUNT);
}

static void signal_release(void *context, void *allocation)
{
	kvfree(allocation);
}

static int signal_member(const struct btf_type *type,
			 const struct btf_member *member,
			 const struct bpf_prog *program)
{
	struct sigbpf_rule rule;
	struct sigbpf_result result;
	const struct sigbpf_options options = { .nodes = 262144,
						.paths = 128,
						.steps = 1000000 };
	const struct sigbpf_memory memory = { .allocate = signal_allocate,
					      .release = signal_release };
	unsigned int offset = __btf_member_bit_offset(type, member) / 8;
	int status;

	if (program->sleepable)
		return -EINVAL;
	if (offset == offsetof(struct sigbpf_ops, hold))
		sigbpf_hold_rule(&rule);
	else if (offset == offsetof(struct sigbpf_ops, paired))
		sigbpf_pair_rule(&rule);
	else
		return -EINVAL;
	status = sigbpf_admit((const unsigned char *)program->insnsi,
			      program->len, &rule, 1, &options, &memory,
			      &result);
	pr_info_ratelimited("sigbpf: member=%u status=%u instruction=%u rule=%u nodes=%u paths=%u steps=%u\n",
			    offset / 8, result.status, result.instruction, result.rule,
			    result.nodes, result.paths, result.steps);
	if (fatal_signal_pending(current))
		return -EINTR;
	if (status == SIGBPF_RESOURCE)
		return -E2BIG;
	return status ? -EACCES : 0;
}

static bool signal_access(int offset, int size, enum bpf_access_type type,
			  const struct bpf_prog *program,
			  struct bpf_insn_access_aux *info)
{
	return bpf_tracing_btf_ctx_access(offset, size, type, program, info);
}

static const struct bpf_verifier_ops signal_verifier_ops = {
	.is_valid_access = signal_access,
};

static int signal_init(struct btf *btf)
{
	return 0;
}

static int signal_init_member(const struct btf_type *type,
			      const struct btf_member *member,
			      void *kernel_data, const void *user_data)
{
	struct sigbpf_ops *kernel = kernel_data;
	const struct sigbpf_ops *user = user_data;
	unsigned int offset = __btf_member_bit_offset(type, member) / 8;

	if (offset == offsetof(struct sigbpf_ops, channel)) {
		if (user->channel > 65535)
			return -EINVAL;
		kernel->channel = user->channel;
		return 1;
	}
	if (offset == offsetof(struct sigbpf_ops, reserved))
		return user->reserved ? -EINVAL : 1;
	return 0;
}

static int signal_reg(void *data, struct bpf_link *link)
{
	struct sigbpf_ops *operations = data;
	int error = 0;

	mutex_lock(&sigbpf_lock);
	if (operations->channel)
		error = xa_insert(&channels, operations->channel, data,
				  GFP_KERNEL_ACCOUNT);
	else if (rcu_access_pointer(active))
		error = -EBUSY;
	else
		rcu_assign_pointer(active, data);
	mutex_unlock(&sigbpf_lock);
	return error;
}

static void signal_unreg(void *data, struct bpf_link *link)
{
	struct sigbpf_ops *operations = data;

	mutex_lock(&sigbpf_lock);
	if (operations->channel) {
		if (xa_load(&channels, operations->channel) == data)
			xa_erase(&channels, operations->channel);
	} else if (rcu_access_pointer(active) == data) {
		RCU_INIT_POINTER(active, NULL);
	}
	mutex_unlock(&sigbpf_lock);
	synchronize_rcu();
}

int sigbpf_step(unsigned int member, const u64 arguments[5], u64 *output)
{
	struct sigbpf_ops *operations;
	u64 (*step)(u64 state, u64 input, u64 auxiliary, u64 metadata, u64 lane);
	int error = 0;

	if (member > 1)
		return -EINVAL;
	rcu_read_lock();
	operations = rcu_dereference(active);
	step = operations ? (member ? operations->paired : operations->hold) :
			    NULL;
	if (step)
		*output = step(arguments[0], arguments[1], arguments[2],
			       arguments[3], arguments[4]);
	else
		error = -ENODEV;
	rcu_read_unlock();
	return error;
}
EXPORT_SYMBOL_GPL(sigbpf_step);

int sigbpf_channel_step(unsigned int channel, unsigned int member,
			const u64 arguments[5], u64 *output)
{
	struct sigbpf_ops *operations;
	u64 (*step)(u64 state, u64 input, u64 auxiliary, u64 metadata, u64 lane);
	int error = 0;

	if (member > 1 || channel > 65535)
		return -EINVAL;
	if (!channel)
		return sigbpf_step(member, arguments, output);
	rcu_read_lock();
	operations = xa_load(&channels, channel);
	step = operations ? (member ? operations->paired : operations->hold) :
			    NULL;
	if (step)
		*output = step(arguments[0], arguments[1], arguments[2],
			       arguments[3], arguments[4]);
	else
		error = -ENODEV;
	rcu_read_unlock();
	return error;
}
EXPORT_SYMBOL_GPL(sigbpf_channel_step);

static u64 sigbpf_hold_stub(u64 state, u64 input, u64 auxiliary, u64 metadata,
			    u64 lane)
{
	return state;
}

static u64 sigbpf_pair_stub(u64 state, u64 input, u64 auxiliary, u64 metadata,
			    u64 lane)
{
	return state;
}

static struct sigbpf_ops signal_stubs = { .hold = sigbpf_hold_stub,
					  .paired = sigbpf_pair_stub };

static struct bpf_struct_ops signal_ops = {
	.verifier_ops = &signal_verifier_ops,
	.init = signal_init,
	.check_member = signal_member,
	.init_member = signal_init_member,
	.reg = signal_reg,
	.unreg = signal_unreg,
	.cfi_stubs = &signal_stubs,
	.name = "sigbpf_ops",
	.owner = THIS_MODULE,
};

static long signal_ioctl(struct file *file, unsigned int command,
			 unsigned long argument)
{
	struct sigbpf_request request;
	int error;

	if (command != SIGBPF_IOC_STEP)
		return -ENOTTY;
	if (copy_from_user(&request, (void __user *)argument, sizeof(request)))
		return -EFAULT;
	error = sigbpf_channel_step(request.channel, request.member,
				    request.arguments, &request.output);
	if (error)
		return error;
	if (copy_to_user((void __user *)argument, &request, sizeof(request)))
		return -EFAULT;
	return 0;
}

static const struct file_operations signal_files = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = signal_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice signal_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "sigbpf",
	.fops = &signal_files,
	.mode = 0600,
};

static int __init signal_start(void)
{
	int error = misc_register(&signal_device);

	if (error)
		return error;
	error = register_bpf_struct_ops(&signal_ops, sigbpf_ops);
	if (error)
		misc_deregister(&signal_device);
	return error;
}

static void __exit signal_stop(void)
{
	misc_deregister(&signal_device);
	xa_destroy(&channels);
}
module_init(signal_start);
module_exit(signal_stop);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("sigBPF signal admission for Polytime device transitions");
