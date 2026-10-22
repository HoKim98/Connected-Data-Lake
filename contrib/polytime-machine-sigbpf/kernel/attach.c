// SPDX-License-Identifier: GPL-2.0-or-later
#include "attach.h"
#include "uapi.h"
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <errno.h>
#include <linux/btf.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static struct btf *sigbpf_module_btf(struct btf *base, int *descriptor)
{
	uint32_t id = 0;

	while (!bpf_btf_get_next_id(id, &id)) {
		char name[128] = { 0 };
		struct bpf_btf_info info = { .name = (uintptr_t)name,
					     .name_len = sizeof(name) };
		uint32_t length = sizeof(info);
		int fd = bpf_btf_get_fd_by_id(id);

		if (fd < 0)
			continue;
		if (!bpf_obj_get_info_by_fd(fd, &info, &length) && info.kernel_btf &&
		    !strcmp(name, "sigbpf")) {
			struct btf *result =
				btf__load_from_kernel_by_id_split(id, base);

			if (result) {
				*descriptor = fd;
				return result;
			}
		}
		close(fd);
	}
	errno = ENODEV;
	return NULL;
}

static void sigbpf_put32(unsigned char *bytes, unsigned int offset, uint32_t value)
{
	memcpy(bytes + offset, &value, sizeof(value));
}

static struct btf *sigbpf_interface_btf(void)
{
	static const char *const arguments[] = { "state", "input", "auxiliary",
						 "metadata", "lane" };
	struct btf *btf = btf__new_empty();
	int scalar, word, prototype, pointer;

	if (!btf)
		return NULL;
	scalar = btf__add_int(btf, "sigbpf_scalar", sizeof(uint64_t), 0);
	word = btf__add_int(btf, "sigbpf_channel", sizeof(uint32_t), 0);
	if (scalar < 0 || word < 0)
		goto error;
	prototype = btf__add_func_proto(btf, scalar);
	if (prototype < 0)
		goto error;
	for (unsigned int i = 0; i < 5; i++)
		if (btf__add_func_param(btf, arguments[i], scalar) < 0)
			goto error;
	pointer = btf__add_ptr(btf, prototype);
	if (pointer < 0 || btf__add_struct(btf, "sigbpf_ops", 24) < 0 ||
	    btf__add_field(btf, "hold", pointer, 0, 0) < 0 ||
	    btf__add_field(btf, "paired", pointer, 64, 0) < 0 ||
	    btf__add_field(btf, "channel", word, 128, 0) < 0 ||
	    btf__add_field(btf, "reserved", word, 160, 0) < 0 ||
	    btf__load_into_kernel(btf))
		goto error;
	return btf;
error:
	btf__free(btf);
	return NULL;
}

int sigbpf_attach_image(const void *image, size_t bytes, uint32_t member,
			uint32_t channel, char *log, size_t log_bytes)
{
	struct btf *base = NULL, *module = NULL, *interface = NULL;
	const struct btf_type *type;
	struct bpf_prog_load_opts options = { .sz = sizeof(options) };
	unsigned char attributes[144] = { 0 }, *value = NULL;
	uint32_t key = 0;
	int program = -1, map = -1, module_fd = -1, error = EINVAL, type_id,
	    value_id;
	int found_data = 0;

	if (!image || !bytes || bytes % 8 || bytes > 65536 * 8 || member > 1 ||
	    channel > 65535 || (!log && log_bytes) || log_bytes > UINT32_MAX)
		return -EINVAL;
	base = btf__load_vmlinux_btf();
	if (!base)
		goto error;
	if (btf__find_by_name_kind(base, "sigbpf_ops", BTF_KIND_STRUCT) >= 0)
		module = base;
	else
		module = sigbpf_module_btf(base, &module_fd);
	if (!module)
		goto error;
	type_id = btf__find_by_name_kind(module, "sigbpf_ops", BTF_KIND_STRUCT);
	value_id = btf__find_by_name_kind(module, "bpf_struct_ops_sigbpf_ops",
					  BTF_KIND_STRUCT);
	if (type_id < 0 || value_id < 0) {
		errno = EINVAL;
		goto error;
	}
	options.attach_btf_id = type_id;
	options.attach_btf_obj_fd = module_fd >= 0 ? module_fd : 0;
	options.expected_attach_type = member;
	options.log_buf = log;
	options.log_size = log_bytes;
	options.log_level = log && log_bytes ? 1 : 0;
	program = bpf_prog_load(BPF_PROG_TYPE_STRUCT_OPS, "sigbpf_step", "GPL",
				image, bytes / 8, &options);
	if (program < 0)
		goto error;
	type = btf__type_by_id(module, value_id);
	interface = sigbpf_interface_btf();
	if (!interface || !type)
		goto error;
	value = calloc(1, type->size);
	if (!value)
		goto error;
	for (unsigned int i = 0; i < btf_vlen(type); i++) {
		const struct btf_member *field = &btf_members(type)[i];
		const char *name = btf__name_by_offset(module, field->name_off);

		if (!strcmp(name, "data")) {
			uint64_t descriptor = program;
			unsigned int offset = btf_member_bit_offset(type, i) / 8;

			if (offset + 24 > type->size) {
				errno = EINVAL;
				goto error;
			}
			memcpy(value + offset + member * 8, &descriptor,
			       sizeof(descriptor));
			sigbpf_put32(value, offset + 16, channel);
			found_data = 1;
		}
	}
	if (!found_data) {
		errno = EINVAL;
		goto error;
	}
	sigbpf_put32(attributes, 0, BPF_MAP_TYPE_STRUCT_OPS);
	sigbpf_put32(attributes, 4, sizeof(key));
	sigbpf_put32(attributes, 8, type->size);
	sigbpf_put32(attributes, 12, 1);
	sigbpf_put32(attributes, 16, module_fd >= 0 ? 1U << 15 : 0);
	sigbpf_put32(attributes, 48, btf__fd(interface));
	sigbpf_put32(attributes, 60, value_id);
	sigbpf_put32(attributes, 72, module_fd >= 0 ? module_fd : 0);
	map = syscall(__NR_bpf, BPF_MAP_CREATE, attributes, sizeof(attributes));
	if (map < 0 || bpf_map_update_elem(map, &key, value, BPF_ANY))
		goto error;
	error = 0;
	goto done;
error:
	error = errno ? errno : EINVAL;
	if (map >= 0) {
		close(map);
		map = -1;
	}
done:
	if (program >= 0)
		close(program);
	if (module_fd >= 0)
		close(module_fd);
	btf__free(interface);
	if (module != base)
		btf__free(module);
	btf__free(base);
	free(value);
	return error ? -error : map;
}

int sigbpf_invoke_image(int device, uint32_t member, uint32_t channel,
			const uint64_t arguments[5], uint64_t *output)
{
	struct sigbpf_request request = { .member = member,
					  .channel = channel };

	if (!arguments || !output || member > 1 || channel > 65535)
		return -EINVAL;
	memcpy(request.arguments, arguments, sizeof(request.arguments));
	if (ioctl(device, SIGBPF_IOC_STEP, &request))
		return -errno;
	*output = request.output;
	return 0;
}

int sigbpf_detach_image(int descriptor)
{
	uint32_t key = 0;

	return bpf_map_delete_elem(descriptor, &key) ? -errno : 0;
}
