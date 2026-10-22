// SPDX-License-Identifier: GPL-2.0-or-later
#include "attach.h"
#include <bpf/bpf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct bpf_insn *instructions = NULL;
	struct bpf_prog_load_opts options = { .sz = sizeof(options) };
	char log[65536] = { 0 };
	uint64_t arguments[5] = { 0 }, output;
	int program = -1, map = -1, device = -1, status = 1;
	int execute = argc >= 5 && !strcmp(argv[3], "--");
	unsigned int member;
	long bytes;
	FILE *file;

	if ((!execute && argc != 8) ||
	    (strcmp(argv[1], "hold") && strcmp(argv[1], "paired") &&
	     strcmp(argv[1], "scalar")) ||
	    (execute && !strcmp(argv[1], "scalar"))) {
		fprintf(stderr,
			"usage: sigbpf-load <hold|paired|scalar> image state input auxiliary metadata lane\n"
			"       sigbpf-load <hold|paired> image -- command [arguments]\n");
		return 64;
	}
	member = !strcmp(argv[1], "paired");
	for (unsigned int i = 0; !execute && i < 5; i++) {
		char *end;

		errno = 0;
		arguments[i] = strtoull(argv[3 + i], &end, 0);
		if (errno || end == argv[3 + i] || *end)
			return 64;
	}
	file = fopen(argv[2], "rb");
	if (!file) {
		perror("image");
		goto done;
	}
	if (fseek(file, 0, SEEK_END)) {
		fclose(file);
		goto done;
	}
	bytes = ftell(file);
	if (bytes <= 0 || bytes % 8 || bytes > 65536 * 8 ||
	    fseek(file, 0, SEEK_SET)) {
		fclose(file);
		goto done;
	}
	instructions = malloc(bytes);
	if (!instructions ||
	    fread(instructions, 1, bytes, file) != (size_t)bytes) {
		fclose(file);
		goto done;
	}
	fclose(file);
	if (!strcmp(argv[1], "scalar")) {
		struct bpf_test_run_opts run = {
			.sz = sizeof(run),
			.ctx_in = arguments,
			.ctx_size_in = sizeof(arguments),
		};

		options.log_buf = log;
		options.log_size = sizeof(log);
		options.log_level = 1;
		options.prog_flags = BPF_F_SLEEPABLE;
		program = bpf_prog_load(BPF_PROG_TYPE_SYSCALL, "signal_scalar",
					"GPL", instructions, bytes / 8,
					&options);
		if (program < 0) {
			printf("admitted=0 errno=%d\n%s", errno, log);
			status = 2;
			goto done;
		}
		if (bpf_prog_test_run_opts(program, &run)) {
			perror("scalar execution");
			goto done;
		}
		printf("admitted=1 output=%u\n", run.retval);
		status = 0;
		goto done;
	}
	map = sigbpf_attach_image(instructions, bytes, member, 0, log,
				  sizeof(log));
	if (map < 0) {
		printf("admitted=0 errno=%d\n%s", -map, log);
		status = 2;
		goto done;
	}
	if (execute) {
		pid_t child;
		int child_status;

		printf("admitted=1 attached=1\n");
		fflush(stdout);
		child = fork();
		if (child < 0) {
			perror("signal command fork");
			goto done;
		}
		if (!child) {
			execvp(argv[4], argv + 4);
			perror("signal command");
			_exit(127);
		}
		while (waitpid(child, &child_status, 0) < 0) {
			if (errno == EINTR)
				continue;
			perror("signal command wait");
			goto done;
		}
		status = WIFEXITED(child_status) ? WEXITSTATUS(child_status) :
						   128 + WTERMSIG(child_status);
		goto done;
	}
	device = open("/dev/sigbpf", O_RDWR | O_CLOEXEC);
	if (device < 0) {
		perror("signal device");
		goto done;
	}
	status = sigbpf_invoke_image(device, member, 0, arguments, &output);
	if (status) {
		errno = -status;
		perror("signal execution");
		status = 1;
		goto done;
	}
	printf("admitted=1 output=%llu\n", (unsigned long long)output);
done:
	if (device >= 0)
		close(device);
	if (map >= 0) {
		sigbpf_detach_image(map);
		close(map);
	}
	if (program >= 0)
		close(program);
	free(instructions);
	return status;
}
