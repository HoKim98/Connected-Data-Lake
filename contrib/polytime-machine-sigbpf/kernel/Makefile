ifneq ($(KBUILD_EXTMOD),)
obj-m += sigbpf.o
else
obj-$(CONFIG_SIGBPF) += sigbpf.o
endif

# Archived comparator recipes copy their C sources into isolated directories.
# The current module and source-tree integration select the Rust translation unit.
ifeq ($(wildcard $(src)/sigbpf.rs),)
sigbpf-y := module.o core.o
ccflags-y += -I$(src)/..
endif
