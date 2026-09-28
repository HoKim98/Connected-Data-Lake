# Written by the furiosa-npu-driver-rngd runner. The example carries
# no makefile of its own.
obj-m += furiosa_rngd.o
furiosa_rngd-y := main.o stamp.o bar_dmabuf.o pdma_user.o wdcshim.o

KDIR ?= /mnt/build/polytime-npu-work/driver-latency-idle-sqcache/toolchain/kbuild-7.0.0-30-generic
PWD  := $(CURDIR)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
