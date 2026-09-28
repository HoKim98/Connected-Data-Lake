savedcmd_/home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.o := gcc-13 -Wp,-MMD,/home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/.stamp.o.d -nostdinc -I./arch/x86/include -I./arch/x86/include/generated  -I./include -I./arch/x86/include/uapi -I./arch/x86/include/generated/uapi -I./include/uapi -I./include/generated/uapi -include ./include/linux/compiler-version.h -include ./include/linux/kconfig.h -I./ubuntu/include -D__KERNEL__ -fmacro-prefix-map=./= -D__ASSEMBLY__ -fno-PIE -m64 -DCC_USING_FENTRY -g -gdwarf-5  -DMODULE  -c -o /home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.o /home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.S  ; ./tools/objtool/objtool --hacks=jump_label --hacks=noinstr --hacks=skylake --retpoline --rethunk --sls --stackval --static-call --uaccess --prefix=16   --module /home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.o

source_/home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.o := /home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.S

deps_/home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.o := \
  include/linux/compiler-version.h \
    $(wildcard include/config/CC_VERSION_TEXT) \
  include/linux/kconfig.h \
    $(wildcard include/config/CPU_BIG_ENDIAN) \
    $(wildcard include/config/BOOGER) \
    $(wildcard include/config/FOO) \

/home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.o: $(deps_/home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.o)

$(deps_/home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.o):

/home/h/Library/Connected-Data-Lake/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/stamp.o: $(wildcard ./tools/objtool/objtool)
