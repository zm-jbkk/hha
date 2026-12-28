obj-m := my_rt_v4.o

# ★ 写入支持（0x802）：要 GG/工具能改内存就保留这行；
#   注释掉重新编译 = 回到纯只读版
ccflags-y += -DRT_ENABLE_WRITE

# ★ 2026-12-27 加：探针开关（可覆盖）
#   RT_HIDE=1（默认）→ 带 9 个 kprobe 的探针版（开发/调试用，能隐藏路径）
#   RT_HIDE=0         → 编译期裁掉全部探针的**零探针轻量版**（打游戏用，零内核开销）
RT_HIDE ?= 1
ccflags-y += -DRT_WITH_HIDE=$(RT_HIDE)

# ★ 2026-12-28 加：探针档位
#   RT_HIDE_LEVEL=1 → 精简档（do_filp_open + filename_lookup + getdents64）
#   RT_HIDE_LEVEL=2 → 全探针档（默认，原探针版）
RT_HIDE_LEVEL ?= 2
ccflags-y += -DRT_HIDE_LEVEL=$(RT_HIDE_LEVEL)

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
