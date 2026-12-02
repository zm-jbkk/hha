obj-m := my_rt_v4.o

# ★ 写入支持（0x802）：要 GG/工具能改内存就保留这行；
#   注释掉重新编译 = 回到纯只读版
ccflags-y += -DRT_ENABLE_WRITE

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
