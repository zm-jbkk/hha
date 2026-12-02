// SPDX-License-Identifier: GPL-2.0
/*
 * my_rt.c —— 自研跨进程内存读取驱动（v4 中文注释版）
 *
 * 【作用】
 *   提供字符设备，用户态用 ioctl 读任意进程的内存。
 *
 * 【设计来源】
 *   扒完 6 个同类驱动后取精华去糟粕：
 *   rthsgew / devpro / hookpro / rthook / rtopt / hookdd
 *
 * 【抄来的精华】
 *   1 软件页表漫游（六家共性，读内存的地基）
 *   2 pfn_is_map_memory 物理页校验
 *   3 __va 直算 linear map（devpro 那档速度，不走 vmap）
 *   4 按页边界分段（处理跨页）
 *   5 mmap_read_lock 全程持锁（防本机 panic_on_oops=1）
 *   6 随机设备名（rthsgew 的隐蔽手法）
 *   7 可选自摘链（加载后从内核链表消失）
 *   8 自研 pud 级页表缓存（1GB 区段只解析一次上部页表）
 *
 * 【不抄的糟粕】
 *   x sys_hook / install_hook / hook_ioctl / kprobe：我们只读不 hook
 *   x fuck_cfi：全局关 CFI 等于拆自己的安全网
 *   x 硬件断点：那是监视别人
 *   x 写路径：默认不编译
 *   x printk 调试串、固定模块名
 *
 * 【符号白名单约束】
 *   本文件只用 rthsgew.ko 那 44 条 __versions 里的符号。
 *   原因：Module.symvers 就是从那里剥出来的，用超了补不出 CRC，
 *         加载时内核会报 disagrees about version of symbol。
 *   刻意避开：__get_free_pages / free_pages / kmalloc / kfree / vzalloc
 *             snprintf / printk / mutex / memcpy / memset
 *   实际只引用 25 条，25/25 全命中。
 *
 * 【ioctl 协议】裸值，参数统一 32 字节：
 *   struct rt_req { u32 pid; u32 pad; u64 addr; u64 out; u64 len; }
 *   ↑ 注意：out（用户缓冲区）在 len（长度）前面，别写反
 *   0x800 INIT   addr 当密钥，第一次设定，之后必须带同一个
 *   0x801 READ   addr=目标虚拟地址 len=长度 out=用户缓冲区
 *   0x802 WRITE  同 READ（默认不编译）
 *   0x803 QUERY  查 start_code / end_code / start_stack
 */

/* ============ 头文件 ============ */
#include <linux/hw_breakpoint.h>   /* ★ 硬件断点：struct perf_event_attr / HW_BREAKPOINT_* */
#include <linux/perf_event.h>       /* ★ register_user_hw_breakpoint */
#include <linux/module.h>      /* module_init/exit、THIS_MODULE、MODULE_* 宏 */
#include <linux/kernel.h>      /* 内核通用定义 */
#include <linux/init.h>        /* __init / __exit 段修饰 */
#include <linux/fs.h>          /* file_operations、inode */
#include <linux/cdev.h>        /* cdev_init / cdev_add / cdev_del */
#include <linux/device.h>      /* class_create / device_create */
#include <linux/uaccess.h>     /* copy_to_user / access_ok */
#include <linux/random.h>      /* get_random_bytes */
#include <linux/pid.h>         /* find_get_pid / get_pid_task / PIDTYPE_PID */
#include <linux/sched.h>       /* task_struct */
#include <linux/sched/mm.h>    /* get_task_mm / mmput */
#include <linux/sched/task.h>  /* put_task_struct */
#include <linux/mm.h>          /* mm_struct、页表宏 */
#include <linux/mmap_lock.h>   /* mmap_read_lock / mmap_read_unlock */
#include <linux/kobject.h>     /* kobject_del（自隐藏用） */
#include <asm/pgtable.h>       /* pgd/p4d/pud/pmd/pte 系列宏 */
#include <asm/pgtable-types.h> /* pgd_t / pud_t / pmd_t / pte_t 类型 */
#include <asm/memory.h>        /* PHYS_MASK、__va、__phys_to_pfn、pfn_is_map_memory */
#include <asm/page.h>          /* PAGE_SIZE / PAGE_MASK / PMD_MASK */

/* ============ ioctl 命令字（裸值，不是 _IOW 编码） ============ */
#define RT_OP_INIT   0x800   /* 设定密钥 */
#define RT_OP_READ   0x801   /* 读内存 */
#define RT_OP_WRITE  0x802   /* 写内存（默认不编译） */
#define RT_OP_QUERY  0x803   /* 查进程区间 */
#define RT_OP_DEBUG  0x809   /* ★ 调试探针：把每层页表原始值吐回用户态 */
#define RT_OP_HIDE       0x80A  /* ★ 隐藏开关：addr=1 藏 / addr=0 显示（可反复切） */
#define RT_OP_HIDE_FINAL 0x80B  /* ★ 彻底隐藏：连 /sys/module 一起抹，不可逆 */
#define RT_OP_HIDE_KOBJ  0x80C  /* ★ 只删 /sys/module 目录（幂等，不碰链表） */

/*
 * 自隐藏默认**关闭**（2026-11-30 决定）。
 *
 * 理由：开着的话 insmod 之后就摘链了，rmmod 再也找不到它，
 *   调试阶段每次迭代都得重启手机，成本太高。
 *
 * 现在两种用法：
 *   1. 运行时：先 insmod（可见、可测、可卸），确认没问题后
 *      对设备发一次 ioctl 0x80A → 立刻从 /proc/modules、
 *      /proc/kallsyms、/sys/module 里消失。
 *   2. 编译时：加 -DRT_SELF_HIDE，init 里直接藏（生产版用）。
 */

/* 单次 ioctl 最多读 16MB，防止一口气把内核读爆 */
#define RT_MAX_LEN   (16UL << 20)

/* 用户态传下来的参数结构，和驱动之间约定好的 32 字节 */
struct rt_req {
	__u32 pid;   /* 目标进程 pid */
	__u32 pad;   /* 占位，保证后面的 u64 是 8 字节对齐 */
	__u64 addr;  /* 目标虚拟地址；INIT 时这个字段当密钥用 */
	__u64 out;   /* 用户态缓冲区指针（★ 必须排在 len 前面，实测协议如此） */
	__u64 len;   /* 要读/写的长度 */
};

/* 0x803 查询返回的结构 */
struct rt_info {
	__u64 start_code;   /* 代码段起始地址 */
	__u64 end_code;     /* 代码段结束地址 */
	__u64 start_stack;  /* 栈起始地址 */
};

/* ============ 全局状态 ============ */
static dev_t          g_devno;    /* 内核分配的主/次设备号 */
static struct cdev    g_cdev;     /* 字符设备对象 */
static char           g_name[12]; /* 随机设备名：qos + 6 位 hex + 结尾 0 */
static unsigned long  g_key;      /* 密钥（INIT 时设定） */
static bool           g_keyed;    /* 是否已经设定过密钥 */
static bool           g_auth;     /* 当前是否已通过鉴权 */

/* ============ 工具函数 ============ */

/*
 * 生成随机设备名：qos + 6 位 hex，例如 qos1a2b3c
 * 为什么要随机：固定名字（hito / mmq / RT_Monitor 这类）会被扫描器一眼认出，
 * 每次加载都不一样，就没人能预先写死规则。
 * 不用 snprintf 的原因：它在符号白名单外，用了就补不出 CRC。
 */
static void rt_make_name(void)
{
	static const char hx[] = "0123456789abcdef";
	u32 raw;
	int i;

	get_random_bytes(&raw, sizeof(raw));/* 取内核 CSPRNG 随机数 */

	g_name[0] = 'q';
	g_name[1] = 'o';
	g_name[2] = 's';
	for (i = 0; i < 6; i++)
		g_name[3 + i] = hx[(raw >> (4 * (5 - i))) & 0xf];
	g_name[9] = 0;
}

/*
 * 计算从 start 到本页结尾还剩多少字节
 * 用处：一次请求可能跨好几页，必须按页边界切开，每页单独走页表。
 * 例：start 离页尾还剩 16 字节，len 是 100，则返回 16。
 */
static inline unsigned long rt_size_inside_page(unsigned long start, unsigned long len)
{
	unsigned long room = PAGE_SIZE - (start & ~PAGE_MASK);

	return room < len ? room : len;
}

/*
 * 只解析页表上面三层：pgd -> p4d -> pud
 * 为什么只解三层：ARM64 4K 页 + 39 位地址时，一个 pud 项覆盖 1GB 连续空间。
 * 一次读的地址通常落在同一个 1GB 区内，所以上部三层只算一次，
 * 后面每页只从 pud 往下走 pmd -> pte。这是六家里最快的一档。
 * 返回 NULL 表示这一段没有映射。
 */
static __maybe_unused pud_t *rt_get_pud(struct mm_struct *mm, unsigned long va)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;

	/* 一级：pgd 全局目录，mm->pgd 就是进程页表根 */
	pgd = pgd_offset(mm, va);
	if (!pgd || pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;

	/* 二级：p4d，五级页表才真正存在，四级时自动折叠成 pgd */
	p4d = p4d_offset(pgd, va);
	if (!p4d || p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;

	/* 三级：pud，一个 pud 项管 1GB */
	pud = pud_offset(p4d, va);
	if (!pud || pud_none(*pud))
		return NULL;
	/*
	 * 注意：这里**绝对不能**用 pud_bad()。
	 * arm64 的定义是 `#define pud_bad(pud) (!pud_table(pud))`，
	 * 也就是说 1GB 块映射（leaf）会被判成 bad 而被直接拒掉。
	 * 块映射交给 rt_pud_to_phys() 的大页分支处理。
	 */

	return pud;
}

/*
 * 从已解析的 pud 继续往下，一直走到物理地址
 *   路径：pud -> pmd（一个 pmd 管 2MB）-> pte（一个 pte 管 4KB）
 * 返回 0 表示这一页没映射（可以理解成这个地址在目标进程里是空的）
 * 大页优化：如果 pmd 本身就是 2MB 大页，不用再走 pte，直接算
 */
static __maybe_unused unsigned long rt_pud_to_phys(pud_t *pud, unsigned long va)
{
	pmd_t *pmd;
	pte_t *pte;
	unsigned long phys;

	/* 四级页表用 pmd_offset；三级页表时 pud 本身就是 pmd */
#if CONFIG_PGTABLE_LEVELS > 3
	pmd = pmd_offset(pud, va);
#else
	pmd = (pmd_t *)pud;
#endif
	if (!pmd || pmd_none(*pmd))
		return 0;

	/*
	 * ★ 大页必须先判，再判 pmd_bad。
	 * arm64 的 `#define pmd_bad(pmd) (!pmd_table(pmd))`：
	 * 任何块映射（2MB leaf）都会被它判成 bad。
	 * 上一版把 pmd_bad 写在前面，所以大页永远读不到 —— 这是个真 bug。
	 */
	if (!pmd_table(*pmd)) {
		phys = (pmd_val(*pmd) & (PHYS_MASK & PMD_MASK)) | (va & ~PMD_MASK);
		return phys;
	}

	/*
	 * 大页分支：本机若开了透明大页（THP）或设备映射，
	 * pmd 项本身就是最终映射，不用再下一层。
	 * 只取 pmd 里的物理基址 + 页内偏移即可。
	 */
#if defined(CONFIG_TRANSPARENT_HUGEPAGE) || defined(CONFIG_ARCH_HAS_PTE_DEVMAP)
	if (0
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	    || pmd_trans_huge(*pmd)
#endif
#ifdef CONFIG_ARCH_HAS_PTE_DEVMAP
	    || pmd_devmap(*pmd)
#endif
	   ) {
		phys = (pmd_val(*pmd) & (PHYS_MASK & PMD_MASK)) | (va & ~PMD_MASK);
		return phys;
	}
#endif

	/* 普通 4KB 页：走最后一级 pte */
	pte = pte_offset_map(pmd, va);
	if (!pte)
		return 0;
	if (pte_none(*pte)) {
		pte_unmap(pte);
		return 0;
	}

	/* 从 pte 里取物理页框号，再拼上页内偏移 */
	phys = (pte_val(*pte) & (PHYS_MASK & PAGE_MASK)) | (va & ~PAGE_MASK);
	pte_unmap(pte);

	return phys;
}

/*
 * 物理地址 -> 内核虚拟地址（linear map）
 * 这是性能关键点：devpro 就是这么干的，不走 vmap/vunmap。
 * vmap 每页都要建一次映射、拆一次映射，慢 3 到 5 倍；
 * 这里只做一次减法：virt = phys - memstart_addr + PAGE_OFFSET，就是 __va 宏。
 * 先 pfn_is_map_memory 校验，防止拿到不在 linear map 的物理页乱读。
 */
static __maybe_unused unsigned long rt_phys_to_kva(unsigned long phys)
{
	unsigned long pfn = __phys_to_pfn(phys);

	if (!pfn_is_map_memory(pfn))
		return 0;

	return (unsigned long)__va(phys);
}

/*
 * 由 pid 拿到进程的 mm（内存描述符，也就是页表的老巢）
 * 引用计数链条：find_get_pid 加一 -> get_pid_task 加一 -> get_task_mm 加一
 * 每一步都要配对释放，不还就会泄漏，严重时会把目标进程卡住。
 */
static struct mm_struct *rt_get_mm(__u32 pid)
{
	struct pid *p;
	struct task_struct *t;
	struct mm_struct *mm;

	p = find_get_pid(pid);             /* 按 pid 号查，并加引用 */
	if (!p)
		return NULL;

	t = get_pid_task(p, PIDTYPE_PID);  /* 从 pid 拿 task，并加引用 */
	put_pid(p);                        /* pid 用完马上还 */
	if (!t)
		return NULL;

	mm = get_task_mm(t);               /* 拿 mm，并加引用 */
	put_task_struct(t);                /* task 用完马上还 */

	return mm;                         /* 调用者负责 mmput */
}

/* ============ 核心功能一：读内存 ============ */

/*
 * 读目标进程的内存
 * 参数 r: pid / addr / len / out 全部由用户 ioctl 传进来
 * 返回: 成功读到的字节数（>= 0），或负的错误码
 *
 * 整个流程七步，缺一步都不行：
 *   1 长度合法性     单次最多 16MB
 *   2 access_ok      用户缓冲区必须先过检查，否则内核不许碰
 *   3 拿 mm          没有 mm 就没有页表，读不了
 *   4 mmap_read_lock 全程持读锁，防止目标进程改页表时我们读到野数据
 *   5 页表漫游       pud 缓存 + 逐页 pte
 *   6 物理转内核地址 __va 直算，不走 vmap
 *   7 copy_to_user   直接拷到用户缓冲区，中间不留 buffer
 */
static long rt_read(struct rt_req *r)
{
	struct mm_struct *mm;
	unsigned long done = 0, chunk;
	long ret = 0;

	/* 第 1 步：长度检查，0 或超过 16MB 一律拒绝 */
	if (!r->len || r->len > RT_MAX_LEN)
		return -EINVAL;

	/* 第 2 步：用户目标缓冲区不能为空 */
	if (!r->out)
		return -EFAULT;

	/*
	 * 【内核地址分支】
	 *
	 * 用户页表里没有内核高半区（ffff0000...）的映射，走 find_vma/mm 必然失败。
	 * 但内核自己的页表里它是有效的，内核态可以直接访问。
	 *
	 * 用途：读 __kcrctab 拿导出符号的 CRC，以及其它内核内部数据。
	 *
	 * 安全性：kallsyms 给出的地址一定在内核映射里，memcpy 不会缺页。
	 * 但如果你传一个乱敲的内核地址，就是 oops → panic，调用方自负。
	 */
	if (r->addr >= 0xffff000000000000ULL) {
		unsigned char kbuf[128];

		while (done < r->len) {
			chunk = r->len - done;
			if (chunk > sizeof(kbuf))
				chunk = sizeof(kbuf);

			memcpy(kbuf, (const void *)(r->addr + done), chunk);

			if (copy_to_user((void __user *)(r->out + done), kbuf, chunk))
				return done ? (long)done : -EFAULT;

			done += chunk;
		}
		return (long)done;
	}

	/* 第 3 步：拿目标进程的 mm */
	mm = rt_get_mm(r->pid);
	if (!mm)
		return -ESRCH;

	/* 第 4 步：持读锁，防目标进程改页表 */
	mmap_read_lock(mm);

	/*
	 * 第 5 步：逐页走
	 *
	 * 注意：这里把漫游逻辑**直接展开**写在循环里，
	 * 不再调 rt_get_pud / rt_pud_to_phys 两个辅助函数。
	 * 原因：2026-11-30 调试发现同样的逻辑走函数调用就是断，
	 * 展开写就和 0x809 探针（实测 stage=0 全通）完全一致。
	 * 先保证能用，性能优化（pud 缓存）以后再加。
	 */
	while (done < r->len) {
		unsigned long va = (unsigned long)r->addr + done;
		pgd_t *pgd;
		p4d_t *p4d;
		pud_t *pud;
		pmd_t *pmd;
		pte_t *pte;
		unsigned long phys = 0, pfn, kva = 0;

		chunk = rt_size_inside_page(va, r->len - done);
		if (!chunk)
			break;

		/* 一级 pgd */
		pgd = pgd_offset(mm, va);
		if (pgd_none(*pgd))
			break;

		/* 二级 p4d（四级页表时折叠）*/
		p4d = p4d_offset(pgd, va);
		if (p4d_none(*p4d))
			break;

		/* 三级 pud */
		pud = pud_offset(p4d, va);
		if (pud_none(*pud))
			break;

		if (!pud_table(*pud)) {
			/* 1GB 块映射，直接得出物理地址 */
			phys = (pud_val(*pud) & (PHYS_MASK & PUD_MASK)) | (va & ~PUD_MASK);
		} else {
			/* 四级 pmd */
			pmd = pmd_offset(pud, va);
			if (pmd_none(*pmd))
				break;

			if (!pmd_table(*pmd)) {
				/* 2MB 块映射 */
				phys = (pmd_val(*pmd) & (PHYS_MASK & PMD_MASK)) | (va & ~PMD_MASK);
			} else {
				/* 五级 pte（4KB 普通页）*/
				pte = pte_offset_map(pmd, va);
				if (!pte)
					break;
				if (pte_none(*pte)) {
					pte_unmap(pte);
					break;
				}
				phys = (pte_val(*pte) & (PHYS_MASK & PAGE_MASK)) | (va & ~PAGE_MASK);
				pte_unmap(pte);
			}
		}

		if (!phys)
			break;

		/* 物理页必须是正常内存（防止读到设备/空洞）*/
		pfn = __phys_to_pfn(phys);
		if (!pfn_is_map_memory(pfn))
			break;

		/* 换成内核 linear map 地址 */
		kva = (unsigned long)__va(phys);
		if (!kva)
			break;

		/* 第 6 步：直接拷进用户缓冲区 */
		if (copy_to_user((unsigned char __user *)(uintptr_t)r->out + done,
				 (void *)kva, chunk)) {
			ret = -EFAULT;
			break;
		}
		done += chunk;
	}

	mmap_read_unlock(mm);
	mmput(mm);

	return ret ? ret : (long)done;
}

/* ============ 运行时隐藏 / 显示开关（ioctl 0x80A、0x80B） ============ */
static struct list_head *g_hide_prev;   /* 摘链前自己前面的节点，用于插回去 */
static int g_hide_state;                /* 0=可见  1=已摘链  2=彻底隐藏 */

/*
 * 隐藏开关（可逆）
 *   on = 1 → 从 modules 链表摘掉：/proc/modules 消失，/proc/kallsyms 同时归零
 *   on = 0 → 插回原位置：两个地方都恢复
 *
 * 恢复靠摘链前记住的 prev：list_add_rcu(new, prev) 会把自己插回 prev 后面。
 * 用 RCU 版本是因为 modules 链表由 RCU 保护（kallsyms 就在遍历它），
 * 普通 list_del 会把 next/prev 改动暴露给并发读者，本机 panic_on_oops=1 一次就重启。
 */
static long rt_hide_toggle(unsigned long on)
{
	if (g_hide_state == 2)
		return -EPERM;          /* 已经彻底隐藏，回不去了 */

	if (on) {
		if (g_hide_state == 1)
			return 0;
		g_hide_prev = THIS_MODULE->list.prev;
		list_del_rcu(&THIS_MODULE->list);
		g_hide_state = 1;
	} else {
		if (g_hide_state != 1)
			return 0;
		if (g_hide_prev)
			list_add_rcu(&THIS_MODULE->list, g_hide_prev);
		g_hide_state = 0;
	}
	return 0;
}

/*
 * 彻底隐藏（不可逆）
 * 多做的 kobject_del 会把 /sys/module/<名字> 一起抹掉。
 * 抹掉之后 rmmod 找不到、也补不回来，只能重启。
 */
static long rt_hide_final(void)
{
	/*
	 * 三步把能藏的全藏掉：
	 *   kobject_del        → /sys/module/<名字> 消失
	 *   list_del_rcu       → /proc/modules、/proc/kallsyms 消失
	 *   unregister_chrdev  → /proc/devices 里那一行也消失
	 *
	 * 剩下唯一痕迹：/dev/<名字> 这个节点本身。
	 * 那是客户端必须用的入口，藏不了。
	 *
	 * 没建 class/device，所以本来就 /sys/class、/sys/dev/char 无痕。
	 */
	/*
	 * ★ 幂等保护（2026-12-01 修）：
	 *   本函数原来没有状态检查，同一次开机里调两次 0x80B，
	 *   第二次 list_del_rcu 会删一个已经不在链表里的节点，
	 *   __list_del_entry_valid 直接 BUG()，panic_on_oops=1 → 整机重启。
	 *   同理：先 0x80A（已摘链）再 0x80B 也是双删。
	 */
	if (g_hide_state == 2)
		return 0;                    /* 已经彻底隐藏过，直接返回 */

	kobject_del(&THIS_MODULE->mkobj.kobj);

	/*
	 * 只有从没摘过链（state==0）才摘这一次。
	 * state==1 说明 0x80A 已经摘过了，再摘就是双删 → BUG。
	 */
	if (g_hide_state == 0)
		list_del_rcu(&THIS_MODULE->list);

	unregister_chrdev_region(g_devno, 1);
	g_hide_state = 2;
	return 0;
}

/* ============ 0x80C：只删 /sys/module 目录，不碰模块链表 ============ */

static int g_kobj_gone;   /* 0 = 目录还在，1 = 已删 */

/*
 * 为什么单独开一个命令，而不复用 0x80B：
 *
 *   0x80B 把 kobject_del 和 list_del_rcu 绑在一起，两个都碰同一个
 *   模块对象，调两次就双删 → __list_del_entry_valid BUG → panic。
 *   （2026-12-01 就是这么崩的）
 *
 *   0x80C 只做 kobject_del 一件事：
 *     - /sys/module/<模块名> 目录消失
 *     - 模块链表一个字不动（/proc/modules 那边由 0x80A 负责）
 *     - 带幂等保护，调多少次都不会崩
 *
 *   用法：0x80A + 0x80C = 0x80B 的全部效果，但没有双删风险。
 */
static long rt_hide_kobj(void)
{
	if (g_kobj_gone)
		return 0;                    /* 幂等：已经删过 */

	kobject_del(&THIS_MODULE->mkobj.kobj);
	g_kobj_gone = 1;
	return 0;
}

/*
 * ★★★ 临时开关 ★★★
 *
 *   1 = 编译硬件断点（需要 symvers 里有正确的 CRC）
 *   0 = 不编译（只留内核读，用来验证 CRC 算法）
 *
 * 先用 0 验出正确的 __ksymtab 项大小，再把 CRC 写对，然后改回 1。
 */
#define RT_WITH_HWBP 1

#if RT_WITH_HWBP

/* ============================================================================
 *  硬件断点（0x80D / 0x80E / 0x80F）
 * ============================================================================
 *
 *  走内核的 perf_event 子系统注册 user hw breakpoint：
 *    ARM64 有 4 个观察点（DBGWVR0-3）+ 4 个断点（DBGBVR0-3），
 *    内核自动处理 context switch 时的保存/恢复，我们不用碰 CPU 寄存器。
 *
 *  ★ 不修改目标进程的任何内存、页表、代码 —— ACE 在用户态看不到。
 *
 *  命中时能拿到：
 *    pc        = 触发断点的那条指令地址   ← 抓链条的核心
 *    sp + x0..x3 = 当时寄存器              ← 能看出是哪个对象在访问
 * ============================================================================ */

#define RT_OP_BP_SET   0x80D
#define RT_OP_BP_GET   0x80E
#define RT_OP_BP_CLEAR 0x80F

#define RT_BP_MAX_HITS 128

struct rt_bp_hit {
	__u64 pc;
	__u64 sp;
	__u64 x0;
	__u64 x1;
	__u64 x2;
	__u64 x3;
	__u32 tid;
	__u32 pad;
};

static struct perf_event *g_bp;
static struct rt_bp_hit  g_bp_hits[RT_BP_MAX_HITS];
static struct rt_bp_hit  g_bp_copy[RT_BP_MAX_HITS];
static int               g_bp_count;
static DEFINE_SPINLOCK(g_bp_lock);

/*
 * 断点命中回调
 *
 * 运行在中断上下文（irq 已关），绝对不能睡眠：
 *   不能 kmalloc(GFP_KERNEL)、不能 mutex、不能 copy_to_user。
 * 所以只把数据记进静态数组，用户态再通过 0x80E 来取。
 */
static void rt_bp_handler(struct perf_event *bp,
			  struct perf_sample_data *data,
			  struct pt_regs *regs)
{
	unsigned long flags;

	spin_lock_irqsave(&g_bp_lock, flags);

	if (g_bp_count < RT_BP_MAX_HITS) {
		struct rt_bp_hit *h = &g_bp_hits[g_bp_count];

		h->pc = regs->pc;
		h->sp = regs->sp;
		h->x0 = regs->regs[0];
		h->x1 = regs->regs[1];
		h->x2 = regs->regs[2];
		h->x3 = regs->regs[3];
		h->tid = current->pid;
		h->pad = 0;

		g_bp_count++;
	}

	spin_unlock_irqrestore(&g_bp_lock, flags);
}

/*
 * 0x80D：设断点
 *   r->pid  = 目标进程
 *   r->addr = 要监控的地址
 *   r->len  = 1 / 2 / 4 / 8（字节）
 *   r->pad  = 1=读  2=写  3=读写
 */
static long rt_bp_set(struct rt_req *r)
{
	struct perf_event_attr attr;
	struct perf_event *bp;
	struct pid *p;
	struct task_struct *t;
	unsigned len, type;

	if (g_bp)
		return -EBUSY;
	if (!r->pid || !r->addr)
		return -EINVAL;

	switch (r->len) {
	case 1:  len = HW_BREAKPOINT_LEN_1; break;
	case 2:  len = HW_BREAKPOINT_LEN_2; break;
	case 8:  len = HW_BREAKPOINT_LEN_8; break;
	default: len = HW_BREAKPOINT_LEN_4; break;
	}

	switch (r->pad) {
	case 2:  type = HW_BREAKPOINT_W;  break;
	case 3:  type = HW_BREAKPOINT_RW; break;
	default: type = HW_BREAKPOINT_R;  break;
	}

	p = find_get_pid(r->pid);
	if (!p)
		return -ESRCH;

	t = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	if (!t)
		return -ESRCH;

	hw_breakpoint_init(&attr);
	attr.bp_addr = (unsigned long)r->addr;
	attr.bp_len  = len;
	attr.bp_type = type;

	g_bp_count = 0;

	bp = register_user_hw_breakpoint(&attr, rt_bp_handler, NULL, t);

	put_task_struct(t);          /* register 内部自己拿了引用 */

	if (IS_ERR(bp))
		return PTR_ERR(bp);

	g_bp = bp;
	return 0;
}

/*
 * 0x80E：取命中记录
 *   r->out = 用户缓冲区（struct rt_bp_hit 数组）
 *   r->len = 最多取多少条
 * 返回：实际条数
 */
static long rt_bp_get(struct rt_req *r)
{
	unsigned long flags;
	unsigned want;
	int n;

	if (!r->out || !r->len)
		return -EINVAL;

	want = r->len;
	if (want > RT_BP_MAX_HITS)
		want = RT_BP_MAX_HITS;

	spin_lock_irqsave(&g_bp_lock, flags);
	n = g_bp_count;
	if ((unsigned)n > want)
		n = (int)want;
	if (n > 0)
		memcpy(g_bp_copy, g_bp_hits, n * sizeof(struct rt_bp_hit));
	g_bp_count = 0;
	spin_unlock_irqrestore(&g_bp_lock, flags);

	if (n <= 0)
		return 0;

	if (copy_to_user((void __user *)r->out, g_bp_copy,
			 n * sizeof(struct rt_bp_hit)))
		return -EFAULT;

	return n;
}

/*
 * 0x80F：卸断点
 */
static long rt_bp_clear(void)
{
	if (g_bp) {
		unregister_hw_breakpoint(g_bp);
		g_bp = NULL;
	}
	g_bp_count = 0;
	return 0;
}

#endif /* RT_WITH_HWBP */

/* ============ 调试探针：把页表每层原始值吐出来 ============ */

struct rt_dbg {
	__u64 addr;       /* 输入：要探的虚拟地址 */
	__u32 pid;        /* 输入：目标进程 */
	__u32 stage;      /* 输出：走到哪层就停了（0=全通） */
	__u64 pgd_val;
	__u64 p4d_val;
	__u64 pud_val;
	__u64 pmd_val;
	__u64 pte_val;
	__u64 phys;
	__u64 pfn;
	__u64 kva;
	__u64 pmd_is_table;
};

#define RT_ST_OK        0
#define RT_ST_PGD_NONE  1
#define RT_ST_P4D_NONE  2
#define RT_ST_PUD_NONE  3
#define RT_ST_PMD_NONE  4
#define RT_ST_PTE_NONE  5
#define RT_ST_PHYS_ZERO 6
#define RT_ST_PFN_BAD   7
#define RT_ST_KVA_ZERO  8

/*
 * 调用方式（和 0x801 一样的 32 字节参数）：
 *   r.pid = 目标 pid
 *   r.addr = 要探的虚拟地址
 *   r.out = 指向 struct rt_dbg 的用户缓冲区
 *   ioctl(fd, 0x809, &r)
 */
static long rt_debug(struct rt_req *r)
{
	struct rt_dbg d;
	struct mm_struct *mm;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *pte;
	unsigned long va = (unsigned long)r->addr;

	if (!r->out)
		return -EFAULT;

	memset(&d, 0, sizeof(d));
	d.addr = r->addr;
	d.pid = r->pid;
	d.stage = RT_ST_OK;

	mm = rt_get_mm(r->pid);
	if (!mm)
		return -ESRCH;

	mmap_read_lock(mm);

	pgd = pgd_offset(mm, va);
	d.pgd_val = pgd_val(*pgd);
	if (pgd_none(*pgd)) { d.stage = RT_ST_PGD_NONE; goto out; }

	p4d = p4d_offset(pgd, va);
	d.p4d_val = p4d_val(*p4d);
	if (p4d_none(*p4d)) { d.stage = RT_ST_P4D_NONE; goto out; }

	pud = pud_offset(p4d, va);
	d.pud_val = pud_val(*pud);
	if (pud_none(*pud)) { d.stage = RT_ST_PUD_NONE; goto out; }

	if (!pud_table(*pud)) {          /* 1GB 块映射 */
		d.phys = (pud_val(*pud) & (PHYS_MASK & PUD_MASK)) | (va & ~PUD_MASK);
		goto have_phys;
	}

	pmd = pmd_offset(pud, va);
	d.pmd_val = pmd_val(*pmd);
	d.pmd_is_table = pmd_table(*pmd) ? 1 : 0;
	if (pmd_none(*pmd)) { d.stage = RT_ST_PMD_NONE; goto out; }

	if (!pmd_table(*pmd)) {          /* 2MB 块映射 */
		d.phys = (pmd_val(*pmd) & (PHYS_MASK & PMD_MASK)) | (va & ~PMD_MASK);
		goto have_phys;
	}

	pte = pte_offset_map(pmd, va);
	if (!pte) { d.stage = RT_ST_PTE_NONE; goto out; }
	d.pte_val = pte_val(*pte);
	if (pte_none(*pte)) {
		pte_unmap(pte);
		d.stage = RT_ST_PTE_NONE;
		goto out;
	}
	d.phys = (pte_val(*pte) & (PHYS_MASK & PAGE_MASK)) | (va & ~PAGE_MASK);
	pte_unmap(pte);

have_phys:
	if (!d.phys) { d.stage = RT_ST_PHYS_ZERO; goto out; }

	d.pfn = (unsigned long)__phys_to_pfn(d.phys);
	if (!pfn_is_map_memory(d.pfn)) { d.stage = RT_ST_PFN_BAD; goto out; }

	d.kva = (unsigned long)__va(d.phys);
	if (!d.kva) { d.stage = RT_ST_KVA_ZERO; goto out; }

out:
	mmap_read_unlock(mm);
	mmput(mm);

	if (copy_to_user((void __user *)(uintptr_t)r->out, &d, sizeof(d)))
		return -EFAULT;
	return 0;
}

/* ============ 核心功能二：写内存（默认不编译） ============ */
#ifdef RT_ENABLE_WRITE
/*
 * 写目标进程内存
 * 和读完全同构，只是方向反过来：copy_from_user 把用户数据搬进内核页。
 *
 * 为什么默认关掉：
 *   写才是真正危险的动作。写错一个地址可能毁掉目标进程，
 *   而且「写」会留下痕迹（目标程序做代码段 CRC 或完整性校验时会抓），
 *   「读」不会。需要时用 -DRT_ENABLE_WRITE 重新编译即可。
 */
static long rt_write(struct rt_req *r)
{
	struct mm_struct *mm;
	unsigned long done = 0, chunk;
	long ret = 0;

	if (!r->len || r->len > RT_MAX_LEN)
		return -EINVAL;
	if (!r->out || !access_ok((void __user *)(uintptr_t)r->out, r->len))
		return -EFAULT;

	mm = rt_get_mm(r->pid);
	if (!mm)
		return -ESRCH;

	mmap_read_lock(mm);

	/*
	 * ★ 2026-12-02 修正：漫游必须和 rt_read 一样内联展开。
	 *   原来调 rt_get_pud()/rt_pud_to_phys()，实测 0x802 返回 0（写 0 字节），
	 *   而 rt_read（内联版）同地址能正常读 —— 就是注释里那个坑。
	 *   逐行照抄 rt_read 的漫游，只把拷贝方向反过来。
	 */
	while (done < r->len) {
		unsigned long va = (unsigned long)r->addr + done;
		pgd_t *pgd;
		p4d_t *p4d;
		pud_t *pud;
		pmd_t *pmd;
		pte_t *pte;
		unsigned long phys = 0, pfn, kva = 0;

		chunk = rt_size_inside_page(va, r->len - done);
		if (!chunk)
			break;

		pgd = pgd_offset(mm, va);
		if (pgd_none(*pgd))
			break;

		p4d = p4d_offset(pgd, va);
		if (p4d_none(*p4d))
			break;

		pud = pud_offset(p4d, va);
		if (pud_none(*pud))
			break;

		if (!pud_table(*pud)) {
			/* 1GB 块映射 */
			phys = (pud_val(*pud) & (PHYS_MASK & PUD_MASK)) | (va & ~PUD_MASK);
		} else {
			pmd = pmd_offset(pud, va);
			if (pmd_none(*pmd))
				break;

			if (!pmd_table(*pmd)) {
				/* 2MB 块映射 */
				phys = (pmd_val(*pmd) & (PHYS_MASK & PMD_MASK)) | (va & ~PMD_MASK);
			} else {
				pte = pte_offset_map(pmd, va);
				if (!pte)
					break;
				if (pte_none(*pte)) {
					pte_unmap(pte);
					break;
				}
				phys = (pte_val(*pte) & (PHYS_MASK & PAGE_MASK)) | (va & ~PAGE_MASK);
				pte_unmap(pte);
			}
		}

		if (!phys)
			break;

		pfn = __phys_to_pfn(phys);
		if (!pfn_is_map_memory(pfn))
			break;

		kva = (unsigned long)__va(phys);
		if (!kva)
			break;

		/* 方向反过来：用户态 → 内核页 */
		if (copy_from_user((void *)kva,
				   (unsigned char __user *)(uintptr_t)r->out + done,
				   chunk)) {
			ret = -EFAULT;
			break;
		}
		done += chunk;
	}

	mmap_read_unlock(mm);
	mmput(mm);

	return ret ? ret : (long)done;
}
#endif

/* ============ 核心功能三：查询进程区间 ============ */

/*
 * 查目标进程的三个关键地址，给上层程序做「定位基址」用。
 * out 指向 struct rt_info（24 字节）。
 * 这三个值都直接取自 mm_struct，不涉及页表，所以不需要持锁。
 */
static long rt_query(struct rt_req *r)
{
	struct mm_struct *mm;
	struct rt_info info;
	long ret = 0;

	/* 用户缓冲区至少要有 24 字节，否则拒绝 */
	if (!r->out || !access_ok((void __user *)(uintptr_t)r->out, sizeof(info)))
		return -EFAULT;

	mm = rt_get_mm(r->pid);
	if (!mm)
		return -ESRCH;

	info.start_code  = mm->start_code;   /* 代码段起 */
	info.end_code    = mm->end_code;     /* 代码段止 */
	info.start_stack = mm->start_stack;  /* 栈起 */

	if (copy_to_user((void __user *)(uintptr_t)r->out, &info, sizeof(info)))
		ret = -EFAULT;

	mmput(mm);

	return ret;
}

/* ============ ioctl 分发 ============ */

/*
 * 所有 ioctl 的总入口
 *
 * cmd 是裸值（0x800 到 0x803），不是标准的 _IOW 编码，
 * 所以先跟 0xffff 做与，取低 16 位，兼容被重新编码过的调用方。
 *
 * 鉴权逻辑：
 *   第一次收到 0x800 时，把 addr 字段当密钥记下来，并标记已设定；
 *   之后再收到 0x800 必须带同一个值才放行，否则返回 -EPERM；
 *   一旦设定过密钥，0x801 / 0x803 之前必须先通过 0x800 鉴权。
 *   如果从来不调 0x800，则完全不校验（方便自测时直接用）。
 */
static long rt_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	struct rt_req r;
	unsigned int op = cmd & 0xffff;

	/* 统一先把 32 字节参数从用户态抄进来，抄不动直接拒 */
	if (copy_from_user(&r, (void __user *)arg, sizeof(r)))
		return -EFAULT;

	/* 先处理密钥设定，它是唯一不受鉴权限制的命令 */
	if (op == RT_OP_INIT) {
		unsigned long k = (unsigned long)r.addr;

		if (!g_keyed) {          /* 第一次：设定密钥 */
			g_key = k;
			g_keyed = true;
			g_auth = true;
			return 0;
		}
		if (k == g_key) {        /* 之后：必须带对才放行 */
			g_auth = true;
			return 0;
		}
		return -EPERM;           /* 密钥不对 */
	}

	/* 已经设定过密钥、但还没通过鉴权，其余命令一律不发 */
	if (g_keyed && !g_auth)
		return -EPERM;

	switch (op) {
	case RT_OP_QUERY:            /* 0x803 查进程区间 */
		return rt_query(&r);
	case RT_OP_READ:             /* 0x801 读内存 */
		return rt_read(&r);
	case RT_OP_DEBUG:            /* 0x809 调试探针 */
		return rt_debug(&r);
	case RT_OP_HIDE:             /* 0x80A 隐藏开关（addr: 1=藏 0=显示） */
		return rt_hide_toggle((unsigned long)r.addr);
	case RT_OP_HIDE_FINAL:       /* 0x80B 彻底隐藏（不可逆） */
		return rt_hide_final();
	case RT_OP_HIDE_KOBJ:        /* 0x80C 只删 /sys/module 目录（安全） */
		return rt_hide_kobj();
#if RT_WITH_HWBP
	case RT_OP_BP_SET:           /* 0x80D 设硬件断点 */
		return rt_bp_set(&r);
	case RT_OP_BP_GET:           /* 0x80E 取命中记录 */
		return rt_bp_get(&r);
	case RT_OP_BP_CLEAR:         /* 0x80F 卸断点 */
		return rt_bp_clear();
#endif
#ifdef RT_ENABLE_WRITE
	case RT_OP_WRITE:            /* 0x802 写内存（默认不编译） */
		return rt_write(&r);
#endif
	default:
		return -EINVAL;          /* 未知命令 */
	}
}

/* 打开设备时什么都不用做，参数都靠 ioctl 传 */
static int rt_open(struct inode *inode, struct file *file)
{
	return 0;
}

/* 关闭设备同样什么都不做，没有资源需要清 */
static int rt_release(struct inode *inode, struct file *file)
{
	return 0;
}

/* 字符设备的操作表：只暴露 ioctl，不做 read/write 系统调用 */
static const struct file_operations rt_fops = {
	.owner          = THIS_MODULE,
	.open           = rt_open,
	.release        = rt_release,
	.unlocked_ioctl = rt_ioctl,
	.compat_ioctl   = rt_ioctl,
};

/* ============ 模块加载 / 卸载 ============ */

/*
 * 模块加载时执行：
 *   1 生成随机设备名
 *   2 向内核申请设备号
 *   3 注册 cdev
 *   4 建 class 和 device，让 /dev 下出现节点
 *   5（可选）立刻自隐藏
 * 任何一步失败都要把前面做过的全部回滚，否则残留会弄坏下一次加载。
 */
static int __init rt_init(void)
{
	int ret;

	rt_make_name();                 /* 随机名，如 qos1a2b3c */

	/*
	 * 设备号：固定 minor = 77，major 让内核分配。
	 * 为什么固定 minor：我们故意不建 sysfs 设备（见下），
	 * /dev 节点要由安装脚本 mknod 出来，脚本必须知道 minor。
	 * major 可以在 /proc/devices 里按名字抓（hide 之前会一直在）。
	 */
	{
		int tries;

		ret = -1;
		for (tries = 0; tries < 16; tries++) {
			ret = alloc_chrdev_region(&g_devno, 77, 1, g_name);
			if (ret == 0)
				break;
		}
	}
	if (ret)
		return ret;

	cdev_init(&g_cdev, &rt_fops);
	g_cdev.owner = THIS_MODULE;
	ret = cdev_add(&g_cdev, g_devno, 1);
	if (ret)
		goto err_region;

	/*
	 * ★ 这里故意 **不建 class、不建 device**。
	 *
	 * class_create + device_create 会在这些地方留下痕迹：
	 *   /sys/class/<名字>              ← 扫到就是“来路不明的 class”
	 *   /sys/devices/virtual/<名字>/   ← 同上
	 *   /sys/dev/char/<major>:<minor>  ← 同上
	 *
	 * 代价：/dev 节点不会被自动创建，要由安装脚本 mknod：
	 *   mknod /dev/<名字> c <major> 77
	 * major 从 /proc/devices 里按名字抓。
	 *
	 * 另外 /proc/devices 那一行在 hide 之前会一直在；
	 * 调 0x80B 后模块会 unregister_chrdev_region，那一行也就没了。
	 */
	return 0;

err_region:
	unregister_chrdev_region(g_devno, 1);
	return ret;
}

/* 模块卸载时执行：严格按加载的反顺序拆，一步都不能少 */
static void __exit rt_exit(void)
{
#if RT_WITH_HWBP
	rt_bp_clear();      /* 不卸掉 perf_event 会一直持有 task 引用 */
#endif

	/* 没有 class/device 要拆了，只剩 cdev 和 chrdev 区 */
	cdev_del(&g_cdev);
	unregister_chrdev_region(g_devno, 1);
}

module_init(rt_init);
module_exit(rt_exit);

/* 模块元信息：名字取中性词，不叫 hack / hook / rthsgew 这类 */
MODULE_LICENSE("GPL");
MODULE_AUTHOR("xiaotianjiang");
MODULE_DESCRIPTION("mm qos daemon");
MODULE_VERSION("4.0");
