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
#include <linux/cred.h>         /* current_uid / __kuid_val */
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
#define RT_OP_HIDE_PROC  0x810  /* ★★ 按进程隐身：kprobe 四路拦截（addr=1 开 / 0 关） */
#define RT_OP_HIDE_STAT  0x811  /* ★★ 隐身状态查询：返回 已注册 kprobe 数 | 开关 << 8 */
#define RT_OP_HIDE_CNT   0x812  /* ★★ 探针计数查询：16 个 u64 */
#define RT_OP_HIDE_WORDS 0x813  /* ★★ 词表热更新：addr=用户缓冲 len=字节数 */
#define RT_OP_GET_PGD    0x814  /* ★★ 取目标 pid 的 pgd + memstart（不依赖 kallsyms） */

/*
 * ★ 2026-12-24 修：宏定义必须提到使用点之前。
 *   原来 #define RT_WITH_HIDE 1 写在文件 1226 行，而 1077 / 1177 两处
 *   #if RT_WITH_HIDE 在它前面 → 预处理器当 0 处理 → 0x810 分支和
 *   rt_hide_install() 全被裁掉，.ko 里搜不到 "KiHan" 字符串。
 *
 * ★ 2026-12-27 加：改成可被 -DRT_WITH_HIDE=0 覆盖。
 *   RT_WITH_HIDE=0 → 编译期裁掉全部 9 个 kprobe（零探针轻量版）。
 *   RT_WITH_HIDE=1（默认）→ 探针版（开发/调试用，可隐藏文件路径）。
 */
#ifndef RT_WITH_HIDE
#define RT_WITH_HIDE 1
#endif

/*
 * ★ 2026-12-28 加：探针档位（RT_HIDE_LEVEL）
 *
 *   0 = 零探针（等同 RT_WITH_HIDE=0）
 *   1 = 精简档：只挂 do_filp_open + filename_lookup + getdents64
 *       —— 覆盖 open / stat / access / 目录列举，CPU 代价最低
 *   2 = 全探针：再加 readlink / execve / statfs（原探针版）
 *
 *   为什么要档位：全探针一局 287 万次 → 67% CPU → ANR。
 *   精简档只留「反作弊最常用的三条路」，够用且几乎不耗 CPU。
 */
#ifndef RT_HIDE_LEVEL
#define RT_HIDE_LEVEL 2
#endif

/*
 * ★ 2026-12-24 修：前向声明。
 *   rt_ioctl 在 1079 行调 rt_hide_proc_toggle，rt_init 在 1188 行调
 *   rt_hide_install，而它们的定义在 1600+ 行。不声明就隐式声明，编不过。
 */
#if RT_WITH_HIDE
static unsigned long g_pcnt[16];   /* 探针命中计数 */
static int  rt_hide_install(void);
static void rt_hide_remove(void);
static long rt_hide_proc_toggle(unsigned long on);
static long rt_hide_stat(void);
#endif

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

#if RT_WITH_HIDE
static long rt_hide_cnt(struct rt_req *r);
static long rt_hide_words(struct rt_req *r);   /* ★ 0x813 词表热更新 */
#endif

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

			/*
			 * ★ 2026-12-25 修：原来这里是裸 memcpy。
			 *   传一个无效/未映射的内核地址 → 内核页错误 → panic_on_oops=1
			 *   → 整机死机（2026-12-25 死过一次，Comm: rtread）。
			 *
			 *   改用 copy_from_kernel_nofault：读不了只返回 -EFAULT，
			 *   不会触发 oops。地址有效时行为和 memcpy 一样。
			 */
			if (copy_from_kernel_nofault(kbuf,
					(const void *)(r->addr + done), chunk))
				return done ? (long)done : -EFAULT;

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

/*
 * ★ 2026-12-28 加：0x814 取 pgd + memstart
 *
 *   为什么：kptr_restrict 已改回 2（正常 Android 值）→ /proc/kallsyms 地址归零
 *   → espd 拿不到 init_task / memstart_addr 了。
 *   改成让驱动直接给：
 *     r.pid  = 目标进程
 *     r.out  = 用户缓冲（16 字节：u64 pgd, u64 memstart）
 *
 *   pgd 从 mm->pgd 直接取（rt_get_mm 已经拿到 mm，不用遍历 task 链表）。
 *   memstart 用内核导出的 memstart_addr 变量（symvers 里 0x9688de8b）。
 */
/* memstart_addr 内核里声明是 s64（asm/memory.h:202），别写成 unsigned long long */
extern s64 memstart_addr;

static long rt_get_pgd(struct rt_req *r)
{
	struct mm_struct *mm;
	unsigned long long out[2];

	if (!r->out || r->len < 16)
		return -EINVAL;

	mm = rt_get_mm(r->pid);
	if (!mm)
		return -ESRCH;

	out[0] = (unsigned long long)(unsigned long)mm->pgd;
	out[1] = (unsigned long long)memstart_addr;

	mmput(mm);

	if (copy_to_user((void __user *)(uintptr_t)r->out, out, 16))
		return -EFAULT;
	return 0;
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
	case RT_OP_GET_PGD:          /* 0x814 取 pgd + memstart */
		return rt_get_pgd(&r);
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
#if RT_WITH_HIDE
	case RT_OP_HIDE_PROC:        /* 0x810 按进程隐身开关 */
		return rt_hide_proc_toggle((unsigned long)r.addr);
	case RT_OP_HIDE_STAT:        /* 0x811 隐身状态查询 */
		return rt_hide_stat();
	case RT_OP_HIDE_CNT:         /* 0x812 探针计数查询 */
		return rt_hide_cnt(&r);
	case RT_OP_HIDE_WORDS:       /* 0x813 词表热更新 */
		return rt_hide_words(&r);
#endif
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

#if RT_WITH_HIDE
	/*
	 * ★ 注册按进程隐身层。
	 *
	 * 默认只「装钩子不开闸」：g_hide_on 初始为 false，
	 * 任何进程都不受影响（包括我们自己）。需要时用户态发 0x810 打开。
	 *
	 * 为什么不默认开：开着的话加载完立刻生效，但调试阶段
	 * 想用 shell 看 /dev 节点就成了自己坑自己。
	 */
	{
		int nkp = rt_hide_install();

		/* 一个都没装上也不报错：可能是符号被 static 了，
		 * 读内存的主体功能照样能用。 */
		(void)nkp;
	}
#endif

	return 0;   /* ★ 成功路径：直接返回，不能掉进 err_region 把设备区注销 */

err_region:
	unregister_chrdev_region(g_devno, 1);
	return ret;
}

/* ============================================================================
 *  ★ 按进程隐身层（kprobe 版）
 * ============================================================================
 *
 *  目标：让「指定的游戏进程」在它自己的 syscall 视角里看不到我们的痕迹，
 *        而系统其它进程、shell、我们自己完全不受影响。
 *
 *  拦什么：
 *    ① 文件可见性：su / ksud / qos 节点 / data-adb 下的驱动与工具
 *    ② 目录遍历  ：getdents 结果里过滤掉上述名字
 *    ③ 模块可见性：/proc/modules、/proc/devices、/proc/kallsyms、/sys/module
 *    ④ 执行链    ：execve 指向上述路径时直接 ENOENT
 *
 *  怎么判「是不是目标进程」：读 current->comm，前缀命中 g_hide_comm 才动手。
 *    为什么用 comm 不用 pid：pid 每次重启都变，comm 是进程名，稳定。
 *
 *  返回值语义：命中 → 改写返回值为 -ENOENT。
 *    用 -ENOENT 而不是 -EACCES：反作弊看到「权限不足」会怀疑，
 *    看到「不存在」只会以为真没有。
 *
 *  ★ 为什么不用 inline hook / sys_call_table 改写：
 *    CFI / SCS / PAC 会炸，且 panic_on_oops=1 直接重启。
 *    kprobe 是官方支持的观测点，走断点，天然安全。
 * ============================================================================ */

#if RT_WITH_HIDE
#include <linux/kprobes.h>
#include <linux/namei.h>
#include <linux/dcache.h>

/*
 * 要隐身的目标进程 comm。改这里就能换游戏。
 *
 * ★ 2026-12-24 修：TASK_COMM_LEN = 16，含结尾 0 只能存 15 个字符。
 *   "com.tencent.KiHan" 有 17 个字符，内核里实际存的是 "m.tencent.KiHan"
 *   （实测 /proc/23241/comm 就是它）。原码写全名靠 strstr 碰巧能命中，
 *   但换个游戏就漏。这里改成短后缀 "KiHan"，一定能命中。
 */
static const char *g_hide_comm[] = {
	"tencent.KiH",            /* 火影：主进程 m.tencent.KiHan / 子进程 com.tencent.KiH */
	"tencent.tmg",            /* 三角洲：com.tencent.tmgp.dfm → 截断后 com.tencent.tmg */
	NULL
};

/*
 * ★ 2026-12-24 加：路径片段表（对完整路径做 strstr）
 *   火影 tersafe 会去 stat/open 这些名字，命中即返 ENOENT。
 */
static const char *g_hide_words[] = {
	"/su",                    /* root 二进制 */
	"ksud",                   /* KernelSU 守护 */
	"kernelsu",
	"magisk",                 /* Magisk */
	"shamiko",
	"susfs",
	"zygisk",
	"lsposed",
	"xposed",
	"riru",
	"substrate",
	"frida",                  /* Frida */
	"gum-js",
	"/qos",                   /* 我们驱动的设备节点 */
	"my_rt_v4",               /* 驱动模块名 */
	"/data/adb",              /* 工具箱所在 */
	"/data/local/tmp/rt",     /* rtread / rtscan / rtunlink 等 */
	"/data/local/tmp/my_rt",  /* ko 本体 */
	"xxtool",                 /* 工具箱目录 */
	"/sbin/su",
	"busybox",
	NULL
};

/*
 * ★ 2026-12-24 加：目录项基名表（getdents64 过滤用）
 *   getdents 里只有 basename（如 qosef9353 / my_rt_v4），带斜杠的词永远匹配不到，
 *   所以单独一份基名表。"su" 用精确比较，其余用 strstr。
 */
static const char *g_hide_names[] = {
	"qos",                    /* qosef9353 */
	"my_rt_v4",
	"xxtool",
	"magisk",
	"kernelsu",
	"ksu",
	"frida",
	"gum-js",
	"zygisk",
	"lsposed",
	"xposed",
	"riru",
	"substrate",
	"rtread",
	"rtwrite",
	"rtscan",
	"rtdbg",
	"rt_client2",
	"rthide",
	"rtone",
	"rtkobj",
	"rtbp",
	"librtgg",
	"libKernelGg",
	NULL
};

/* ============================================================================
 * ★ 2026-12-28 加：词表热更新（ioctl 0x813）
 * ============================================================================
 *  为什么：隐藏词表原来编译期写死在 ko 里，改一条词就要重编 ko + 重新分发。
 *          现在做成可热更新的静态表，用户态写文本文件 → ioctl 灌进来。
 *
 *  格式（一行一条，'#' 开头是注释）：
 *      comm:KiHan         目标进程 comm 片段
 *      word:/data/adb     路径片段
 *      name:rthide        目录项基名片段
 *
 *  限制：每类最多 24 条、每条最长 63 字节（静态数组，不用 kmalloc）。
 *        热表为空时自动回退到编译期的静态表。
 * ============================================================================ */
#define RT_WL_MAX   24
#define RT_WL_LEN   64

static char g_comm_hot[RT_WL_MAX][RT_WL_LEN];
static char g_word_hot[RT_WL_MAX][RT_WL_LEN];
static char g_name_hot[RT_WL_MAX][RT_WL_LEN];
static int  g_comm_n, g_word_n, g_name_n;

/* 热表里有没有匹配（strstr） */
static __always_inline bool rt_hot_match(char (*tab)[RT_WL_LEN], int n, const char *s)
{
	int i;
	for (i = 0; i < n; i++) {
		if (tab[i][0] && strstr(s, tab[i]))
			return true;
	}
	return false;
}


/*
 * ★ 2026-12-24 改：默认就开。
 *   原来 g_hide_on 初始 false，insmod 后什么都不藏，必须再发 0x810 才生效；
 *   火影 tersafe 是在游戏启动阶段就扫的，等不到手发。
 *   现在加载即生效（只对 comm 命中的目标进程生效，shell/系统不受影响）。
 */
static bool g_hide_on = true;

/*
 * ★ 2026-12-24 修：per-CPU
 *
 *   kprobe 的 pre/post handler 跑在硬中断上下文，可能被任何 CPU 同时进入。
 *   原来 g_path_buf / g_pre_hit 是普通全局变量 → A 进程在 CPU0 刚置 true，
 *   CPU1 上的 B 进程 post 就会把 B 的返回值改成 -ENOENT（串值）。
 *   per-CPU 后每个 CPU 一份，pre→post 同 CPU 完成，不会串。
 */
static DEFINE_PER_CPU(char[256], rt_pcpu_buf);
/* ★ 2026-12-27：rt_pcpu_hit / rt_pcpu_inner 已删（getdents 改 kretprobe，用 ri->data 了） */

/*
 * getdents64 过滤用的全局缓冲（16KB）。
 * 不用 per-CPU：per-CPU 16KB × 8 核 = 128KB，内核 percpu 分配器拒给，
 * insmod 直接报 "Could not allocate 16656 bytes percpu data"。
 * 用自旋锁保并发，kprobe 上下文本来就关了抢占。
 */
static u8 rt_dents_buf[16384];
static DEFINE_SPINLOCK(rt_dents_lock);

#define RT_BUF()  ((char *)this_cpu_ptr(rt_pcpu_buf))

/*
 * 当前进程是不是要被隐身的那个
 *
 * ★ 2026-12-24 加：还要看线程组头（group_leader）的 comm。
 *   火影 tersafe 的工作线程叫 grobot-io / TssThread 这类，comm 不是游戏包名；
 *   但同一个线程组的 group_leader->comm 永远是主进程名。
 *   只看 current->comm 会漏掉 99% 的检测线程。
 */
static __always_inline bool rt_comm_match(const char *c)
{
	int i;

	if (!c || !c[0])
		return false;

	/* 先查热表（0x813 灌进来的） */
	if (g_comm_n > 0 && rt_hot_match(g_comm_hot, g_comm_n, c))
		return true;

	for (i = 0; g_hide_comm[i]; i++) {
		if (strstr(c, g_hide_comm[i]))
			return true;
	}
	return false;
}

/*
 * ★ 2026-12-27 加：per-CPU 目标判定缓存
 *   rt_is_target() 被 9 个 kretprobe 的 entry handler 调用，
 *   每次都要 strstr 两遍。改成按 (leader 指针, leader comm 前 8 字节,
 *   current comm 前 8 字节) 缓存上一次结论，命中缓存只做两次 8 字节比较。
 */
struct rt_tgt_cache {
	void *leader;
	u64  lead_word;
	u64  cur_word;
	u8   hit;
	u8   valid;
};
static DEFINE_PER_CPU(struct rt_tgt_cache, rt_tcache);

static __always_inline bool rt_is_target(void)
{
	struct rt_tgt_cache *c = this_cpu_ptr(&rt_tcache);
	struct task_struct *lead = current->group_leader ? current->group_leader : current;
	u64 cw = 0, lw = 0;
	bool hit;

	memcpy(&cw, current->comm, sizeof(cw));
	memcpy(&lw, lead->comm, sizeof(lw));

	if (c->valid && c->leader == lead && c->cur_word == cw && c->lead_word == lw)
		return c->hit;

	hit = rt_comm_match(current->comm);
	if (!hit && lead != current)
		hit = rt_comm_match(lead->comm);

	c->leader = lead;
	c->cur_word = cw;
	c->lead_word = lw;
	c->hit = hit ? 1 : 0;
	c->valid = 1;
	return hit;
}

/*
 * ★ 2026-12-28 加：app uid 判定（消除侧信道）
 *
 *   问题：现在 /proc/modules、/proc/kallsyms、/proc/devices、/sys/module
 *         只对 comm 匹配 KiHan 的进程拦 → 别的 app 能读 → ACE 对比就发现异常。
 *   改法：这几个路径改成「所有 app uid（>= 10000）都拦」，
 *         这样任何 app 读都得到同样结果，没有对比差异。
 *
 *   uid 判断：current_uid() 需要 linux/cred.h，这里用 current->cred 直接取。
 *   注意：kprobe 上下文里 current 是有效的。
 */
static __always_inline bool rt_is_appuid(void)
{
	unsigned int uid;

	uid = __kuid_val(current_uid());
	return uid >= 10000;      /* app uid 从 10000 起（u0_aNNN） */
}

/*
 * ★ 2026-12-28 加：特殊路径判定（消除侧信道）
 *
 *   4 个「模块可见性」路径 → 所有 app uid 都拦（不看 comm）
 *     /proc/modules  /proc/kallsyms  /proc/devices  /sys/module
 *   其它隐藏词（/data/adb、magisk、frida…）→ 仍然只对目标进程拦
 *
 *   这样任何 app 读这 4 个文件都得到同样结果，没有「别的 app 能读、
 *   只有我读不到」的对比差异。
 */
static __always_inline bool rt_special_path(const char *p)
{
	if (!p)
		return false;
	return strstr(p, "/proc/modules")  ||
	       strstr(p, "/sys/module")    ||
	       strstr(p, "/proc/kallsyms") ||
	       strstr(p, "/proc/devices");
}


/* 路径里有没有我们要藏的东西 */
static __always_inline bool rt_path_hidden(const char *p)
{
	int i;

	if (!p)
		return false;

	/* 先查热表 */
	if (g_word_n > 0 && rt_hot_match(g_word_hot, g_word_n, p))
		return true;

	for (i = 0; g_hide_words[i]; i++) {
		if (strstr(p, g_hide_words[i]))
			return true;
	}
	return false;
}

/* 该路径是否要隐藏：特殊路径→所有 app；其它词→仅目标进程 */
static __always_inline bool rt_path_should_hide(const char *p)
{
	if (!p)
		return false;
	if (rt_special_path(p) && rt_is_appuid())
		return true;
	if (rt_is_target() && rt_path_hidden(p))
		return true;
	return false;
}

/*
 * ★ 2026-12-24 加：目录项基名过滤
 *   getdents64 返回的是裸名字（qosef9353、my_rt_v4、su、xxtool…），
 *   带斜杠的 g_hide_words 永远匹配不到。
 *   "su" 用精确比较（否则 status / suspend 这类会被误杀），其余用 strstr。
 */
static __always_inline bool rt_name_hidden(const char *n)
{
	int i;

	if (!n || !n[0])
		return false;

	if (strcmp(n, "su") == 0 || strcmp(n, "ksud") == 0 ||
	    strcmp(n, "busybox") == 0)
		return true;

	/* 先查热表 */
	if (g_name_n > 0 && rt_hot_match(g_name_hot, g_name_n, n))
		return true;

	for (i = 0; g_hide_names[i]; i++) {
		if (strstr(n, g_hide_names[i]))
			return true;
	}
	return false;
}

/* 从用户态或内核态指针安全取字符串 */
static int rt_safe_path(const char __user *upath, char *out, int cap)
{
	int n;

	if (!upath)
		return -1;

	n = strncpy_from_user(out, upath, cap - 1);
	if (n < 0) {
		n = (int)strnlen(upath, cap - 1);
		if (n <= 0 || n >= cap - 1)
			return -1;
		memcpy(out, upath, n);
	}
	out[n] = 0;
	return 0;
}

/*
 * ★ 2026-12-24 修：所有 pre_handler 统一先判 g_pre_hit，避免跨CPU串值。
 *   post_handler 只能在 pre 置位后改写返回值，否则会把别处的返回值也改掉。
 */

/*
 * do_faccessat: int err = do_faccessat(int dfd, const char __user *filename, int mode)
 *   x0=dfd  x1=filename(用户态字符串指针)
 * vfs_statx: int vfs_statx(int dfd, const char __user *filename, int flags, struct kstat *stat, int type)
 *   x0=dfd  x1=filename(用户态字符串指针)
 * vfs_readlink: int vfs_readlink(struct dentry *dentry, char __user *buffer, int buflen)
 *   x0=dentry ★不是字符串，必须从 dentry 取名字
 * do_filp_open: struct file *do_filp_open(int dfd, struct filename *pathname, const struct open_flags *op)
 *   x0=dfd  x1=struct filename*  ★不是裸字符串
 * do_execveat_common: int do_execveat_common(int fd, struct filename *filename, ...)
 *   x0=fd   x1=struct filename*  ★不是裸字符串 —— 原码取 regs[0] 是错的
 */

/* 从 struct filename* 里取真实路径字符串 */
static int rt_name_from_filename(unsigned long p, char *out, int cap)
{
	struct filename *fn = (struct filename *)p;
	const char *s;
	int n;

	if (!fn)
		return -1;

	/*
	 * ★ 2026-12-27 修：调用方可能传 ERR_PTR（如 -ENOENT = 0xfffffffffffffffe）。
	 *   filename_lookup() 自己会用 IS_ERR() 检查，但我们这条 kretprobe
	 *   在入口就解引用 fn->name，直接触发内核页错误 -> panic_on_oops -> 死机。
	 *
	 *   判据：ERR_PTR 是 [0xfffffffffffff001, 0xffffffffffffffff] 这一小段。
	 *   正常内核指针不会落在这里（内核地址通常 < 0xffffffffffff0000）。
	 */
	if ((unsigned long)fn >= (unsigned long)-4095UL)
		return -1;

	s = fn->name;
	if (!s)
		return -1;

	/* 同样的道理：s 也可能是 ERR_PTR */
	if ((unsigned long)s >= (unsigned long)-4095UL)
		return -1;

	/* fn->name 可能是内核堆地址（已经在内核里），直接安全拷贝 */
	if ((unsigned long)s >= TASK_SIZE_MAX) {
		n = (int)strnlen(s, cap - 1);
		if (n <= 0)
			return -1;
		memcpy(out, s, n);
		out[n] = 0;
		return 0;
	}
	return rt_safe_path((const char __user *)s, out, cap);
}

/*
 * ★ 2026-12-24 加：统一取路径参数。
 *
 *   同一个符号在不同 6.1 小版本里参数类型可能不同：
 *     vfs_statx(int dfd, const char __user *filename, ...)      → 用户指针
 *     vfs_statx(int dfd, struct filename *filename, ...)        → 内核指针
 *   do_faccessat 同理。
 *
 *   用地址区分：>= 0xffff000000000000 是内核直接映射（struct filename*），
 *   否则当用户字符串读。这样两种签名都能对。
 */
static int rt_path_arg(unsigned long arg, char *out, int cap)
{
	if (!arg)
		return -1;

	if (arg >= 0xffff000000000000UL)
		return rt_name_from_filename(arg, out, cap);

	return rt_safe_path((const char __user *)arg, out, cap);
}

/* 从 struct dentry* 里取名字 */
#if RT_HIDE_LEVEL >= 2
static int rt_name_from_dentry(unsigned long p, char *out, int cap)
{
	struct dentry *d = (struct dentry *)p;
	const char *s;
	int n;

	if (!d)
		return -1;

	/* ★ 2026-12-27 修：dentry 参数也可能是 ERR_PTR，解引用会 panic */
	if ((unsigned long)d >= (unsigned long)-4095UL)
		return -1;

	s = d->d_name.name;
	if (!s)
		return -1;

	n = (int)strnlen(s, cap - 1);
	if (n <= 0)
		return -1;
	memcpy(out, s, n);
	out[n] = 0;
	return 0;
}
#endif

/* ============================================================================
 *  getdents64 目录过滤
 * ============================================================================
 *
 *  为什么必须做：只拦 open 不够。反作弊常先 ls 目录看项数，名字还在就等于报信。
 *  怎么拦：post 阶段缓冲区已填好 linux_dirent64 链表，遍历一遍，
 *          命中名的项把宽度并给上一项。不移动内存、不改长度，最稳。
 * ============================================================================ */
struct rt_dirent64 {
	u64   d_ino;
	s64   d_off;
	u16   d_reclen;
	u8    d_type;
	char  d_name[];
};

/*
 * __arm64_sys_getdents64(const struct pt_regs *regs)
 *
 * ★★ 2026-12-24 重大修正：
 *   __arm64_sys_* 是 syscall wrapper，它的第一个参数（x0）是一个
 *   **指向 pt_regs 的指针**，不是真正的 fd！
 *
 *   真参数要从那个内层 pt_regs 里取：
 *       inner->regs[0] = fd
 *       inner->regs[1] = struct linux_dirent64 __user *
 *       inner->regs[2] = count
 *   返回值写到外层 regs->regs[0]。
 *
 *   原码把外层 regs->regs[1] 当 dirent 缓冲区 → 那是垃圾值，
 *   copy_from_user 全失败，目录过滤从来没生效过。
 */
/*
 * ★★★ 2026-12-27 重构：getdents 从 kprobe 改成 kretprobe ★★★
 *
 *   为什么：原来是 kprobe(pre/post) + per-CPU 变量 rt_pcpu_inner 存内层
 *   pt_regs 指针。**per-CPU 变量在 pre 和 post 之间会串台**：
 *     - 线程 A 在 CPU0 的 pre 存了 inner_A，之后被迁移到 CPU1 做 post
 *       -> CPU1 的 flag 是别人的，漏处理
 *     - 线程 B 在 CPU0 的 pre 把 rt_pcpu_inner 覆盖成 inner_B
 *       -> 线程 A 的 post 在 CPU0 执行时拿 inner_B 的 ubuf 去 copy_to_user
 *       -> 把 16KB 写到别人的地址 -> **游戏堆损坏**
 *       -> libc: "Invalid 0x... passed to free: value not allocated"
 *
 *   kretprobe 的 ri->data 是**每次调用独立**的（内核从 per-instance 池里分），
 *   所以 entry 存进去的东西，return 时读回来一定是同一次调用的。
 */
struct rt_dents_data {
	struct pt_regs *inner;   /* __arm64_sys_getdents64 的内层 pt_regs* */
	int hit;                 /* 1 = 这次调用是目标进程的，要处理 */
};

static int rt_ent_getdents(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_dents_data *d = (struct rt_dents_data *)ri->data;

	d->hit = 0;
	d->inner = NULL;

	if (!g_hide_on)
		return 0;
	if (!rt_is_target() && !rt_is_appuid())
		return 0;
	__sync_fetch_and_add(&g_pcnt[6], 1);

	/* x0 = 内层 pt_regs*（syscall wrapper 的约定） */
	d->inner = (struct pt_regs *)regs->regs[0];
	d->hit = 1;
	return 0;
}

static int rt_ret_getdents(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_dents_data *d = (struct rt_dents_data *)ri->data;
	long ret = (long)regs->regs[0];
	struct pt_regs *inner;
	struct rt_dirent64 __user *ubuf;
	struct rt_dirent64 *cur, *prev;
	/*
	 * ★ 2026-12-25 修：per-CPU 16KB 太大，insmod 时报
	 *   "Could not allocate 16656 bytes percpu data" → 加载失败（Out of memory）。
	 *   改成全局静态缓冲 + spinlock。kprobe 上下文已关抢占，spin_lock 安全。
	 */
	u8 *tmp;
	long off = 0;
	bool modified = false;

	if (!d->hit || !g_hide_on)
		return 0;

	spin_lock(&rt_dents_lock);
	tmp = rt_dents_buf;

	if (ret <= 0 || ret > (long)sizeof(rt_dents_buf)) {
		spin_unlock(&rt_dents_lock);
		return 0;
	}

	/* ★ 内层 pt_regs 从 ri->data 拿（每次调用独立，不会串台） */
	inner = d->inner;
	if (!inner) {
		spin_unlock(&rt_dents_lock);
		return 0;
	}
	/* ★ 2026-12-27 加：inner 必须是内核指针，防脏值 */
	if ((unsigned long)inner < 0xffff000000000000UL) {
		spin_unlock(&rt_dents_lock);
		return 0;
	}

	ubuf = (struct rt_dirent64 __user *)inner->regs[1];
	if (!ubuf) {
		spin_unlock(&rt_dents_lock);
		return 0;
	}

	if (copy_from_user(tmp, ubuf, ret)) {
		spin_unlock(&rt_dents_lock);
		return 0;
	}

	cur = (struct rt_dirent64 *)tmp;
	prev = NULL;

	while (off < ret) {
		u16 reclen = cur->d_reclen;

		if (reclen == 0 || off + reclen > ret)
			break;

		if (rt_name_hidden(cur->d_name)) {
			/*
			 * ★ 2026-12-27 修（两次游戏闪退后加的）：
			 *   合并时**必须同时把 prev 的 d_off 改成 cur 的 d_off**。
			 *   原来只改 d_reclen，d_off 还指向被并掉那一项的结尾
			 *   -> 用户态 telldir/seekdir 会 seek 到记录中间
			 *   -> 读到垃圾 dirent -> 最终 libc 报
			 *      "Invalid 0x... passed to free: value not allocated" -> abort。
			 */
			if (prev) {
				prev->d_reclen += reclen;
				prev->d_off = cur->d_off;
				modified = true;
			} else {
				if (reclen > (u16)offsetof(struct rt_dirent64, d_name)) {
					cur->d_name[0] = 0;
					modified = true;
				}
			}
		} else {
			prev = cur;
		}

		off += reclen;
		cur = (struct rt_dirent64 *)(tmp + off);
	}

	/*
	 * ★ 2026-12-27 修：没改过就**不要回写**。
	 *   原来每次 getdents64 都 copy_to_user 16KB（哪怕一个名字都没匹配），
	 *   游戏读目录时被拖得巨卡（探针计数 80 万次）。
	 */
	if (!modified) {
		spin_unlock(&rt_dents_lock);
		return 0;
	}

	/* ★ 2026-12-24 修：copy_to_user 带 warn_unused_result，不判返回值 -Werror 报错 */
	if (copy_to_user(ubuf, tmp, ret)) {
		spin_unlock(&rt_dents_lock);
		return 0;
	}

	spin_unlock(&rt_dents_lock);
	return 0;
}

/* ============================================================================
 *  ★★★ 2026-12-25 重大修正：kprobe post_handler 改 regs[0] 在 arm64 上无效 ★★★
 * ============================================================================
 *
 *  实测：kprobe 注册 7/7、开关开了，但模拟火影进程去 stat("/proc/modules")
 *  仍然看得见——隐藏完全没生效。
 *
 *  原因（arm64 架构特性）：
 *    kprobe 的流程是：断点 → pre_handler → 单步执行原指令 → post_handler。
 *    而单步执行前，kprobe 会把原寄存器值从 kprobe 自己的 saved regs 里
 *    恢复回去；post_handler 里改 regs->regs[0]，会被后面的恢复流程覆盖。
 *    x86 上这个技巧有效，arm64 上不行。
 *
 *  正确做法：**kretprobe**（返回探针）
 *    kretprobe 在函数真正返回时、回到调用者之前执行 handler，
 *    此时 regs->regs[0] 就是返回值，直接改它就能改变返回值，
 *    不会再被覆盖。
 *
 *  所以：路径类拦截全部改成 kretprobe，handler 返回时改 x0。
 *  而 getdents 要改的是**缓冲区内容**（不是返回值），
 *  继续用 kprobe + post_handler（那个改动是真的生效的，因为改的是内存）。
 * ============================================================================ */

/*
 * kretprobe 通用 handler：命中就改返回值为 -ENOENT
 *   kretprobe 的 handler 签名：int (*handler)(struct kretprobe_instance *, struct pt_regs *)
 *   这里的 regs 就是被探测函数刚返回时的寄存器，regs->regs[0] = 返回值
 */
/*
 * kretprobe 的实例私有数据（跨 CPU 安全）
 * ★ 2026-12-25 修：定义必须提到 rt_kret_hidden 之前，否则 incomplete type。
 */
struct rt_kret_data { int hit; };

/*
 * kretprobe 的 handler（函数返回瞬间）
 *   此时 regs->regs[0] 就是返回值，改它真的生效。
 */
static int rt_kret_hidden(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_kret_data *d = (struct rt_kret_data *)ri->data;

	/*
	 * ★ 2026-12-28 改：不再要求 rt_is_target()。
	 *   entry handler 已经按「特殊路径→所有 app uid / 其它词→目标进程」
	 *   决定好 d->hit，这里只看 d->hit 就行（d 是每次调用独立的）。
	 */
	if (!g_hide_on)
		return 0;

	if (d && d->hit)
		regs->regs[0] = (unsigned long)-ENOENT;

	return 0;
}

/* ---------- kretprobe 表（路径类拦截，返回时改 x0 才真正生效） ---------- */

/*
 * 每个 kretprobe 一个专用 entry handler：
 *   入口时取参数、判定是否命中，结果写进 ri->data（跨 CPU 安全）
 *   返回时 rt_kret_hidden 读 ri->data，命中就把 x0 改成 -ENOENT
 */
static int rt_ent_filp_open(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_kret_data *d = (struct rt_kret_data *)ri->data;
	char *buf;
	d->hit = 0;
	if (!g_hide_on)
		return 0;
	/*
	 * ★ 2026-12-28 改：特殊路径（/proc/modules 等）对所有 app uid 生效，
	 *   消除「只有 KiHan 读不到」的侧信道。
	 */
	if (!rt_is_target() && !rt_is_appuid())
		return 0;
	__sync_fetch_and_add(&g_pcnt[0], 1);
	buf = RT_BUF();
	if (rt_path_arg(regs->regs[1], buf, 256) == 0) {
		if (rt_path_should_hide(buf))
			d->hit = 1;
	}
	return 0;
}

#if RT_HIDE_LEVEL >= 2
static int rt_ent_path(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_kret_data *d = (struct rt_kret_data *)ri->data;
	char *buf;
	d->hit = 0;
	if (!g_hide_on)
		return 0;
	if (!rt_is_target() && !rt_is_appuid())
		return 0;
	__sync_fetch_and_add(&g_pcnt[1], 1);
	buf = RT_BUF();
	if (rt_path_arg(regs->regs[1], buf, 256) == 0) {
		if (rt_path_should_hide(buf))
			d->hit = 1;
	}
	return 0;
}
#endif

#if RT_HIDE_LEVEL >= 2
static int rt_ent_readlink(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_kret_data *d = (struct rt_kret_data *)ri->data;
	char *buf;
	d->hit = 0;
	if (!g_hide_on)
		return 0;
	if (!rt_is_target() && !rt_is_appuid())
		return 0;
	__sync_fetch_and_add(&g_pcnt[2], 1);
	buf = RT_BUF();
	if (rt_name_from_dentry(regs->regs[0], buf, 256) == 0) {
		if (rt_name_hidden(buf) || rt_path_should_hide(buf))
			d->hit = 1;
	}
	return 0;
}
#endif

#if RT_HIDE_LEVEL >= 2
static int rt_ent_execve(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_kret_data *d = (struct rt_kret_data *)ri->data;
	char *buf;
	d->hit = 0;
	if (!g_hide_on)
		return 0;
	if (!rt_is_target() && !rt_is_appuid())
		return 0;
	__sync_fetch_and_add(&g_pcnt[3], 1);
	buf = RT_BUF();
	if (rt_path_arg(regs->regs[1], buf, 256) == 0) {
		if (rt_path_should_hide(buf))
			d->hit = 1;
	}
	return 0;
}
#endif

/*
 * ★ 2026-12-25 加：filename_lookup 是 stat / access / open / readlink / execve
 *   的公共入口（vfs_statx、do_faccessat 内部都调它）。
 *   签名：int filename_lookup(int dfd, struct filename *name, unsigned flags,
 *                             struct path *path, struct path *root)
 *   x1 = struct filename*  → 内核指针，kprobe 上下文里能直接读
 *   （vfs_statx / do_faccessat 的 x1 是用户态 char*，在 kprobe 里
 *    strncpy_from_user 会缺页失败，所以之前 stat/access 拦不住）
 */
/*
 * ★ 2026-12-25 加：user_path_at_empty —— access() 的真正入口
 *
 *   实测（反汇编 __arm64_sys_faccessat 确认）：
 *     6.1 arm64 的 faccessat 不走 do_faccessat，
 *     而是 __arm64_sys_faccessat → user_path_at_empty → strncpy_from_user → 自己 lookup。
 *
 *   签名：int user_path_at_empty(int dfd, const char __user *name,
 *                                unsigned flags, struct path *path, int *empty)
 *     x1 = const char __user *name   ← 用户指针
 *
 *   在 kprobe 上下文里 strncpy_from_user 会缺页（和 vfs_statx 一个毛病），
 *   所以用 copy_from_user_nofault（已导出，kprobe-safe）来读。
 *   x1 读不到就跳过（不影响正常流程）。
 */
#if RT_HIDE_LEVEL >= 2
static int rt_ent_upath(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_kret_data *d = (struct rt_kret_data *)ri->data;
	char *buf;

	d->hit = 0;
	if (!g_hide_on)
		return 0;
	if (!rt_is_target() && !rt_is_appuid())
		return 0;
	__sync_fetch_and_add(&g_pcnt[7], 1);

	buf = RT_BUF();
	if (copy_from_user_nofault(buf, (const void __user *)regs->regs[1], 255)) {
		return 0;
	}
	buf[255] = 0;

	if (rt_path_should_hide(buf))
		d->hit = 1;

	return 0;
}
#endif

static int rt_ent_flookup(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_kret_data *d = (struct rt_kret_data *)ri->data;
	char *buf;
	d->hit = 0;
	if (!g_hide_on)
		return 0;
	if (!rt_is_target() && !rt_is_appuid())
		return 0;
	__sync_fetch_and_add(&g_pcnt[5], 1);

	buf = RT_BUF();
	if (rt_name_from_filename(regs->regs[1], buf, 256) == 0) {
		if (rt_path_should_hide(buf))
			d->hit = 1;
	}
	return 0;
}

#if RT_HIDE_LEVEL >= 2
static int rt_ent_statfs(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rt_kret_data *d = (struct rt_kret_data *)ri->data;
	char *buf;
	struct pt_regs *in;
	d->hit = 0;
	if (!g_hide_on)
		return 0;
	if (!rt_is_target() && !rt_is_appuid())
		return 0;
	__sync_fetch_and_add(&g_pcnt[4], 1);
	buf = RT_BUF();
	in = (struct pt_regs *)regs->regs[0];
	if (in && rt_safe_path((const char __user *)in->regs[0], buf, 256) == 0) {
		if (strcmp(buf, "/") == 0 ||
		    strstr(buf, "/data/adb") ||
		    strstr(buf, "magisk") ||
		    rt_path_should_hide(buf))
			d->hit = 1;
	}
	return 0;
}
#endif

/* kretprobe 实例 */
static struct kretprobe g_kr_filp_open = {
	.kp.symbol_name = "do_filp_open",
	.entry_handler  = rt_ent_filp_open,
	.handler        = rt_kret_hidden,
	.data_size      = sizeof(struct rt_kret_data),
	.maxactive      = 64,
};

#if RT_HIDE_LEVEL >= 2
static struct kretprobe g_kr_faccessat = {
	.kp.symbol_name = "do_faccessat",
	.entry_handler  = rt_ent_path,
	.handler        = rt_kret_hidden,
	.data_size      = sizeof(struct rt_kret_data),
	.maxactive      = 64,
};
#endif

#if RT_HIDE_LEVEL >= 2
static struct kretprobe g_kr_statx = {
	.kp.symbol_name = "vfs_statx",
	.entry_handler  = rt_ent_path,
	.handler        = rt_kret_hidden,
	.data_size      = sizeof(struct rt_kret_data),
	.maxactive      = 64,
};
#endif

#if RT_HIDE_LEVEL >= 2
static struct kretprobe g_kr_readlink = {
	.kp.symbol_name = "vfs_readlink",
	.entry_handler  = rt_ent_readlink,
	.handler        = rt_kret_hidden,
	.data_size      = sizeof(struct rt_kret_data),
	.maxactive      = 64,
};
#endif

#if RT_HIDE_LEVEL >= 2
static struct kretprobe g_kr_execve = {
	.kp.symbol_name = "do_execveat_common",
	.entry_handler  = rt_ent_execve,
	.handler        = rt_kret_hidden,
	.data_size      = sizeof(struct rt_kret_data),
	.maxactive      = 64,
};
#endif

#if RT_HIDE_LEVEL >= 2
static struct kretprobe g_kr_statfs = {
	.kp.symbol_name = "__arm64_sys_statfs",
	.entry_handler  = rt_ent_statfs,
	.handler        = rt_kret_hidden,
	.data_size      = sizeof(struct rt_kret_data),
	.maxactive      = 64,
};
#endif

static struct kretprobe g_kr_flookup = {
	.kp.symbol_name = "filename_lookup",
	.entry_handler  = rt_ent_flookup,
	.handler        = rt_kret_hidden,
	.data_size      = sizeof(struct rt_kret_data),
	.maxactive      = 64,
};

#if RT_HIDE_LEVEL >= 2
static struct kretprobe g_kr_upath = {
	.kp.symbol_name = "user_path_at_empty",
	.entry_handler  = rt_ent_upath,
	.handler        = rt_kret_hidden,
	.data_size      = sizeof(struct rt_kret_data),
	.maxactive      = 64,
};
#endif

/*
 * ★ 2026-12-27 裁探针：9 → 6
 *
 * 删掉 3 个（都在同一个调用链上重复触发）：
 *   do_faccessat   —— 实测计数只有 3，6.1 的 faccessat 不走它（走 user_path_at_empty）
 *   vfs_statx      —— stat 的上层包装，内部就是调 user_path_at_empty
 *   user_path_at_empty —— 内部调 filename_lookup，由 filename_lookup 统一接
 *
 * 保留：
 *   do_filp_open        → open()
 *   filename_lookup     → stat / access / 所有路径查找的公共层（内核指针，最稳）
 *   vfs_readlink        → readlink()
 *   do_execveat_common  → execve()
 *   __arm64_sys_statfs  → statfs()
 *   __arm64_sys_getdents64 → 目录列举
 */
static struct kretprobe *g_kr_list[] = {
	&g_kr_filp_open,
	&g_kr_flookup,          /* filename_lookup：stat/access 公共层，精简档必留 */
#if RT_HIDE_LEVEL >= 2
	&g_kr_readlink,
	&g_kr_execve,
	&g_kr_statfs,
#endif
};

#define RT_KR_NUM  (int)(sizeof(g_kr_list) / sizeof(g_kr_list[0]))

/* getdents 也用 kretprobe（2026-12-27 重构：per-CPU 状态会串台 -> 堆损坏） */
static struct kretprobe g_kr_getdents = {
	.kp.symbol_name = "__arm64_sys_getdents64",
	.entry_handler  = rt_ent_getdents,
	.handler        = rt_ret_getdents,
	.data_size      = sizeof(struct rt_dents_data),
	.maxactive      = 64,
};

static int g_kr_ok;
static int g_kr_reg[RT_KR_NUM + 1];
static int g_kp_ok;

static int rt_hide_install(void)
{
	int i, n = 0;

	for (i = 0; i < RT_KR_NUM; i++) {
		g_kr_reg[i] = 0;
		if (register_kretprobe(g_kr_list[i]) == 0) {
			g_kr_reg[i] = 1;
			n++;
		}
	}

	g_kr_reg[RT_KR_NUM] = 0;
	if (register_kretprobe(&g_kr_getdents) == 0) {
		g_kr_reg[RT_KR_NUM] = 1;
		n++;
	}

	g_kr_ok = n;
	g_kp_ok = n;
	return n;
}

static void rt_hide_remove(void)
{
	int i;

	for (i = 0; i < RT_KR_NUM; i++) {
		if (g_kr_reg[i]) {
			unregister_kretprobe(g_kr_list[i]);
			g_kr_reg[i] = 0;
		}
	}
	if (g_kr_reg[RT_KR_NUM]) {
		unregister_kretprobe(&g_kr_getdents);
		g_kr_reg[RT_KR_NUM] = 0;
	}
	g_kr_ok = 0;
	g_kp_ok = 0;
}

/* 0x810 隐身总开关：addr=1 开 / addr=0 关 */
static long rt_hide_proc_toggle(unsigned long on)
{
	g_hide_on = (on != 0);
	return 0;
}

/*
 * 0x811 隐身状态查询
 *   返回值 = (g_kp_ok & 0xff) | (g_hide_on ? 0x100 : 0)
 */
/* ============================================================================
 * 0x813 词表热更新
 *   r.addr = 用户态缓冲区指针（文本）
 *   r.len  = 字节数（最多 4096）
 *
 * 格式（一行一条，'#' 开头注释）：
 *     comm:KiHan
 *     word:/data/adb
 *     name:rthide
 *
 * 灌入前先清空热表；解析失败的行走静态表兜底。
 * ============================================================================ */
/* 词表解析用的静态缓冲（BSS，不用 kmalloc；只用一次，ioctl 上下文串行） */
static char rt_wl_buf[4096];

static long rt_hide_words(struct rt_req *r)
{
	char *buf = rt_wl_buf;
	int n, i, pos, len;
	int cn = 0, wn = 0, nn = 0;

	if (!r->addr || r->len == 0 || r->len > sizeof(rt_wl_buf) - 1)
		return -EINVAL;

	n = (int)r->len;
	if (copy_from_user(buf, (void __user *)r->addr, n))
		return -EFAULT;
	buf[n] = 0;

	/* 先清空热表 */
	for (i = 0; i < RT_WL_MAX; i++) {
		g_comm_hot[i][0] = 0;
		g_word_hot[i][0] = 0;
		g_name_hot[i][0] = 0;
	}
	g_comm_n = g_word_n = g_name_n = 0;

	/* 按行解析 */
	pos = 0;
	while (pos < n) {
		int start = pos;
		int eol;
		char *line;

		while (pos < n && buf[pos] != '\n')
			pos++;
		eol = pos;
		if (pos < n) pos++;

		line = buf + start;
		buf[eol] = 0;

		/* 去前导空格 */
		while (*line == ' ' || *line == '\t')
			line++;
		if (*line == 0 || *line == '#')
			continue;

		len = (int)strnlen(line, RT_WL_LEN - 1);
		if (len <= 0)
			continue;

		/*
		 * 注意：内核符号白名单里没有 strncmp / memcmp，
		 * 这里用「memcpy 5 字节 + strcmp」代替（memcpy 和 strcmp 都在白名单里）。
		 */
		{
			char tag[8];
			memcpy(tag, line, 5);
			tag[5] = 0;

			if (strcmp(tag, "comm:") == 0) {
				if (cn < RT_WL_MAX) {
					memcpy(g_comm_hot[cn], line + 5, RT_WL_LEN - 1);
					g_comm_hot[cn][RT_WL_LEN - 1] = 0;
					cn++;
				}
			} else if (strcmp(tag, "word:") == 0) {
				if (wn < RT_WL_MAX) {
					memcpy(g_word_hot[wn], line + 5, RT_WL_LEN - 1);
					g_word_hot[wn][RT_WL_LEN - 1] = 0;
					wn++;
				}
			} else if (strcmp(tag, "name:") == 0) {
				if (nn < RT_WL_MAX) {
					memcpy(g_name_hot[nn], line + 5, RT_WL_LEN - 1);
					g_name_hot[nn][RT_WL_LEN - 1] = 0;
					nn++;
				}
			}
		}
	}

	g_comm_n = cn;
	g_word_n = wn;
	g_name_n = nn;

	return (long)((cn << 16) | (wn << 8) | nn);
}

/*
 * 0x812 探针计数查询：把 g_pcnt[16] 拷到用户缓冲区
 *   r.out = 用户缓冲区（128 字节）
 */
static long rt_hide_cnt(struct rt_req *r)
{
	if (!r->out || r->len < sizeof(g_pcnt))
		return -EINVAL;
	if (copy_to_user((void __user *)r->out, g_pcnt, sizeof(g_pcnt)))
		return -EFAULT;
	return 0;
}

static long rt_hide_stat(void)
{
	return (long)((g_kp_ok & 0xff) | (g_hide_on ? 0x100 : 0));
}

#endif /* RT_WITH_HIDE */
/* 模块卸载时执行：严格按加载的反顺序拆，一步都不能少 */
static void __exit rt_exit(void)
{
#if RT_WITH_HWBP
	rt_bp_clear();      /* 不卸掉 perf_event 会一直持有 task 引用 */
#endif

	/* 没有 class/device 要拆了，只剩 cdev 和 chrdev 区 */

#if RT_WITH_HIDE
	rt_hide_remove();   /* 先拆 kprobe，否则卸模块时断点悬空 */
#endif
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
