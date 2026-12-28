#!/bin/bash
# 自研驱动 my_rt_v4 云端编译脚本 v12
# 关键改动：不再往 kernel-common 写 Module.symvers（避免和 -o 输出同名冲突）

set -u
set -o pipefail

export ARCH=arm64
export PATH=/usr/lib/llvm-17/bin:$PATH

echo "=============================================="
echo "  [1/7] 安装编译依赖"
echo "=============================================="
sudo apt-get update
sudo apt-get install -y build-essential flex bison libssl-dev bc zip xz-utils \
                        git curl python3 wget libelf-dev dwarves
ls -l /usr/include/libelf.h || echo "!!! libelf.h 缺失 !!!"
wget -q https://apt.llvm.org/llvm.sh
chmod +x llvm.sh
sudo ./llvm.sh 17
clang-17 --version

echo "=============================================="
echo "  [2/7] 拉取 AOSP android14-6.1 源码"
echo "=============================================="
git clone --depth 1 -b android14-6.1 https://android.googlesource.com/kernel/common kernel-common || exit 1
cd kernel-common || exit 1

echo "=============================================="
echo "  [3/7] defconfig"
echo "=============================================="
make ARCH=arm64 LLVM=1 gki_defconfig || exit 1

echo "=============================================="
echo "  [4/7] modules_prepare"
echo "=============================================="
if ! make ARCH=arm64 LLVM=1 modules_prepare 2>&1 | tee /tmp/prep.log | tail -10; then
  tail -40 /tmp/prep.log || true
  exit 1
fi
echo "modules_prepare 成功"
echo "--- bounds.h 关键常量 ---"
for k in NR_PAGEFLAGS SPINLOCK_SIZE LRU_GEN_WIDTH; do
  grep -q "#define $k" include/generated/bounds.h && echo "OK $k" || { echo "MISS $k"; exit 1; }
done

echo "=============================================="
echo "  [5/7] 生成 rt_extra.symvers（只放这一个）"
echo "=============================================="
cat > /tmp/sym.raw <<'SYMEND'
0x41ed3709 get_random_bytes vmlinux EXPORT_SYMBOL
0xc2c193d2 __stack_chk_fail vmlinux EXPORT_SYMBOL
0x1348649e alt_cb_patch_nops vmlinux EXPORT_SYMBOL
0x4b0a3f52 gic_nonsecure_priorities vmlinux EXPORT_SYMBOL
0x2be0c009 __arch_copy_from_user vmlinux EXPORT_SYMBOL
0x8d522714 __rcu_read_lock vmlinux EXPORT_SYMBOL
0xaf95aaf5 find_vpid vmlinux EXPORT_SYMBOL
0x564f2dac pid_task vmlinux EXPORT_SYMBOL
0x2469810f __rcu_read_unlock vmlinux EXPORT_SYMBOL
0x41436ea5 get_task_mm vmlinux EXPORT_SYMBOL
0xa8f1e1ea find_vma vmlinux EXPORT_SYMBOL
0x4aef61ee d_path vmlinux EXPORT_SYMBOL
0x9f984513 strrchr vmlinux EXPORT_SYMBOL
0xe2d5255a strcmp vmlinux EXPORT_SYMBOL
0x97394d0c mmput vmlinux EXPORT_SYMBOL
0x9a85eebb __arch_copy_to_user vmlinux EXPORT_SYMBOL
0xdcb764ad memset vmlinux EXPORT_SYMBOL
0x79e4c52b cpu_hwcaps vmlinux EXPORT_SYMBOL
0xc2569e41 device_destroy vmlinux EXPORT_SYMBOL
0xd5fc0938 class_destroy vmlinux EXPORT_SYMBOL
0xe3ec2f2b alloc_chrdev_region vmlinux EXPORT_SYMBOL
0x7d3657fd cdev_init vmlinux EXPORT_SYMBOL
0xf27a67e1 cdev_add vmlinux EXPORT_SYMBOL
0x6091b333 unregister_chrdev_region vmlinux EXPORT_SYMBOL
0x13f8371b __class_create vmlinux EXPORT_SYMBOL
0x61ee3bf2 cdev_del vmlinux EXPORT_SYMBOL
0x6bc6324b device_create vmlinux EXPORT_SYMBOL
0xe1537255 __list_del_entry_valid vmlinux EXPORT_SYMBOL
0xd56b3592 kobject_del vmlinux EXPORT_SYMBOL
0xa1aafdfe find_get_pid vmlinux EXPORT_SYMBOL
0xecd5f222 get_pid_task vmlinux EXPORT_SYMBOL
0x354db4c3 put_pid vmlinux EXPORT_SYMBOL
0x9688de8b memstart_addr vmlinux EXPORT_SYMBOL
0xa3521253 mem_section vmlinux EXPORT_SYMBOL
0x6da467cb pfn_is_map_memory vmlinux EXPORT_SYMBOL
0xaf56600a arm64_use_ng_mappings vmlinux EXPORT_SYMBOL
0x40863ba1 ioremap_prot vmlinux EXPORT_SYMBOL
0x88db9f48 __check_object_size vmlinux EXPORT_SYMBOL
0xedc03953 iounmap vmlinux EXPORT_SYMBOL
0x94961283 vunmap vmlinux EXPORT_SYMBOL
0xad3f829d vmap vmlinux EXPORT_SYMBOL
0x950c847f __put_task_struct vmlinux EXPORT_SYMBOL
0x0296695f refcount_warn_saturate vmlinux EXPORT_SYMBOL
0xea759d7f module_layout vmlinux EXPORT_SYMBOL
0x7247ec80 register_user_hw_breakpoint vmlinux EXPORT_SYMBOL_GPL
0xc9de24bc unregister_hw_breakpoint vmlinux EXPORT_SYMBOL_GPL
0x0472cf3b register_kprobe vmlinux EXPORT_SYMBOL_GPL
0xeb78b1ed unregister_kprobe vmlinux EXPORT_SYMBOL_GPL
0x79345cb9 register_kretprobe vmlinux EXPORT_SYMBOL_GPL
0xce598ef2 unregister_kretprobe vmlinux EXPORT_SYMBOL_GPL
0x3355da1c down_read vmlinux EXPORT_SYMBOL
0x6b50e951 up_read vmlinux EXPORT_SYMBOL
0x4829a47e memcpy vmlinux EXPORT_SYMBOL
0x68f31cbd __list_add_valid vmlinux EXPORT_SYMBOL
0x56ac7b18 __mmap_lock_do_trace_start_locking vmlinux EXPORT_SYMBOL
0x5319be0e __mmap_lock_do_trace_acquire_returned vmlinux EXPORT_SYMBOL
0xb996c292 __mmap_lock_do_trace_released vmlinux EXPORT_SYMBOL
0xbd628752 __tracepoint_mmap_lock_start_locking vmlinux EXPORT_SYMBOL
0xbe118c52 __tracepoint_mmap_lock_acquire_returned vmlinux EXPORT_SYMBOL
0x5efdd68b __tracepoint_mmap_lock_released vmlinux EXPORT_SYMBOL
0x34db050b _raw_spin_lock_irqsave vmlinux EXPORT_SYMBOL
0xd35cce70 _raw_spin_unlock_irqrestore vmlinux EXPORT_SYMBOL
0xcbd4898c fortify_panic vmlinux EXPORT_SYMBOL
0xf70e4a4d preempt_schedule_notrace vmlinux EXPORT_SYMBOL_GPL
0x0229f72d strncpy_from_user vmlinux EXPORT_SYMBOL
0xa916b694 strnlen vmlinux EXPORT_SYMBOL
0x1e6d26a8 strstr vmlinux EXPORT_SYMBOL
0x4531ab62 copy_from_kernel_nofault vmlinux EXPORT_SYMBOL_GPL
0xfab26d29 copy_from_user_nofault vmlinux EXPORT_SYMBOL_GPL
SYMEND

awk 'NF>=4{ printf "%s\t%s\t%s\t%s\t\n", $1, $2, $3, $4 }' /tmp/sym.raw > "$GITHUB_WORKSPACE/rt_extra.symvers"
SYMF="$GITHUB_WORKSPACE/rt_extra.symvers"
echo "行数 = $(wc -l < "$SYMF")"
# 6.1 的 read_dump 要求每行 5 个字段：
#   CRC \t 符号名 \t 模块名 \t 导出类型 \t 命名空间
# 第 5 个（命名空间）可以为空，但结尾那个 TAB 必须存在，
# 否则 strchr(export,'\t') == NULL -> fatal: parse error in symbol dump file
BAD=$(awk -F'\t' 'NF!=5' "$SYMF" | wc -l)
echo "坏行数(应=0) = $BAD"
if [ "$BAD" -gt 0 ]; then
  echo "--- 坏行长这样（字段数不对）---"
  awk -F'\t' 'NF!=5 {print NR": 字段数="NF": "$0}' "$SYMF" | head -5
  exit 1
fi
echo "--- 前 3 行 od -c ---"
head -3 "$SYMF" | od -c
echo "--- 第一行 CRC 字段长度检查 ---"
awk 'NR<=3 {print NR": CRC=" $1 " 符号=" $2 " 长度=" length($1)}' "$SYMF"

echo "=============================================="
echo "  [6/7] 编译模块"
echo "=============================================="
# ★ 2026-12-27：RT_HIDE 环境变量透传给 make（0=零探针轻量版，1=探针版）
RT_HIDE_ARG="RT_HIDE=${RT_HIDE:-1}"
RT_HIDE_LEVEL_ARG="RT_HIDE_LEVEL=${RT_HIDE_LEVEL:-2}"
echo ">>> 探针开关: $RT_HIDE_ARG  (1=探针版, 0=零探针轻量版)"
if ! make ARCH=arm64 LLVM=1 \
     M="$GITHUB_WORKSPACE" \
     KBUILD_EXTRA_SYMBOLS="$SYMF" \
     "$RT_HIDE_ARG" \
     "$RT_HIDE_LEVEL_ARG" \
     modules 2>&1 | tee "$GITHUB_WORKSPACE/build.log"; then
  echo ""
  echo "@@@@@@@@@@@@@@ 编译失败诊断 @@@@@@@@@@@@@@"
  echo "--- modpost 命令行 ---"
  make ARCH=arm64 LLVM=1 M="$GITHUB_WORKSPACE" KBUILD_EXTRA_SYMBOLS="$SYMF" modules -n 2>&1 | grep -o "modpost.*" | head -3 || true
  echo "--- 错误摘录 ---"
  grep -nE "FATAL|fatal|parse error|undefined" "$GITHUB_WORKSPACE/build.log" | tail -10 || true
  echo "@@@@@@@@@@@@@@ 结束 @@@@@@@@@@@@@@"
  exit 1
fi
ls -l "$GITHUB_WORKSPACE"

echo "=============================================="
echo "  [7/7] 指纹体检"
echo "=============================================="
cd "$GITHUB_WORKSPACE" || exit 1
shopt -s nullglob
kos=(*.ko)
if [ ${#kos[@]} -eq 0 ]; then
  echo "!!! 没有 .ko !!!"
  tail -40 build.log 2>/dev/null || true
  exit 1
fi
for f in "${kos[@]}"; do
  echo "=============== $f ==============="
  ls -l "$f"
  file "$f"
  modinfo "$f" || true
  readelf -SW "$f" | grep -E "BTF|__versions|build-id|modinfo|plt|ftrace_trampoline" || echo "NONE"
  readelf -x __versions "$f" 2>/dev/null | head -6 || echo "NO_versions"
  echo "--- 未解析符号 ---"
  readelf -sW "$f" | awk '$7=="UND" && $8!="" {print $8}' | sort -u | head -40
done

echo "=============================================="
echo "  全部完成"
echo "=============================================="
