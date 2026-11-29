#!/bin/bash
# 自研驱动 my_rt_v4 云端编译脚本 v8
# 目的：2 分钟内抓出 modpost 到底在读哪个文件

set -u
set -o pipefail

export ARCH=arm64
export PATH=/usr/lib/llvm-17/bin:$PATH

echo "=============================================="
echo "  [1/8] 安装编译依赖"
echo "=============================================="
sudo apt-get update
sudo apt-get install -y build-essential flex bison libssl-dev bc zip xz-utils git curl python3 wget
wget -q https://apt.llvm.org/llvm.sh
chmod +x llvm.sh
sudo ./llvm.sh 17
clang-17 --version

echo "=============================================="
echo "  [2/8] 拉取 AOSP android14-6.1 源码"
echo "=============================================="
git clone --depth 1 -b android14-6.1 https://android.googlesource.com/kernel/common kernel-common || exit 1
du -sh kernel-common

cd kernel-common || exit 1

echo "=============================================="
echo "  [3/8] defconfig"
echo "=============================================="
make ARCH=arm64 LLVM=1 gki_defconfig || exit 1

echo "=============================================="
echo "  [4/8] modules_prepare"
echo "=============================================="
make ARCH=arm64 LLVM=1 modules_prepare 2>&1 | tail -10

echo "=============================================="
echo "  [5/8] 检查 bounds.h"
echo "=============================================="
grep -c "define" include/generated/bounds.h || echo "0 defines"

echo "=============================================="
echo "  [6/8] 写入 symvers"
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
SYMEND

awk '{ printf "%s\t%s\t%s\t%s\n", $1, $2, $3, $4 }' /tmp/sym.raw > "$GITHUB_WORKSPACE/rt_extra.symvers"
cp "$GITHUB_WORKSPACE/rt_extra.symvers" Module.symvers

echo "行数 = $(wc -l < Module.symvers)  (必须 44)"
echo "--- 第一行 od -c ---"
head -1 Module.symvers | od -c | head -2
echo "--- 第一行 cat -A ---"
head -1 Module.symvers | cat -A

echo "=============================================="
echo "  [7/8] 编译模块"
echo "=============================================="
if ! make ARCH=arm64 LLVM=1 \
     M="$GITHUB_WORKSPACE" \
     KBUILD_EXTRA_SYMBOLS="$GITHUB_WORKSPACE/rt_extra.symvers" \
     modules 2>&1 | tee "$GITHUB_WORKSPACE/build.log"; then
  echo ""
  echo "@@@@@@@@@@@@@@ 完整诊断包（一锤定音）@@@@@@@@@@@@@@"
  echo "--- 1) modpost 命令行（make -n 干跑抓）---"
  make ARCH=arm64 LLVM=1 M="$GITHUB_WORKSPACE" KBUILD_EXTRA_SYMBOLS="$GITHUB_WORKSPACE/rt_extra.symvers" modules -n 2>&1 | grep -i "modpost" | head -5 || true
  echo "--- 2) 模块目录 symvers 首行 ---"
  head -1 "$GITHUB_WORKSPACE/rt_extra.symvers" | od -c | head -2 || true
  echo "--- 3) 内核树 symvers 首行 ---"
  head -1 Module.symvers | od -c | head -2 || true
  echo "--- 4) 文件清单 ---"
  ls -l "$GITHUB_WORKSPACE"/*.symvers 2>&1 || true
  ls -l Module.symvers 2>&1 || true
  echo "--- 5) vmlinux 存在吗 ---"
  ls -l vmlinux 2>&1 || true
  echo "--- 6) build.log 里所有 modpost 行 ---"
  grep -n "modpost" "$GITHUB_WORKSPACE/build.log" | grep -vi "Makefile" | head -8 || true
  echo "@@@@@@@@@@@@@@ 诊断包结束 @@@@@@@@@@@@@@"
  exit 1
fi
ls -l "$GITHUB_WORKSPACE"

echo "=============================================="
echo "  [8/8] 指纹体检"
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
done

echo "=============================================="
echo "  全部完成"
echo "=============================================="
