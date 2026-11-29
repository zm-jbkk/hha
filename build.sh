#!/bin/bash
# 自研驱动 my_rt_v4 的云端编译脚本
# 版本：v5（symvers 硬编码在脚本里，不依赖上传文件）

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
ld.lld-17 --version

echo "=============================================="
echo "  [2/8] 拉取 AOSP android14-6.1 源码"
echo "=============================================="
git clone --depth 1 -b android14-6.1 https://android.googlesource.com/kernel/common kernel-common || exit 1
du -sh kernel-common
head -5 kernel-common/Makefile

cd kernel-common || exit 1

echo "=============================================="
echo "  [3/8] 生成 defconfig"
echo "=============================================="
make ARCH=arm64 LLVM=1 gki_defconfig || exit 1
ls -l .config

echo "=============================================="
echo "  [4/8] modules_prepare（生成真 bounds.h）"
echo "=============================================="
make ARCH=arm64 LLVM=1 modules_prepare 2>&1 | tail -20
if [ ! -f include/generated/bounds.h ]; then
  echo "!!! bounds.h 没生成 !!!"
  exit 1
fi

echo "=============================================="
echo "  [5/8] 检查 bounds.h 是否有真内容"
echo "=============================================="
wc -l include/generated/bounds.h
grep -c "define" include/generated/bounds.h || echo "0 defines"
head -20 include/generated/bounds.h
echo "--- 关键常量 ---"
grep -hE "SPINLOCK_SIZE|NR_PAGEFLAGS|LRU_GEN_WIDTH" include/generated/*.h || echo "MISSING"

echo "=============================================="
echo "  [6/8] 写入 Module.symvers（44 条 CRC 硬编码，不读上传文件）"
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

tr ' ' '\t' < /tmp/sym.raw > Module.symvers
LINES=$(wc -l < Module.symvers)
echo "写入行数 = $LINES （必须是 44）"
head -3 Module.symvers
echo "--- 第一行原始字节（^I 必须是 tab）---"
head -1 Module.symvers | od -c | head -3
if [ "$LINES" -ne 44 ]; then
  echo "!!! 行数不是 44，symvers 有问题 !!!"
  exit 1
fi

echo "=============================================="
echo "  [7/8] 编译模块（真 modpost）"
echo "=============================================="
if ! make ARCH=arm64 LLVM=1 M="$GITHUB_WORKSPACE" modules 2>&1 | tee "$GITHUB_WORKSPACE/build.log"; then
  echo ""
  echo "############## 编译失败，关键错误摘录 ##############"
  grep -nE "FATAL|fatal|error|Error|undefined|missing|No rule" "$GITHUB_WORKSPACE/build.log" | tail -40 || true
  echo "############## 以上是错误摘录 ##############"
  exit 1
fi
echo "--- 产物 ---"
ls -l "$GITHUB_WORKSPACE"

echo "=============================================="
echo "  [8/8] 指纹体检"
echo "=============================================="
cd "$GITHUB_WORKSPACE" || exit 1
shopt -s nullglob
kos=(*.ko)
if [ ${#kos[@]} -eq 0 ]; then
  echo "!!! 没有生成 .ko !!!"
  echo "######## build.log 尾部 ########"
  tail -60 build.log 2>/dev/null || true
  exit 1
fi
for f in "${kos[@]}"; do
  echo "=============== $f ==============="
  ls -l "$f"
  file "$f"
  echo "--- modinfo ---"
  modinfo "$f" || true
  echo "--- 关键节 ---"
  readelf -SW "$f" | grep -E "BTF|__versions|build-id|modinfo|plt|ftrace_trampoline" || echo "NONE"
  echo "--- __versions 前几条 ---"
  readelf -x __versions "$f" 2>/dev/null | head -6 || echo "NO_versions"
  echo "--- 未解析符号 ---"
  readelf -sW "$f" | awk '$7=="UND" && $8!="" {print $8}' | sort -u | head -40
done

echo "=============================================="
echo "  全部完成"
echo "=============================================="
