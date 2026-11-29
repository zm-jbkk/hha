#!/bin/bash
# 自研驱动 my_rt_v4 的云端编译脚本
# 由 .github/workflows/kbuild.yml 调用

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
head -30 include/generated/bounds.h
echo "--- 关键常量 ---"
grep -hE "SPINLOCK_SIZE|NR_PAGEFLAGS|LRU_GEN_WIDTH" include/generated/*.h || echo "MISSING"

echo "=============================================="
echo "  [6/8] 规范化并装入 Module.symvers"
echo "=============================================="
echo "--- 原始文件字节（^I=tab  ^M=CR  \$=行尾）---"
cat -A "$GITHUB_WORKSPACE/extra.symvers" | head -4
echo "--- 规范化（去 CR + 统一 tab）---"
tr -d '\r' < "$GITHUB_WORKSPACE/extra.symvers" | awk 'NF>=4 { printf "%s\t%s\t%s\t%s\n", $1, $2, $3, $4 }' > Module.symvers
LINES=$(wc -l < Module.symvers)
echo "规范化后行数 = $LINES"
head -3 Module.symvers
cat -A Module.symvers | head -3
if [ "$LINES" -lt 30 ]; then
  echo "!!! 规范化后行数太少，symvers 格式有问题 !!!"
  exit 1
fi

echo "=============================================="
echo "  [7/8] 编译模块（真 modpost）"
echo "=============================================="
if ! make ARCH=arm64 LLVM=1 M="$GITHUB_WORKSPACE" modules 2>&1 | tee "$GITHUB_WORKSPACE/build.log"; then
  echo ""
  echo "############## 编译失败，关键错误摘录 ##############"
  grep -nE "FATAL|fatal|error|Error|undefined|missing|No rule|WARNING" "$GITHUB_WORKSPACE/build.log" | tail -40 || true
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
