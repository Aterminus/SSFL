#!/bin/sh
# SPDX-FileCopyrightText: 2026 Yo-yo-ooo
# SPDX-License-Identifier: MIT
# ============================================================================
# SSFL/tests/run_probe_qemu.sh — eco=1 用户态探针的一键静态构建 + 可选注入 +
# 无头 QEMU 访客回归（WSL / Linux 原生，POSIX sh）。
#
# 链路（与 https://aterminus.github.io/docs/skylinesystem/ssfl-repo 「验证」一节对齐）：
#   1) 用宿主 gcc 把 tests/ssfl_probe.c 编成无 libc 静态 ELF（ET_EXEC、无
#      PT_INTERP、无 NEEDED），与 CI probe job 同一组编译/检查 flags；
#   2) 若存在已暂存的 ext4 测试盘：把探针替换为镜像内 /hw.elf（先备份、
#      e2rm 旧 hw.elf 再 e2cp 新探针，回读大小校验）；
#   3) 用预构建 ISO + 测试盘无头启动 QEMU，串口落到日志，等待探针打点；
#   4) 抓取 [ssfl] PROBE_SUMMARY / PROBE_FAILED / PROBE_PASS，并禁止
#      STALL WATCHDOG / PANIC / General protection / SYSTEM HALTED 等致命模式。
#
# 用法:
#   sh SSFL/tests/run_probe_qemu.sh [--root <主仓根>] [--disk <disk.img>]
#        [--iso <iso>] [--qemu <bin>] [--wait SEC] [--mem 2G] [--smp 4]
#        [--host-only] [--no-inject] [--keep-disk]
#
# 退出码: 0 = PASS; 1 = 探针断言/致命模式失败; 2 = 环境缺失 (QEMU/ISO/工具链);
#         3 = SKIP (缺测试盘等前置尚未就位，不白等 QEMU)。
#
# 阻塞说明（阶段一）: 本机当前没有当前版本的 ext4 测试盘 disk.img，仓库内也
# 不随附；新 ext4 镜像在主仓 CI 由 `truncate + mkfs.ext4` 生成，本地禁用
# mkfs.ext4 后无法自行生成。此时本脚本走到注入/启动前会以退出码 3 SKIP，
# 并打印缺少的前置。拿到已暂存 disk.img（完整宿主构建产物，或后续 CI 上传
# 的 artifact）后，同一条命令即可端到端跑通。本脚本自身不调用 mkfs.ext4。
# ============================================================================
set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SSFL_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
ROOT="${ROOT:-$(CDPATH= cd -- "$SSFL_DIR/.." && pwd)}"

DISK=""
ISO="$ROOT/SkylineSystem-x86_64.iso"
QEMU="${QEMU:-qemu-system-x86_64}"
WAIT=120
MEM=2G
SMP=4
HOST_ONLY=0
NO_INJECT=0
KEEP_DISK=0
PROBE_SRC="$SSFL_DIR/tests/ssfl_probe.c"
PROBE_BIN="${PROBE_BIN:-/tmp/ssfl_probe}"
SERIAL_LOG="${SERIAL_LOG:-/tmp/ssfl_probe_serial.log}"

while [ $# -gt 0 ]; do
    case "$1" in
        --root) ROOT="$2"; SSFL_DIR="$ROOT/SSFL"; PROBE_SRC="$SSFL_DIR/tests/ssfl_probe.c"; shift 2 ;;
        --disk) DISK="$2"; shift 2 ;;
        --iso) ISO="$2"; shift 2 ;;
        --qemu) QEMU="$2"; shift 2 ;;
        --wait) WAIT="$2"; shift 2 ;;
        --mem) MEM="$2"; shift 2 ;;
        --smp) SMP="$2"; shift 2 ;;
        --host-only) HOST_ONLY=1; shift ;;
        --no-inject) NO_INJECT=1; shift ;;
        --keep-disk) KEEP_DISK=1; shift ;;
        -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
        *) echo "run-probe-qemu: 未知参数: $1" >&2; exit 2 ;;
    esac
done

have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
# 1) 静态编译 + ELF 检查（宿主侧，等价 CI probe job）
# ---------------------------------------------------------------------------
echo "run-probe-qemu: root=$ROOT"
if ! have gcc; then
    echo "run-probe-qemu: 缺少 gcc（宿主工具链）" >&2; exit 2
fi
if [ ! -f "$PROBE_SRC" ]; then
    echo "run-probe-qemu: 探针源码缺失: $PROBE_SRC" >&2; exit 2
fi

echo "run-probe-qemu: 编译探针 -> $PROBE_BIN"
gcc -nostdlib -static -no-pie -fno-stack-protector -fno-builtin -O2 \
    -I "$SSFL_DIR/include" -o "$PROBE_BIN" "$PROBE_SRC" || {
    echo "run-probe-qemu: 探针静态编译失败" >&2; exit 1
}

export LC_ALL=C
readelf -h "$PROBE_BIN" | grep -q 'Type:[[:space:]]*EXEC' || {
    echo "run-probe-qemu: 探针不是 ET_EXEC" >&2; exit 1
}
if readelf -l "$PROBE_BIN" | grep -q INTERP; then
    echo "run-probe-qemu: 静态探针含 PT_INTERP" >&2; exit 1
fi
if readelf -d "$PROBE_BIN" 2>/dev/null | grep -q NEEDED; then
    echo "run-probe-qemu: 静态探针含 NEEDED 动态依赖" >&2; exit 1
fi
echo "run-probe-qemu: 静态 ELF 检查 OK ($(stat -c '%s' "$PROBE_BIN" 2>/dev/null || echo '?')B)"

if [ "$HOST_ONLY" -eq 1 ]; then
    echo "run-probe-qemu: PASS (host-only，未启动 QEMU)"
    exit 0
fi

# ---------------------------------------------------------------------------
# 2) 定位测试盘。缺盘则 SKIP：不白等 QEMU。
# ---------------------------------------------------------------------------
if [ -z "$DISK" ]; then
    for c in "$ROOT/disk.img" "$ROOT/build/disk.img"; do
        [ -f "$c" ] && DISK="$c" && break
    done
fi
if [ -z "$DISK" ] || [ ! -f "$DISK" ]; then
    echo "run-probe-qemu: SKIP 缺当前版本 ext4 测试盘 disk.img（--disk 指定，或先做完整宿主构建暂存 programs）。" >&2
    echo "run-probe-qemu: 当前环境无法在禁用 mkfs.ext4 的前提下自行生成新 ext4 镜像。" >&2
    exit 3
fi
if [ ! -f "$ISO" ]; then
    echo "run-probe-qemu: ISO 缺失: $ISO（先构建主仓 iso 目标）" >&2; exit 2
fi
if ! have "$QEMU"; then
    echo "run-probe-qemu: QEMU 缺失: $QEMU" >&2; exit 2
fi

# ---------------------------------------------------------------------------
# 3) 注入探针为 /hw.elf（可 --no-inject 跳过，跑盘内现有 hw.elf）。
#    e2tools 只读写已有 ext4 镜像，不做格式化；缺工具则 SKIP。
# ---------------------------------------------------------------------------
if [ "$NO_INJECT" -eq 0 ]; then
    if ! have e2ls || ! have e2cp || ! have e2rm; then
        echo "run-probe-qemu: SKIP 缺少 e2tools（e2ls/e2cp/e2rm），无法注入探针到 $DISK" >&2
        exit 3
    fi
    BACKUP=""
    if [ "$KEEP_DISK" -eq 0 ]; then
        BACKUP="${DISK%.img}.probe-backup.img"
        echo "run-probe-qemu: 备份测试盘 -> $BACKUP"
        cp -- "$DISK" "$BACKUP" || { echo "run-probe-qemu: 备份失败" >&2; exit 1; }
    fi
    echo "run-probe-qemu: 注入探针: /hw.elf"
    e2rm "$DISK:/hw.elf" 2>/dev/null || true
    e2cp "$PROBE_BIN" "$DISK:/hw.elf" || {
        echo "run-probe-qemu: e2cp 探针失败" >&2; [ -n "$BACKUP" ] && cp -- "$BACKUP" "$DISK"; exit 1
    }
    BACK="/tmp/_probe_readback.elf"
    rm -f "$BACK"
    e2cp "$DISK:/hw.elf" "$BACK" >/dev/null 2>&1 || {
        echo "run-probe-qemu: 回读 hw.elf 失败" >&2; [ -n "$BACKUP" ] && cp -- "$BACKUP" "$DISK"; exit 1
    }
    if [ "$(stat -c '%s' "$BACK" 2>/dev/null || echo 0)" != "$(stat -c '%s' "$PROBE_BIN")" ]; then
        echo "run-probe-qemu: 回读大小不符，放弃本次注入" >&2
        [ -n "$BACKUP" ] && cp -- "$BACKUP" "$DISK"
        rm -f "$BACK"; exit 1
    fi
    rm -f "$BACK"
    echo "run-probe-qemu: 注入并回读校验 OK"
else
    echo "run-probe-qemu: --no-inject，保留盘内现有 /hw.elf"
fi

# ---------------------------------------------------------------------------
# 4) 无头启动 QEMU，串口落日志，到期终止。
# ---------------------------------------------------------------------------
rm -f "$SERIAL_LOG"
echo "run-probe-qemu: qemu=$QEMU wait=${WAIT}s mem=$MEM smp=$SMP"
"$QEMU" -machine q35 -cpu max -m "$MEM" -smp "$SMP" \
    -cdrom "$ISO" \
    -drive "file=$DISK,if=none,id=d0,format=raw" -device ide-hd,drive=d0,bus=ide.0 \
    -snapshot -display none \
    -serial "file:$SERIAL_LOG" -net nic -net user -no-reboot >/dev/null 2>&1 &
QPID=$!

deadline=$(( $(date +%s) + WAIT ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    grep -aq 'PROBE_PASS\|PROBE_FAIL' "$SERIAL_LOG" 2>/dev/null && break
    kill -0 "$QPID" 2>/dev/null || break
    sleep 1
done
kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null

# ---------------------------------------------------------------------------
# 5) 串口断言。
# ---------------------------------------------------------------------------
if [ ! -f "$SERIAL_LOG" ]; then
    echo "run-probe-qemu: FAIL 未产生串口日志" >&2; exit 1
fi

fail=0
need() {
    if grep -aqE "$1" "$SERIAL_LOG"; then echo "run-probe-qemu: OK   $2"
    else echo "run-probe-qemu: FAIL 缺少: $2" >&2; fail=1; fi
}
forbid() {
    if grep -aqE "$1" "$SERIAL_LOG"; then
        echo "run-probe-qemu: FAIL 致命模式: $2" >&2
        grep -aE "$1" "$SERIAL_LOG" | head -3 >&2
        fail=1
    else echo "run-probe-qemu: OK   无 $2"; fi
}

need 'kernel\.ssfl\.linux ready'          'SSFL 模块就绪打点'
need 'boot load: [0-9]+ requested, [0-9]+ ready' '内核模块加载完成'
need 'PROBE_SUMMARY passed=[0-9]+'        '探针汇总打点'
need 'PROBE_PASS'                          '探针整体 PASS'
forbid 'STALL WATCHDOG'                     '看门狗卡死'
forbid 'PANIC'                              '内核 panic'
forbid 'General protection'                '通用保护错误'
forbid 'Unhandled Exception'               '未处理异常'
forbid 'SYSTEM HALTED'                     '系统停机'
forbid 'Segmentation fault'                '段错误'
forbid 'KMOD_SELFTEST FAIL'                'kmod 自检失败'

# 解析 passed / PROBE_FAILED 计数（仅备查，最终统计以实跑回填，不预先声明）。
summary=$(grep -a 'PROBE_SUMMARY passed=' "$SERIAL_LOG" | tail -1)
failed=$(grep -a 'PROBE_FAILED=' "$SERIAL_LOG" | tail -1)
echo "run-probe-qemu: 汇总: ${summary:-无} ${failed:-无}"

if [ "$fail" -ne 0 ]; then
    echo "run-probe-qemu: 串口日志 SSFL/探针相关行:" >&2
    grep -aE 'ssfl|SSFL|probe|PROBE|module|Module|reloc|eco' "$SERIAL_LOG" | tail -n 120 >&2 || true
    echo "run-probe-qemu: 串口日志 tail:" >&2
    tail -n 40 "$SERIAL_LOG" >&2 || true
    echo "run-probe-qemu: FAIL" >&2; exit 1
fi
echo "run-probe-qemu: PASS"
exit 0
