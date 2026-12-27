#!/bin/sh
#SPDX-FileCopyrightText: 2026 Yo-yo-ooo
#SPDX-License-Identifier: MIT
# ============================================================================
# 构建 SSFL/gui 下的无 libc 静态 ELF（ET_EXEC，无 PT_INTERP，无 NEEDED）。
#
# 用法（在 WSL Ubuntu-24.04 下执行）：
#   sh SSFL/gui/build.sh            仅构建原 skygui 演示程序 linux_gui_demo（默认，
#                                   命令行与产物路径保持与历史版本一致，不回归）
#   sh SSFL/gui/build.sh demo       同上，显式指定演示程序
#   sh SSFL/gui/build.sh protocols  构建 X11 / Wayland 协议栈四个静态 ELF
#   sh SSFL/gui/build.sh all        两者都构建
#
# 协议栈产物（源文件由并行线落地；主源文件缺失时跳过，不打断构建）：
#   SSFL/gui/x11/x11_server       服务端（监听 /tmp/.X11-unix/X0，经 335 建窗）
#   SSFL/gui/x11/x11_demo          X11 客户端演示
#   SSFL/gui/wayland/wayland_server 服务端（监听 /tmp/wayland-0，经 335 建窗）
#   SSFL/gui/wayland/wayland_demo  Wayland 客户端演示
# ============================================================================
set -e

export LC_ALL=C

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

CC=${CC:-gcc}
CFLAGS="-std=c11 -nostdlib -static -no-pie -ffreestanding \
  -fno-stack-protector -fno-stack-check -fno-builtin -fno-pic -mno-red-zone \
  -Wall -Wextra -O2"
INCLUDES="-I$HERE -I$ROOT/lib/include"

MODE=${1:-demo}

# ----------------------------------------------------------------------------
# ELF 产物体检：头类型、动态段 / NEEDED、PT_INTERP、未定义符号、体积。
# ----------------------------------------------------------------------------
verify_elf() {
    bin="$1"
    echo "== ELF header =="
    readelf -h "$bin" | grep -E 'Class|Type|Machine|Entry point'
    echo "== dynamic section / NEEDED (expect none) =="
    if readelf -d "$bin" >/dev/null 2>&1; then
        readelf -d "$bin"
    else
        echo "(no dynamic section)"
    fi
    echo "== interpreter (expect none) =="
    readelf -l "$bin" | grep -i interp || echo "(no PT_INTERP)"
    echo "== undefined symbols (expect only null) =="
    readelf -sW "$bin" | grep ' UND ' || echo "(no UND symbols)"
    echo "== size =="
    ls -l "$bin"
}

# ----------------------------------------------------------------------------
# 原 skygui 演示程序（保持既有编译命令与产物路径不变）。
# ----------------------------------------------------------------------------
build_demo() {
    BIN="$HERE/linux_gui_demo"
    echo "CC $BIN"
    # shellcheck disable=SC2086
    $CC $CFLAGS $INCLUDES -o "$BIN" "$HERE/linux_gui_demo.c" "$HERE/skygui_client.c"
    verify_elf "$BIN"
}

# ----------------------------------------------------------------------------
# 单个协议栈 ELF：$1 = 相对 $HERE 的源文件路径，$2 = 相对 $HERE 的产物路径。
# 主源文件缺失时跳过（并行线尚未交付），不计为失败。
# ----------------------------------------------------------------------------
build_proto() {
    rel_src="$1"
    rel_out="$2"
    src="$HERE/$rel_src"
    out="$HERE/$rel_out"

    if [ ! -f "$src" ]; then
        echo "SKIP $rel_out: 源文件 $rel_src 尚未落地（交付后重跑本脚本即可构建）"
        return 0
    fi

    mkdir -p "$(dirname "$out")"
    echo "CC $out"
    # shellcheck disable=SC2086
    $CC $CFLAGS $INCLUDES -o "$out" "$src" "$HERE/skygui_client.c"
    verify_elf "$out"
}

build_protocols() {
    build_proto "x11/x11_server.c"            "x11/x11_server"
    build_proto "x11/x11_demo.c"              "x11/x11_demo"
    build_proto "wayland/wayland_server.c"    "wayland/wayland_server"
    build_proto "wayland/wayland_demo.c"      "wayland/wayland_demo"
}

case "$MODE" in
    demo)
        build_demo
        ;;
    protocols)
        build_protocols
        ;;
    all)
        build_demo
        build_protocols
        ;;
    *)
        echo "build.sh: 未知模式: $MODE（demo | protocols | all）" >&2
        exit 1
        ;;
esac
