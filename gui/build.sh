#!/bin/sh
#SPDX-FileCopyrightText: 2026 Yo-yo-ooo
#SPDX-License-Identifier: MIT
# ============================================================================
# 一键构建 skygui Linux 演示程序（无 libc 静态 ELF）。
# 在 WSL Ubuntu-24.04 下执行：  sh SSFL/gui/build.sh
# 产物：SSFL/gui/linux_gui_demo（ET_EXEC，无 PT_INTERP，无 NEEDED，无重定位）。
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
BIN="$HERE/linux_gui_demo"

echo "CC $BIN"
# shellcheck disable=SC2086
$CC $CFLAGS $INCLUDES -o "$BIN" "$HERE/linux_gui_demo.c" "$HERE/skygui_client.c"

echo "== ELF header =="
readelf -h "$BIN" | grep -E 'Class|Type|Machine|Entry point'
echo "== dynamic section / NEEDED (expect none) =="
if readelf -d "$BIN" >/dev/null 2>&1; then
    readelf -d "$BIN"
else
    echo "(no dynamic section)"
fi
echo "== interpreter (expect none) =="
readelf -l "$BIN" | grep -i interp || echo "(no PT_INTERP)"
echo "== undefined symbols (expect only null) =="
readelf -sW "$BIN" | grep ' UND ' || echo "(no UND symbols)"
echo "== size =="
ls -l "$BIN"
