#SPDX-FileCopyrightText: 2026 Yo-yo-ooo
#SPDX-License-Identifier: MIT
# ============================================================================
# skygui Linux 客户端演示程序构建（无 libc 静态 ELF，供 SSFL sys_load 加载）。
# 口径与 SSFL/tests/gcc_hello.c、ssfl_probe.c 一致：
#   -nostdlib -static -no-pie -ffreestanding，入口 _start，raw syscall 直调。
# ============================================================================

CC ?= gcc

# 从本文件位置向上两级到仓库根目录，再取 lib/include（ABI 头只 include 不改）。
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)

CFLAGS := -std=c11 -nostdlib -static -no-pie -ffreestanding \
          -fno-stack-protector -fno-stack-check -fno-builtin \
          -fno-pic -mno-red-zone -Wall -Wextra -O2
INCLUDES := -I$(dir $(lastword $(MAKEFILE_LIST))) -I$(ROOT)/lib/include

BIN := linux_gui_demo
SRCS := linux_gui_demo.c skygui_client.c
HDRS := skygui_client.h

.PHONY: all clean check

all: $(BIN)

$(BIN): $(SRCS) $(HDRS)
	@echo "CC $@"
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(SRCS)

check: $(BIN)
	@echo "== ELF header =="
	@LC_ALL=C readelf -h $(BIN) | grep -E 'Class|Type|Machine|Entry point'
	@echo "== dynamic section / NEEDED (expect none) =="
	@if LC_ALL=C readelf -d $(BIN) >/dev/null 2>&1; then LC_ALL=C readelf -d $(BIN); else echo "(no dynamic section)"; fi
	@echo "== interpreter (expect none) =="
	@LC_ALL=C readelf -l $(BIN) | grep -i interp || echo "(no PT_INTERP)"
	@echo "== undefined symbols (expect only null) =="
	@LC_ALL=C readelf -sW $(BIN) | grep ' UND ' || echo "(no UND symbols)"

clean:
	rm -f $(BIN)
