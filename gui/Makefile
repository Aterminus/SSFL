#SPDX-FileCopyrightText: 2026 Yo-yo-ooo
#SPDX-License-Identifier: MIT
# ============================================================================
# SSFL/gui 下无 libc 静态 ELF 构建（供 SSFL sys_load 加载）。
# 口径与 SSFL/tests/gcc_hello.c、ssfl_probe.c 一致：
#   -nostdlib -static -no-pie -ffreestanding，入口 _start，raw syscall 直调。
#
# 既有目标 linux_gui_demo 保持不变；本轮新增 X11 / Wayland 协议栈四个静态 ELF：
#   x11/x11_server、x11/x11_demo、wayland/wayland_server、wayland/wayland_demo。
# 协议源文件由并行线落地；主源文件缺失时该目标不纳入 all，make 不报缺规则。
# ============================================================================

CC ?= gcc

# 从本文件位置向上两级到仓库根目录，再取 lib/include（ABI 头只 include 不改）。
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)

CFLAGS := -std=c11 -nostdlib -static -no-pie -ffreestanding \
          -fno-stack-protector -fno-stack-check -fno-builtin \
          -fno-pic -mno-red-zone -Wall -Wextra -O2
INCLUDES := -I$(dir $(lastword $(MAKEFILE_LIST))) -I$(ROOT)/lib/include

# ---- 原 skygui 演示程序（既有目标与产物不变） -----------------------------
BIN := linux_gui_demo
SRCS := linux_gui_demo.c skygui_client.c
HDRS := skygui_client.h

# ---- X11 / Wayland 协议栈四个静态 ELF --------------------------------------
PROTO_BINS := x11/x11_server x11/x11_demo wayland/wayland_server wayland/wayland_demo

PROTO_SRCS_x11/x11_server            := x11/x11_server.c skygui_client.c
PROTO_SRCS_x11/x11_demo              := x11/x11_demo.c   skygui_client.c
PROTO_SRCS_wayland/wayland_server     := wayland/wayland_server.c skygui_client.c
PROTO_SRCS_wayland/wayland_demo      := wayland/wayland_demo.c   skygui_client.c

# 仅当主源文件存在时才把该 ELF 纳入构建（并行线未交付时静默跳过）。
PROTO_PRESENT := $(foreach b,$(PROTO_BINS),$(if $(wildcard $(firstword $(PROTO_SRCS_$(b)))),$(b)))

.PHONY: all clean check

all: $(BIN) $(PROTO_PRESENT)

$(BIN): $(SRCS) $(HDRS)
	@echo "CC $@"
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(SRCS)

define proto_rule
$(1): $$(PROTO_SRCS_$(1))
	@mkdir -p $$(dir $$@)
	@echo "CC $$@"
	$$(CC) $$(CFLAGS) $$(INCLUDES) -o $$@ $$(PROTO_SRCS_$(1))
endef
$(foreach b,$(PROTO_PRESENT),$(eval $(call proto_rule,$(b))))

# 体检：ELF 头、动态段 / NEEDED、PT_INTERP、未定义符号。
check: $(BIN) $(PROTO_PRESENT)
	@for b in $(BIN) $(PROTO_PRESENT); do \
		echo "== $$b =="; \
		echo "== ELF header =="; \
		LC_ALL=C readelf -h $$b | grep -E 'Class|Type|Machine|Entry point'; \
		echo "== dynamic section / NEEDED (expect none) =="; \
		if LC_ALL=C readelf -d $$b >/dev/null 2>&1; then LC_ALL=C readelf -d $$b; else echo "(no dynamic section)"; fi; \
		echo "== interpreter (expect none) =="; \
		LC_ALL=C readelf -l $$b | grep -i interp || echo "(no PT_INTERP)"; \
		echo "== undefined symbols (expect only null) =="; \
		LC_ALL=C readelf -sW $$b | grep ' UND ' || echo "(no UND symbols)"; \
	done

clean:
	rm -f $(BIN) $(PROTO_BINS)
