# SPDX-FileCopyrightText: 2026 Yo-yo-ooo
# SPDX-License-Identifier: MIT
# SSFL 纯模块 Linux 系统调用兼容层构建。
# 默认从主仓库根目录被调用，也可在 SSFL 目录单独 `make`。

SS_BUILD_DIR ?= $(abspath ..)
KERNEL_DIR := $(SS_BUILD_DIR)/kernel
BUILD_ARCH ?= x86_64

KARCH ?= $(BUILD_ARCH)
KCXX ?= g++
KLD ?= ld

MOD_OBJDIR := obj
MOD_OUTDIR := $(KERNEL_DIR)/bin-$(KARCH)/modules
MOD_OUT := $(MOD_OUTDIR)/ssfl_linux.ko
MOD_SRCS := module/ssfl_core.cpp module/ssfl_vfs.cpp module/ssfl_fileops.cpp \
            module/ssfl_mem.cpp module/ssfl_proc.cpp module/ssfl_signal.cpp \
            module/ssfl_ipc.cpp module/ssfl_socket.cpp module/ssfl_fs_extra.cpp \
            module/ssfl_misc.cpp module/ssfl_entries.cpp \
            module/ssfl_syscall_table.cpp module/ssfl_gui.cpp \
            module/ssfl_ext_io.cpp module/ssfl_ext_proc.cpp \
            module/ssfl_ext_ipc.cpp module/ssfl_ext_sec.cpp \
            module/ssfl_ext_ctrl.cpp module/ssfl_ext_async.cpp
MOD_OBJS := $(patsubst module/%.cpp,$(MOD_OBJDIR)/%.cxx.o,$(MOD_SRCS))

# 与 kernel/Makefile 的 KMOD_CXXFLAGS 保持一致：
# 加载器只接受 ET_REL、-fno-pic/-fno-pie -mcmodel=large 与有限重定位集合。
MOD_CXXFLAGS := -std=gnu++17 -O2 -g \
    -fno-pic -fno-pie -mcmodel=large \
    -mno-red-zone -mno-sse -mno-sse2 -mno-80387 -mno-mmx \
    -fno-stack-protector -fno-stack-check -fno-lto \
    -fno-exceptions -fno-rtti -ffreestanding -nostdinc \
    -Wno-narrowing \
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers \
    -I$(SS_BUILD_DIR)/kernel/include \
    -I$(SS_BUILD_DIR)/kernel/src \
    -I$(SS_BUILD_DIR)/lib/include \
    -I$(SS_BUILD_DIR)/ablib \
    -isystem $(SS_BUILD_DIR)/ablib/freestndchdrs/$(KARCH)/include \
    -Iinclude -Imodule
MOD_LDFLAGS := -m elf_x86_64 -r
HOSTCC ?= gcc
AUDIT_BIN := $(MOD_OBJDIR)/ssfl_audit

.PHONY: all clean check audit
all: $(MOD_OUT)

$(MOD_OBJDIR)/%.cxx.o: module/%.cpp module/ssfl_internal.h include/ssfl_linux.h
	@mkdir -p $(dir $@)
	@echo KMOD-CXX $<
	@$(KCXX) $(MOD_CXXFLAGS) -c $< -o $@

$(MOD_OUT): $(MOD_OBJS)
	@mkdir -p $(dir $@)
	@echo KMOD-LD $@
	@$(KLD) $(MOD_LDFLAGS) -o $@ $(MOD_OBJS)

$(AUDIT_BIN): tools/ssfl_audit.c
	@mkdir -p $(dir $@)
	@echo HOSTCC $<
	@$(HOSTCC) -std=c11 -O2 -Wall -Wextra -o $@ $<

check: $(MOD_OUT) $(AUDIT_BIN)
	@echo "== SSFL kmod reloc check =="
	@bad=$$(readelf -rW "$(MOD_OUT)" | grep -oE 'R_X86_64_[A-Z0-9_]+' | \
	    grep -vE '^R_X86_64_(64|PC32|PLT32|32|32S)$$' | sort -u); \
	if [ -n "$$bad" ]; then echo "[FAIL] $(MOD_OUT): $$bad"; exit 1; fi; \
	echo "[OK] $(MOD_OUT)"
	@$(AUDIT_BIN) manifest/ssfl_syscalls.tsv include/ssfl_linux.h \
	    module/ssfl_entries.cpp module/ssfl_syscall_table.cpp

audit: $(AUDIT_BIN)
	@$(AUDIT_BIN) manifest/ssfl_syscalls.tsv include/ssfl_linux.h \
	    module/ssfl_entries.cpp module/ssfl_syscall_table.cpp

clean:
	rm -rf $(MOD_OBJDIR) $(MOD_OUT)