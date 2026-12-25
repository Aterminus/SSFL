// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL Linux 兼容模块内部声明：模块主文件与 eco 表文件共用。 */
#ifndef _SSFL_INTERNAL_H_
#define _SSFL_INTERNAL_H_

#include <stdint.h>
#include <kmod/kmod_abi.h>

#ifdef __cplusplus
extern "C" {
#endif

/* eco=1 整行表：下标是 Linux 调用号，表项是该号的处理入口。 */
extern kmod_syscall_fn g_ssfl_eco_table[KMOD_ECO_SYSCALL_MAX];
extern const uint32_t g_ssfl_eco_count;

#ifdef __cplusplus
}
#endif

#endif
