// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL Linux 兼容模块内部声明：仅给模块自身与生成的分发表使用。 */
#ifndef _SSFL_INTERNAL_H_
#define _SSFL_INTERNAL_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 模块内唯一的 Linux 号分发入口。direct 导出与 511 网关都汇聚到这里。 */
uint64_t ssfl_dispatch(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                       uint64_t a3, uint64_t a4, uint64_t a5, void *frame);

/* 511 网关的处理函数，直接读 syscall 帧里的 rbx 作为 Linux 号。 */
uint64_t ssfl_gateway(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                      uint64_t a4, uint64_t a5, void *frame);

/* eco=1 分发入口：按 proc_t::eco 路由时直接读 syscall 帧里的 rax。 */
uint64_t ssfl_eco_dispatch(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                           uint64_t a4, uint64_t a5, void *frame);

/* 已直接注册为动态槽的 Linux 号（不含 200、210..214 与 511）。 */
extern const uint16_t g_ssfl_direct_nrs[];
extern const uint32_t g_ssfl_direct_count;

#ifdef __cplusplus
}
#endif

#endif