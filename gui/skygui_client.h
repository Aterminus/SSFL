//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * skygui_client.h —— SkylineSystem "Linux GUI on desktop" 客户端 SDK (ABI v1)
 * ----------------------------------------------------------------------------
 * 纯 C、无 libc 依赖：所有与内核的交互都走 raw x86_64 `syscall` 指令，
 * 调用 Linux 行号 335（SKYGUI_SYSCALL_NR）。像素格式 ARGB8888，小端
 * 0xAARRGGBB，pitch = width * 4。
 *
 * 本头只 include ABI 头 `graphic/skygui_abi.h`，不修改其字段布局。
 * ==========================================================================*/
#ifndef SKYGUI_CLIENT_H
#define SKYGUI_CLIENT_H

#include <stdint.h>
#include <stddef.h>
#include <graphic/skygui_abi.h>

/* -------------------------------------------------------------------------- */
/* 窗口对象：SDK 侧持有窗口信息与脏带跟踪状态。                                 */
/* -------------------------------------------------------------------------- */
typedef struct {
    skygui_win_info_t info;   /* SSFL 填回的表面 VA / 尺寸 / pitch / win_id  */
    uint32_t dirty_y0;        /* 累计脏带上沿（含）                          */
    uint32_t dirty_y1;        /* 累计脏带下沿（不含）                        */
    int      dirty_full;      /* 1 = 整窗脏（提交时 y0==y1==0）              */
    int      open;            /* 1 = 已创建，尚未 destroy                     */
} skygui_win_t;

/* -------------------------------------------------------------------------- */
/* 生命周期                                                                    */
/* -------------------------------------------------------------------------- */
/* 创建窗口并映射内容表面。成功返回 0，失败返回负 errno。
 * title 可为 0（NUL 结尾，长度 < SKYGUI_MAX_TITLE）。 */
long skygui_open(skygui_win_t *win, uint32_t w, uint32_t h, const char *title);
/* 提交当前累计脏带，随后清零脏带。若整窗重绘则按整窗提交。 */
void skygui_commit(skygui_win_t *win);
/* 非阻塞轮询事件：有事件写回 ev 并返回 1，无事件返回 0，失败返回负 errno。 */
long skygui_poll(skygui_win_t *win, skygui_event_t *ev);
/* 销毁窗口（对端映射由 SSFL 回收）。 */
void skygui_close(skygui_win_t *win);

/* -------------------------------------------------------------------------- */
/* 颜色工具                                                                   */
/* -------------------------------------------------------------------------- */
static inline uint32_t skygui_rgb(uint32_t r, uint32_t g, uint32_t b)
{
    return 0xFF000000u | ((r & 0xFFu) << 16) | ((g & 0xFFu) << 8) | (b & 0xFFu);
}

/* -------------------------------------------------------------------------- */
/* 绘制原语（所有坐标均为内容区局部像素，越界部分自动裁剪）。                  */
/* 每次绘制自动把触及的行区间并入脏带。                                        */
/* -------------------------------------------------------------------------- */
void skygui_clear(skygui_win_t *win, uint32_t argb);
void skygui_fill_rect(skygui_win_t *win, int32_t x, int32_t y,
                      int32_t w, int32_t h, uint32_t argb);
void skygui_rect_outline(skygui_win_t *win, int32_t x, int32_t y,
                         int32_t w, int32_t h, int32_t th, uint32_t argb);
void skygui_hgrad(skygui_win_t *win, int32_t x, int32_t y,
                 int32_t w, int32_t h, uint32_t c0, uint32_t c1);
void skygui_vgrad(skygui_win_t *win, int32_t x, int32_t y,
                  int32_t w, int32_t h, uint32_t c0, uint32_t c1);
void skygui_round_fill(skygui_win_t *win, int32_t x, int32_t y,
                       int32_t w, int32_t h, int32_t r, uint32_t argb);
void skygui_line(skygui_win_t *win, int32_t x0, int32_t y0,
                 int32_t x1, int32_t y1, uint32_t argb);
/* 8x8 点阵 ASCII 文本；bg == 0 表示透明背景。scale 为像素倍率（>=1）。 */
void skygui_text(skygui_win_t *win, int32_t x, int32_t y,
                 const char *s, uint32_t fg, uint32_t bg, int scale);

/* 文本像素宽（按 5 点阵 + 1 间距），用于居中排版。 */
int skygui_text_width(const char *s, int scale);

/* -------------------------------------------------------------------------- */
/* 裸系统调用封装：syscall(335, op, a1..a5)。Linux x86_64 寄存器约定：
 * rax=调用号, rdi=a0(op), rsi=a1, rdx=a2, r10=a3, r8=a4, r9=a5。 */
static inline long skygui_ctl(uint64_t op, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5)
{
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8  __asm__("r8")  = a4;
    register uint64_t r9  __asm__("r9")  = a5;
    register uint64_t rax __asm__("rax") = SKYGUI_SYSCALL_NR;
    __asm__ volatile("syscall"
        : "+a"(rax)
        : "D"(op), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return (long)rax;
}

#endif /* SKYGUI_CLIENT_H */
