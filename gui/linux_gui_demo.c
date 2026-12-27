//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * linux_gui_demo.c —— skygui 客户端演示程序（无 libc 静态 ELF）。
 *
 * 560x360 窗口：渐变背景、标题栏、鼠标/滚轮/键盘状态面板、可点击按钮、
 * 随帧位移动画方块。非阻塞 poll 事件循环，nanosleep 10ms（失败退化为
 * clock_gettime 忙等）。收到 CLOSE 或 Esc 后 destroy 并 exit。
 *
 * 编译口径见同目录 Makefile / build.sh：-nostdlib -static -no-pie，
 * 入口 _start，raw syscall 直调，无动态依赖。
 * ==========================================================================*/
#include <stdint.h>
#include <stddef.h>
#include "skygui_client.h"

/* -------------------------------------------------------------------------- */
/* Linux 原生系统调用（无 libc）                                              */
/* -------------------------------------------------------------------------- */
#define LINUX_NR_write          1u
#define LINUX_NR_nanosleep      35u
#define LINUX_NR_clock_gettime  228u
#define LINUX_NR_exit           60u

struct lx_timespec { int64_t sec; int64_t nsec; };

static inline long lx_sys6(uint64_t nr, uint64_t a0, uint64_t a1,
                            uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8  __asm__("r8")  = a4;
    register uint64_t r9  __asm__("r9")  = a5;
    register uint64_t rax __asm__("rax") = nr;
    __asm__ volatile("syscall"
        : "+a"(rax)
        : "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return (long)rax;
}

static void log_write(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    (void)lx_sys6(LINUX_NR_write, 1u, (uint64_t)(uintptr_t)s,
                   (uint64_t)n, 0, 0, 0);
}

static void sleep_ms(uint32_t ms)
{
    struct lx_timespec req, rem;
    req.sec = (int64_t)(ms / 1000u);
    req.nsec = (int64_t)((ms % 1000u) * 1000000u);
    rem.sec = 0;
    rem.nsec = 0;
    long rc = lx_sys6(LINUX_NR_nanosleep, (uint64_t)(uintptr_t)&req,
                      (uint64_t)(uintptr_t)&rem, 0, 0, 0, 0);
    if (rc >= 0) return;
    /* nanosleep 不可用：clock_gettime 忙等兜底。 */
    struct lx_timespec t0, t1;
    (void)lx_sys6(LINUX_NR_clock_gettime, 1u, (uint64_t)(uintptr_t)&t0,
                  0, 0, 0, 0);
    int64_t target_ns = (int64_t)ms * 1000000;
    for (;;) {
        (void)lx_sys6(LINUX_NR_clock_gettime, 1u, (uint64_t)(uintptr_t)&t1,
                      0, 0, 0, 0);
        int64_t el = (t1.sec - t0.sec) * 1000000000ll + (t1.nsec - t0.nsec);
        if (el >= target_ns) break;
    }
}

/* -------------------------------------------------------------------------- */
/* 演示状态                                                                   */
/* -------------------------------------------------------------------------- */
#define DEMO_W 560
#define DEMO_H 360

#define BTN_X 160
#define BTN_Y 210
#define BTN_W 240
#define BTN_H 64

static const uint32_t k_orb_colors[4] = {
    0xFFE8604Cu, 0xFFE8B24Cu, 0xFF5FCB6Au, 0xFF4C9DE8u
};

typedef struct {
    int32_t  mx, my;
    uint32_t buttons;
    int32_t  wheel_val;
    uint32_t last_key;
    uint32_t last_ev;
    int      hover;
    int      pressed;
    uint32_t clicks;
    uint32_t frame;
} demo_state_t;

/* 小整数转十进制字符串（含符号），返回长度。 */
static int fmt_int(char *out, int32_t v)
{
    char tmp[16];
    int p = 0;
    if (v < 0) { out[p++] = '-'; v = -v; }
    if (v == 0) tmp[p++] = '0';
    while (v > 0) { tmp[p++] = (char)('0' + (v % 10)); v /= 10; }
    int q = 0;
    while (p > 0) out[q++] = tmp[--p];
    out[q] = '\0';
    return q;
}

static void panel(skygui_win_t *win, int32_t x, int32_t y, int32_t w, int32_t h)
{
    skygui_fill_rect(win, x, y, w, h, 0xFF1B2A3Du);
    skygui_rect_outline(win, x, y, w, h, 1, 0xFF3A5A7Au);
}

static int point_in(int32_t x, int32_t y, int32_t rx, int32_t ry,
                    int32_t rw, int32_t rh)
{
    return x >= rx && x < rx + rw && y >= ry && y < ry + rh;
}

static void render(skygui_win_t *win, const demo_state_t *st)
{
    char buf[48];

    /* 背景：垂直深蓝渐变 */
    skygui_vgrad(win, 0, 0, DEMO_W, DEMO_H, 0xFF10243Eu, 0xFF0A1626u);

    /* 标题栏 */
    skygui_vgrad(win, 0, 0, DEMO_W, 38, 0xFF1E3A5Fu, 0xFF16283Fu);
    skygui_text(win, 16, 12, "SkylineSystem Linux GUI Demo", 0xFFE8EEF5u, 0, 1);

    /* 左面板：鼠标状态 */
    panel(win, 16, 56, 240, 120);
    skygui_text(win, 28, 66, "MOUSE", 0xFF9FB4C8u, 0, 1);

    fmt_int(buf, st->mx);
    skygui_text(win, 28, 86, "X:", 0xFFE8EEF5u, 0, 1);
    skygui_text(win, 56, 86, buf, 0xFFE8EEF5u, 0, 1);
    fmt_int(buf, st->my);
    skygui_text(win, 130, 86, "Y:", 0xFFE8EEF5u, 0, 1);
    skygui_text(win, 158, 86, buf, 0xFFE8EEF5u, 0, 1);

    skygui_text(win, 28, 106, "BTN:", 0xFF9FB4C8u, 0, 1);
    skygui_text(win, 64, 106,
                (st->buttons & SKYGUI_BTN_LEFT)   ? "L" : "-", 0xFFE8EEF5u, 0, 1);
    skygui_text(win, 84, 106,
                (st->buttons & SKYGUI_BTN_MIDDLE) ? "M" : "-", 0xFFE8EEF5u, 0, 1);
    skygui_text(win, 104, 106,
                (st->buttons & SKYGUI_BTN_RIGHT)  ? "R" : "-", 0xFFE8EEF5u, 0, 1);

    const char *ev_name = "NONE";
    switch (st->last_ev) {
        case SKYGUI_EV_MOUSE_MOVE: ev_name = "MOVE";  break;
        case SKYGUI_EV_MOUSE_DOWN: ev_name = "DOWN";  break;
        case SKYGUI_EV_MOUSE_UP:   ev_name = "UP";    break;
        case SKYGUI_EV_WHEEL:      ev_name = "WHEEL"; break;
        case SKYGUI_EV_KEY_DOWN:   ev_name = "KEY";   break;
        case SKYGUI_EV_FOCUS_IN:   ev_name = "FOCIN"; break;
        case SKYGUI_EV_FOCUS_OUT:  ev_name = "FOCOUT";break;
        default: break;
    }
    skygui_text(win, 28, 126, "EVENT:", 0xFF9FB4C8u, 0, 1);
    skygui_text(win, 80, 126, ev_name, 0xFFE8EEF5u, 0, 1);

    /* 右面板：滚轮 / 键盘 */
    panel(win, 304, 56, 240, 120);
    skygui_text(win, 316, 66, "INPUT", 0xFF9FB4C8u, 0, 1);

    fmt_int(buf, st->wheel_val);
    skygui_text(win, 316, 86, "WHEEL:", 0xFFE8EEF5u, 0, 1);
    skygui_text(win, 372, 86, buf, 0xFFE8EEF5u, 0, 1);

    skygui_text(win, 316, 106, "KEY:", 0xFF9FB4C8u, 0, 1);
    if (st->last_key >= 0x20u && st->last_key < 0x7Fu) {
        buf[0] = (char)st->last_key;
        buf[1] = '\0';
        skygui_text(win, 352, 106, buf, 0xFFE8EEF5u, 0, 1);
    } else if (st->last_key != 0u) {
        /* 功能键：显示十进制编码 */
        fmt_int(buf, (int32_t)st->last_key);
        skygui_text(win, 352, 106, buf, 0xFFE8EEF5u, 0, 1);
    } else {
        skygui_text(win, 352, 106, "-", 0xFF5A7088u, 0, 1);
    }

    fmt_int(buf, (int32_t)st->clicks);
    skygui_text(win, 316, 126, "CLICKS:", 0xFF9FB4C8u, 0, 1);
    skygui_text(win, 372, 126, buf, 0xFFE8EEF5u, 0, 1);

    /* 按钮 */
    uint32_t btn_col = st->pressed ? 0xFF24567Eu
                     : st->hover    ? 0xFF3F8FCBu
                     :               0xFF2E6DA4u;
    skygui_round_fill(win, BTN_X, BTN_Y, BTN_W, BTN_H, 12, btn_col);
    skygui_rect_outline(win, BTN_X, BTN_Y, BTN_W, BTN_H, 2, 0xFF16324Au);
    const char *label = "CLICK ME";
    int lw = skygui_text_width(label, 1);
    skygui_text(win, BTN_X + (BTN_W - lw) / 2, BTN_Y + 18, label,
                0xFFE8EEF5u, 0, 1);
    fmt_int(buf, (int32_t)st->clicks);
    int cw = skygui_text_width(buf, 1);
    skygui_text(win, BTN_X + (BTN_W - cw) / 2, BTN_Y + 38, buf,
                0xFFCFE0EEu, 0, 1);

    /* 动画方块：水平往返 + 颜色随滚轮序号循环 */
    int32_t orb_x = 24 + (int32_t)((st->frame * 3u) % (DEMO_W - 48u));
    int32_t orb_y = 312 + (int32_t)((st->frame / 10u) % 2u) * 8;
    uint32_t ci = (uint32_t)((st->wheel_val % 4 + 4) % 4);
    skygui_round_fill(win, orb_x, orb_y, 20, 20, 6, k_orb_colors[ci]);

    /* 底部提示 */
    skygui_text(win, 16, 342, "Close window or press Esc to exit",
                0xFF7E93A8u, 0, 1);
}

static int handle_event(skygui_win_t *win, demo_state_t *st,
                        const skygui_event_t *ev)
{
    st->last_ev = ev->type;
    switch (ev->type) {
        case SKYGUI_EV_MOUSE_MOVE:
            st->mx = ev->x;
            st->my = ev->y;
            st->buttons = ev->buttons;
            st->hover = point_in(ev->x, ev->y, BTN_X, BTN_Y, BTN_W, BTN_H);
            break;
        case SKYGUI_EV_MOUSE_DOWN:
            st->mx = ev->x;
            st->my = ev->y;
            st->buttons = ev->buttons;
            st->hover = point_in(ev->x, ev->y, BTN_X, BTN_Y, BTN_W, BTN_H);
            if (st->hover && (ev->buttons & SKYGUI_BTN_LEFT)) {
                st->pressed = 1;
                st->clicks++;
            }
            break;
        case SKYGUI_EV_MOUSE_UP:
            st->mx = ev->x;
            st->my = ev->y;
            st->buttons = ev->buttons;
            st->pressed = 0;
            st->hover = point_in(ev->x, ev->y, BTN_X, BTN_Y, BTN_W, BTN_H);
            break;
        case SKYGUI_EV_WHEEL:
            st->wheel_val += ev->wheel;
            if (st->wheel_val < -999) st->wheel_val = -999;
            if (st->wheel_val > 999)  st->wheel_val = 999;
            break;
        case SKYGUI_EV_KEY_DOWN:
            st->last_key = ev->keycode;
            if (ev->keycode == SKYGUI_KEY_ESC) return 1; /* 请求退出 */
            break;
        case SKYGUI_EV_CLOSE:
            return 1;
        default:
            break;
    }
    (void)win;
    return 0;
}

static int demo_main(void)
{
    skygui_win_t win;
    demo_state_t st;
    long rc;

    st.mx = 0; st.my = 0; st.buttons = 0;
    st.wheel_val = 0; st.last_key = 0; st.last_ev = 0;
    st.hover = 0; st.pressed = 0; st.clicks = 0; st.frame = 0;

    log_write("[linuxgui] demo start\n");

    rc = skygui_open(&win, DEMO_W, DEMO_H, "Skyline Linux GUI Demo");
    if (rc < 0) {
        char b[32];
        fmt_int(b, (int32_t)rc);
        log_write("[linuxgui] open failed rc=");
        log_write(b);
        log_write("\n");
        return 1;
    }

    for (;;) {
        skygui_event_t ev;
        /* 排空当前事件环 */
        while (skygui_poll(&win, &ev) == 1) {
            if (handle_event(&win, &st, &ev)) goto done;
        }
        render(&win, &st);
        skygui_commit(&win);
        st.frame++;
        sleep_ms(10);
    }

done:
    log_write("[linuxgui] demo exit\n");
    skygui_close(&win);
    return 0;
}

__attribute__((noreturn, force_align_arg_pointer))
void _start(void)
{
    int code = demo_main();
    (void)lx_sys6(LINUX_NR_exit, (uint64_t)(uint32_t)code, 0, 0, 0, 0, 0);
    for (;;) { }
}
