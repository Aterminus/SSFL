//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * wayland_demo.c —— 真实 Wayland wire 协议客户端演示（无 libc 静态 ELF）。
 *
 * 仅通过 AF_UNIX 流套接字讲标准 Wayland wire 消息：
 *   连接 /tmp/wayland-0（失败重试，容忍合成器稍后启动）；
 *   wl_display.get_registry + sync，解析 global 事件并 bind
 *   wl_compositor / wl_shm / wl_seat / wl_output(×2) / xdg_wm_base /
 *   zxdg_decoration_manager_v1；
 *   memfd_create + ftruncate + mmap 创建共享内存池，wl_shm.create_pool
 *   经 sendmsg 的 SCM_RIGHTS cmsg 把 memfd fd 传给服务端；
 *   create_buffer 560x360 stride 2240 XRGB8888；create_surface /
 *   get_xdg_surface / get_toplevel，set_title / set_app_id；
 *   get_toplevel_decoration 并请求服务端装饰；seat 绑定 pointer / keyboard /
 *   touch；接收 keyboard.keymap memfd（SCM_RIGHTS）并统计字节数；
 *   初始 commit，等待 configure 后 ack_configure，attach + damage +
 *   frame + commit 首帧；处理 seat capabilities / pointer(axis/frame) /
 *   keyboard / touch / decoration configure / toplevel close。
 *
 * 退出前输出量化指标：全局接口数、已绑定接口数、输出数、事件总数、错误数、
 * 轴事件数、触摸事件数、装饰 configure 数、keymap fd 字节数。
 *
 * 不调用任何 skygui 私有接口；除 raw Linux x86_64 syscall 外无外部依赖。
 * 编译口径：-nostdlib -static -no-pie -ffreestanding，入口 _start。
 * ==========================================================================*/
#include <stdint.h>
#include <stddef.h>
#include "wl_protocol.h"

/* -------------------------------------------------------------------------- */
/* Linux x86_64 原生系统调用号                                                 */
/* -------------------------------------------------------------------------- */
#define NR_read        0u
#define NR_write       1u
#define NR_close       3u
#define NR_poll        7u
#define NR_nanosleep   35u
#define NR_exit        60u
#define NR_socket      41u
#define NR_connect     42u
#define NR_sendmsg     46u
#define NR_recvmsg     47u
#define NR_ftruncate   77u
#define NR_mmap        9u
#define NR_munmap      11u
#define NR_memfd_create 319u

#define AF_UNIX        1u
#define SOCK_STREAM    1u
#define POLLIN         1u

#define SOL_SOCKET     1u
#define SCM_RIGHTS     1u

#define PROT_READ      1u
#define PROT_WRITE     2u
#define MAP_SHARED     1u

struct lx_timespec { int64_t sec; int64_t nsec; };

static inline long sx6(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                       uint64_t a3, uint64_t a4, uint64_t a5)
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

/* -------------------------------------------------------------------------- */
/* 基础工具（无 libc）                                                        */
/* -------------------------------------------------------------------------- */
static void memzero(void *p, size_t n)
{
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = 0;
}

static int memeq(const char *a, const char *b)
{
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}

static size_t slen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static void log_str(const char *s)
{
    (void)sx6(NR_write, 1u, (uint64_t)(uintptr_t)s, (uint64_t)slen(s),
              0, 0, 0);
}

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

static void log_int(const char *pre, uint32_t v)
{
    char buf[24];
    log_str(pre);
    fmt_int(buf, (int32_t)v);
    log_str(buf);
    log_str("\n");
}

static void sleep_ms(uint32_t ms)
{
    struct lx_timespec req, rem;
    req.sec = (int64_t)(ms / 1000u);
    req.nsec = (int64_t)((ms % 1000u) * 1000000u);
    rem.sec = 0; rem.nsec = 0;
    (void)sx6(NR_nanosleep, (uint64_t)(uintptr_t)&req,
              (uint64_t)(uintptr_t)&rem, 0, 0, 0, 0);
}

/* -------------------------------------------------------------------------- */
/* 5x8 精简点阵字模                                                             */
/* -------------------------------------------------------------------------- */
static const uint8_t g_font[128][8] = {
    {0,0,0,0,0,0,0,0}, {0x02,0x02,0x02,0x02,0x02,0x00,0x02,0x00},
    {0x05,0x05,0x00,0x00,0x00,0x00,0x00,0x00}, {0x0A,0x1F,0x0A,0x0A,0x1F,0x0A,0x00,0x00},
    {0x04,0x0F,0x14,0x0E,0x05,0x1E,0x04,0x00}, {0x11,0x12,0x04,0x08,0x11,0x00,0x00,0x00},
    {0x06,0x09,0x0A,0x04,0x09,0x11,0x0E,0x09}, {0x02,0x02,0x00,0x00,0x00,0x00,0x00,0x00},
    {0x02,0x04,0x04,0x08,0x08,0x04,0x04,0x02}, {0x04,0x02,0x02,0x01,0x01,0x02,0x02,0x04},
    {0x00,0x0A,0x1F,0x0A,0x00,0x00,0x00,0x00}, {0x00,0x00,0x04,0x1F,0x04,0x00,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x02,0x02,0x04,0x00}, {0x00,0x00,0x00,0x1F,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x00,0x02,0x02,0x00}, {0x00,0x10,0x08,0x04,0x02,0x01,0x00,0x00},
    {0x0E,0x11,0x11,0x11,0x11,0x11,0x11,0x0E}, {0x02,0x03,0x02,0x02,0x02,0x02,0x02,0x07},
    {0x0E,0x11,0x10,0x08,0x04,0x02,0x01,0x1F}, {0x0E,0x11,0x10,0x06,0x10,0x10,0x11,0x0E},
    {0x04,0x06,0x05,0x03,0x1F,0x04,0x04,0x04}, {0x1F,0x01,0x01,0x0E,0x10,0x10,0x11,0x0E},
    {0x06,0x02,0x01,0x0F,0x11,0x11,0x11,0x0E}, {0x1F,0x10,0x08,0x04,0x04,0x02,0x02,0x02},
    {0x0E,0x11,0x11,0x0E,0x11,0x11,0x11,0x0E}, {0x0E,0x11,0x11,0x11,0x17,0x10,0x08,0x06},
    {0x00,0x02,0x02,0x00,0x00,0x02,0x02,0x00}, {0x00,0x02,0x02,0x00,0x02,0x02,0x04,0x00},
    {0x01,0x02,0x04,0x08,0x04,0x02,0x01,0x00}, {0x00,0x00,0x1F,0x00,0x1F,0x00,0x00,0x00},
    {0x08,0x04,0x02,0x01,0x02,0x04,0x08,0x00}, {0x0E,0x11,0x10,0x04,0x02,0x00,0x02,0x00},
    {0x0E,0x11,0x17,0x15,0x15,0x10,0x0E,0x00}, {0x0E,0x11,0x11,0x1F,0x11,0x11,0x11,0x11},
    {0x0F,0x11,0x11,0x0F,0x11,0x11,0x11,0x0F}, {0x1E,0x01,0x01,0x01,0x01,0x01,0x01,0x1E},
    {0x0F,0x11,0x11,0x11,0x11,0x11,0x11,0x0F}, {0x1F,0x01,0x01,0x0F,0x01,0x01,0x01,0x1F},
    {0x1F,0x01,0x01,0x0F,0x01,0x01,0x01,0x01}, {0x1E,0x01,0x01,0x13,0x11,0x11,0x11,0x1E},
    {0x11,0x11,0x11,0x1F,0x11,0x11,0x11,0x11}, {0x07,0x02,0x02,0x02,0x02,0x02,0x02,0x07},
    {0x0E,0x04,0x04,0x04,0x04,0x09,0x09,0x06}, {0x11,0x09,0x05,0x03,0x05,0x09,0x11,0x11},
    {0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x1F}, {0x11,0x1B,0x15,0x15,0x11,0x11,0x11,0x11},
    {0x11,0x13,0x13,0x15,0x19,0x19,0x11,0x11}, {0x0E,0x11,0x11,0x11,0x11,0x11,0x11,0x0E},
    {0x0F,0x11,0x11,0x0F,0x01,0x01,0x01,0x01}, {0x0E,0x11,0x11,0x11,0x15,0x09,0x06,0x0A},
    {0x0F,0x11,0x11,0x0F,0x05,0x09,0x11,0x11}, {0x1E,0x01,0x01,0x0E,0x10,0x10,0x11,0x0E},
    {0x1F,0x05,0x02,0x02,0x02,0x02,0x02,0x02}, {0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x0E},
    {0x11,0x11,0x11,0x11,0x11,0x11,0x05,0x02}, {0x11,0x11,0x11,0x15,0x15,0x15,0x1B,0x11},
    {0x11,0x11,0x05,0x02,0x02,0x05,0x11,0x11}, {0x11,0x11,0x05,0x02,0x02,0x02,0x02,0x02},
    {0x1F,0x10,0x08,0x04,0x02,0x01,0x01,0x1F}, {0x07,0x01,0x01,0x01,0x01,0x01,0x01,0x07},
    {0x01,0x02,0x04,0x08,0x10,0x00,0x00,0x00}, {0x0E,0x08,0x08,0x08,0x08,0x08,0x08,0x0E},
    {0x04,0x0A,0x11,0x00,0x00,0x00,0x00,0x00}, {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1F},
    {0x04,0x02,0x00,0x00,0x00,0x00,0x00,0x00}, {0x00,0x00,0x0E,0x10,0x17,0x11,0x11,0x1E},
    {0x01,0x01,0x0F,0x11,0x11,0x11,0x11,0x0E}, {0x00,0x00,0x1E,0x01,0x01,0x01,0x01,0x1E},
    {0x04,0x04,0x0F,0x11,0x11,0x11,0x11,0x1E}, {0x00,0x00,0x0E,0x11,0x1F,0x01,0x01,0x1E},
    {0x06,0x02,0x01,0x0F,0x02,0x02,0x02,0x02}, {0x00,0x00,0x1E,0x11,0x11,0x1E,0x10,0x0E},
    {0x01,0x01,0x0F,0x11,0x11,0x11,0x11,0x11}, {0x02,0x00,0x06,0x02,0x02,0x02,0x02,0x02},
    {0x04,0x00,0x04,0x04,0x04,0x04,0x09,0x06}, {0x01,0x01,0x09,0x05,0x03,0x05,0x09,0x11},
    {0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02}, {0x00,0x00,0x1B,0x15,0x11,0x11,0x11,0x11},
    {0x00,0x00,0x0F,0x11,0x11,0x11,0x11,0x11}, {0x00,0x00,0x0E,0x11,0x11,0x11,0x11,0x0E},
    {0x00,0x00,0x0F,0x11,0x11,0x0F,0x01,0x01}, {0x00,0x00,0x1E,0x11,0x11,0x1E,0x10,0x10},
    {0x00,0x00,0x05,0x03,0x01,0x01,0x01,0x01}, {0x00,0x00,0x1E,0x01,0x0E,0x10,0x11,0x0E},
    {0x02,0x02,0x0F,0x02,0x02,0x02,0x02,0x04}, {0x00,0x00,0x11,0x11,0x11,0x11,0x11,0x1E},
    {0x00,0x00,0x11,0x11,0x11,0x11,0x05,0x02}, {0x00,0x00,0x11,0x11,0x15,0x15,0x1B,0x00},
    {0x00,0x00,0x11,0x05,0x02,0x05,0x11,0x00}, {0x00,0x00,0x11,0x11,0x17,0x10,0x08,0x06},
    {0x00,0x00,0x1F,0x10,0x08,0x04,0x01,0x1F}, {0x06,0x04,0x04,0x02,0x04,0x04,0x06,0x00},
    {0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02}, {0x0C,0x02,0x02,0x04,0x02,0x02,0x0C,0x00},
    {0x00,0x02,0x05,0x08,0x05,0x02,0x00,0x00},
};

/* -------------------------------------------------------------------------- */
/* 窗口/对象常量                                                              */
/* -------------------------------------------------------------------------- */
#define DEMO_W        560
#define DEMO_H        360
#define DEMO_STRIDE   (DEMO_W * 4u)
#define SHM_SIZE      (DEMO_W * DEMO_H * 4u)

/* 固定对象 id */
#define OBJ_DISPLAY    1u
#define OBJ_REGISTRY   2u
#define OBJ_SYNC_CB    3u
#define OBJ_COMPOSITOR 4u
#define OBJ_SHM        5u
#define OBJ_SEAT       6u
#define OBJ_OUTPUT0    7u
#define OBJ_OUTPUT1    8u
#define OBJ_XDG_BASE   9u
#define OBJ_DECO_MGR   10u
#define OBJ_POOL       11u
#define OBJ_BUFFER     12u
#define OBJ_SURFACE    13u
#define OBJ_XDG_SURF   14u
#define OBJ_TOPLEVEL   15u
#define OBJ_POINTER    16u
#define OBJ_KEYBOARD   17u
#define OBJ_TOUCH      18u
#define OBJ_FRAME_CB   19u
#define OBJ_DECO       20u

/* 接口编码（本地分派用） */
#define IF_DISPLAY     0u
#define IF_REGISTRY    1u
#define IF_CALLBACK    2u
#define IF_COMPOSITOR  3u
#define IF_SHM         4u
#define IF_SEAT        5u
#define IF_POINTER     6u
#define IF_KEYBOARD    7u
#define IF_SURFACE     8u
#define IF_XDG_WM_BASE 11u
#define IF_XDG_SURFACE 12u
#define IF_XDG_TOPLEVEL 13u
#define IF_OUTPUT      14u
#define IF_DECO_MGR    15u
#define IF_DECO        16u
#define IF_TOUCH       17u

/* wl_shm format */
#define SHM_FORMAT_XRGB8888 1u

/* evdev 键码（ESC）与鼠标键 */
#define KEY_ESC 1u
#define BTN_LEFT 0x110u
#define BTN_MIDDLE 0x112u

/* 颜色：LE uint32，内存字节序 B,G,R,X */
#define COL(r,g,b) (0xFF000000u | ((uint32_t)(r) << 16) | \
                    ((uint32_t)(g) << 8) | (uint32_t)(b))

typedef struct {
    int32_t  mx, my;
    uint32_t buttons;
    uint32_t last_key;
    uint32_t last_ev;
    uint32_t clicks;
    int      hover;
    int      pressed;
    int      configured;
    int      ready;
} demo_state_t;

static demo_state_t g_st;

static uint32_t *g_shm;                 /* mmap 共享内存 */
static uint8_t  g_iface[32];            /* obj -> 接口编码 */

/* 量化统计 */
static uint32_t g_n_globals;
static uint32_t g_n_bound;
static uint32_t g_n_outputs;
static uint32_t g_ev_total;
static uint32_t g_errors;
static uint32_t g_axis_ev;
static uint32_t g_touch_ev;
static uint32_t g_deco_cfg;
static uint32_t g_keyboard_ev;
static uint32_t g_pointer_ev;
static uint32_t g_keymap_bytes;

/* -------------------------------------------------------------------------- */
/* 像素缓冲绘制（直接写共享内存）                                              */
/* -------------------------------------------------------------------------- */
static void px(int x, int y, uint32_t c)
{
    if (x < 0 || y < 0 || x >= DEMO_W || y >= DEMO_H) return;
    g_shm[y * DEMO_W + x] = c;
}

static void fill_rect(int x, int y, int w, int h, uint32_t c)
{
    if (w <= 0 || h <= 0) return;
    int x0 = x < 0 ? 0 : x, y0 = y < 0 ? 0 : y;
    int x1 = x + w > DEMO_W ? DEMO_W : x + w;
    int y1 = y + h > DEMO_H ? DEMO_H : y + h;
    for (int yy = y0; yy < y1; yy++)
        for (int xx = x0; xx < x1; xx++)
            g_shm[yy * DEMO_W + xx] = c;
}

static uint32_t blend_col(uint32_t c0, uint32_t c1, uint32_t t)
{
    int32_t r0 = (int32_t)((c0 >> 16) & 0xFF), r1 = (int32_t)((c1 >> 16) & 0xFF);
    int32_t g0 = (int32_t)((c0 >> 8) & 0xFF),  g1 = (int32_t)((c1 >> 8) & 0xFF);
    int32_t b0 = (int32_t)(c0 & 0xFF),        b1 = (int32_t)(c1 & 0xFF);
    int32_t r = r0 + ((r1 - r0) * (int32_t)t >> 16);
    int32_t g = g0 + ((g1 - g0) * (int32_t)t >> 16);
    int32_t b = b0 + ((b1 - b0) * (int32_t)t >> 16);
    if (r < 0) r = 0;
    if (r > 255) r = 255;
    if (g < 0) g = 0;
    if (g > 255) g = 255;
    if (b < 0) b = 0;
    if (b > 255) b = 255;
    return 0xFF000000u | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

static void vgrad(int x, int y, int w, int h, uint32_t c0, uint32_t c1)
{
    if (w <= 0 || h <= 0) return;
    int y0 = y < 0 ? 0 : y, y1 = y + h > DEMO_H ? DEMO_H : y + h;
    int x0 = x < 0 ? 0 : x, x1 = x + w > DEMO_W ? DEMO_W : x + w;
    for (int yy = y0; yy < y1; yy++) {
        uint32_t t = (uint32_t)((yy - y0) * 65535u / (h > 1 ? h - 1 : 1));
        uint32_t col = blend_col(c0, c1, t);
        for (int xx = x0; xx < x1; xx++) g_shm[yy * DEMO_W + xx] = col;
    }
}

static int text_width(const char *s) { return (int)slen(s) * 6; }

static void text(int x, int y, const char *s, uint32_t fg)
{
    int cx = x;
    for (const char *p = s; *p; p++, cx += 6) {
        uint32_t code = (uint32_t)(unsigned char)*p;
        const uint8_t *g = (code >= 32u && code < 127u) ? g_font[code - 32u] : g_font[0];
        for (int row = 0; row < 8; row++) {
            uint8_t bits = g[row];
            for (int col = 0; col < 5; col++)
                if (bits & (1u << col)) px(cx + col, y + row, fg);
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Wayland 出站消息拼装                                                         */
/* -------------------------------------------------------------------------- */
static uint8_t g_msg[4096];
static size_t  g_msg_len;

static void msg_reset(void) { g_msg_len = 8; }   /* 8 字节头占位 */

static void msg_u32(uint32_t v)
{
    g_msg[g_msg_len++] = (uint8_t)(v & 0xFFu);
    g_msg[g_msg_len++] = (uint8_t)((v >> 8) & 0xFFu);
    g_msg[g_msg_len++] = (uint8_t)((v >> 16) & 0xFFu);
    g_msg[g_msg_len++] = (uint8_t)(v >> 24);
}

static void msg_str(const char *s)
{
    uint32_t len = (uint32_t)slen(s) + 1u;        /* 含 NUL */
    msg_u32(len);
    size_t i = 0;
    while (s[i]) g_msg[g_msg_len++] = (uint8_t)s[i++];
    g_msg[g_msg_len++] = 0;                        /* NUL */
    while (g_msg_len & 3u) g_msg[g_msg_len++] = 0; /* 4 字节对齐 */
}

static void msg_fill_header(uint32_t obj, uint32_t opcode)
{
    uint32_t size = (uint32_t)g_msg_len;
    g_msg[0]  = (uint8_t)(obj & 0xFFu);
    g_msg[1]  = (uint8_t)((obj >> 8) & 0xFFu);
    g_msg[2]  = (uint8_t)((obj >> 16) & 0xFFu);
    g_msg[3]  = (uint8_t)(obj >> 24);
    uint32_t so = (size << 16) | (opcode & 0xFFFFu);
    g_msg[4]  = (uint8_t)(so & 0xFFu);
    g_msg[5]  = (uint8_t)((so >> 8) & 0xFFu);
    g_msg[6]  = (uint8_t)((so >> 16) & 0xFFu);
    g_msg[7]  = (uint8_t)(so >> 24);
}

static long write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        long n = sx6(NR_write, (uint64_t)fd, (uint64_t)(uintptr_t)(p + off),
                     (uint64_t)(len - off), 0, 0, 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

/* 不带 ancillary 的普通发送 */
static long msg_send_plain(int fd, uint32_t obj, uint32_t opcode)
{
    msg_fill_header(obj, opcode);
    long rc = write_all(fd, g_msg, g_msg_len);
    msg_reset();
    return rc;
}

/* 带 SCM_RIGHTS fd 的 sendmsg（x86_64 Linux ABI 手工布局）。 */
static long msg_send_fds(int fd, uint32_t obj, uint32_t opcode, int send_fd)
{
    msg_fill_header(obj, opcode);

    struct iovec { void *iov_base; size_t iov_len; } iov;
    iov.iov_base = g_msg;
    iov.iov_len = g_msg_len;

    uint8_t cmsg[24];
    memzero(cmsg, sizeof(cmsg));
    size_t cmsg_len = 16u + 4u;
    cmsg[0]  = (uint8_t)(cmsg_len & 0xFFu);
    cmsg[1]  = (uint8_t)((cmsg_len >> 8) & 0xFFu);
    cmsg[2]  = (uint8_t)((cmsg_len >> 16) & 0xFFu);
    cmsg[3]  = (uint8_t)(cmsg_len >> 24);
    cmsg[8]  = SOL_SOCKET & 0xFFu;
    cmsg[12] = SCM_RIGHTS & 0xFFu;
    cmsg[16] = (uint8_t)(send_fd & 0xFFu);
    cmsg[17] = (uint8_t)((send_fd >> 8) & 0xFFu);
    cmsg[18] = (uint8_t)((send_fd >> 16) & 0xFFu);
    cmsg[19] = (uint8_t)(send_fd >> 24);

    uint64_t mhdr[7];
    memzero(mhdr, sizeof(mhdr));
    mhdr[2] = (uint64_t)(uintptr_t)&iov;
    mhdr[3] = 1u;
    mhdr[4] = (uint64_t)(uintptr_t)cmsg;
    mhdr[5] = sizeof(cmsg);

    long rc = sx6(NR_sendmsg, (uint64_t)fd, (uint64_t)(uintptr_t)mhdr,
                  0u, 0, 0, 0);
    msg_reset();
    return rc;
}

/* -------------------------------------------------------------------------- */
/* 线路读取与事件解析（支持 SCM_RIGHTS 附属 fd）                                */
/* -------------------------------------------------------------------------- */
static uint8_t g_rx[1024];
static uint8_t g_ev_args[1024];
static size_t  g_rx_len;
static int32_t g_rx_fd = -1;

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

struct lx_iovec_d { uint64_t iov_base; uint64_t iov_len; };
struct lx_msghdr_d {
    uint64_t msg_name;
    uint32_t msg_namelen;
    uint32_t _pad0;
    uint64_t msg_iov;
    uint64_t msg_iovlen;
    uint64_t msg_control;
    uint64_t msg_controllen;
    int32_t  msg_flags;
    int32_t  _pad1;
};

static int32_t parse_scm_rights(const uint8_t *ctrl, size_t ctrl_len)
{
    if (!ctrl || ctrl_len < 16u) return -1;
    uint64_t clen = (uint64_t)ctrl[0] | ((uint64_t)ctrl[1] << 8) |
                    ((uint64_t)ctrl[2] << 16) | ((uint64_t)ctrl[3] << 24) |
                    ((uint64_t)ctrl[4] << 32) | ((uint64_t)ctrl[5] << 40) |
                    ((uint64_t)ctrl[6] << 48) | ((uint64_t)ctrl[7] << 56);
    if (clen < 16u || clen > ctrl_len) return -1;
    uint32_t level = (uint32_t)ctrl[8] | ((uint32_t)ctrl[9] << 8);
    uint32_t ctype = (uint32_t)ctrl[12] | ((uint32_t)ctrl[13] << 8);
    if (level != SOL_SOCKET || ctype != SCM_RIGHTS) return -1;
    return (int32_t)rd32(ctrl + 16u);
}

static int recv_one(int fd)
{
    struct lx_iovec_d iov;
    struct lx_msghdr_d msg;
    uint8_t buf[1024];
    uint8_t ctrl[256];
    memzero(&msg, sizeof(msg));
    iov.iov_base = (uint64_t)(uintptr_t)buf;
    iov.iov_len = sizeof(buf);
    msg.msg_iov = (uint64_t)(uintptr_t)&iov;
    msg.msg_iovlen = 1u;
    msg.msg_control = (uint64_t)(uintptr_t)ctrl;
    msg.msg_controllen = sizeof(ctrl);

    long n = sx6(NR_recvmsg, (uint64_t)fd, (uint64_t)(uintptr_t)&msg,
                 0u, 0, 0, 0);
    if (n <= 0) return -1;
    if (g_rx_len + (size_t)n > sizeof(g_rx)) return -1;
    for (long i = 0; i < n; i++) g_rx[g_rx_len++] = buf[(size_t)i];
    if (msg.msg_controllen > 0u) {
        g_rx_fd = parse_scm_rights(ctrl, (size_t)msg.msg_controllen);
    }
    return 0;
}

/* 读一条事件；返回 0 成功，-1 断连。obj/op/args 回填。 */
static int read_event(int fd, uint32_t *obj, uint32_t *op,
                      const uint8_t **args, size_t *args_len)
{
    for (;;) {
        if (g_rx_len >= 8u) {
            uint32_t o = rd32(g_rx);
            uint32_t so = rd32(g_rx + 4u);
            uint32_t size = so >> 16;
            uint32_t opcode = so & 0xFFFFu;
            if (size >= 8u && size <= sizeof(g_rx) &&
                (size & 3u) == 0u && g_rx_len >= size) {
                *obj = o; *op = opcode;
                /* 先拷贝参数再前移缓冲，避免 args 指向被后续事件覆盖的字节。 */
                for (size_t i = 0; i + 8u < size; i++)
                    g_ev_args[i] = g_rx[8u + i];
                *args = g_ev_args;
                *args_len = size - 8u;
                /* 消费该条消息，前移缓冲。 */
                size_t left = g_rx_len - size;
                for (size_t i = 0; i < left; i++) g_rx[i] = g_rx[size + i];
                g_rx_len = left;
                return 0;
            }
        }
        if (recv_one(fd) < 0) return -1;
    }
}

/* 从事件参数解析 Wayland string（写回临时缓冲，返回长度）。 */
static size_t parse_string(const uint8_t *a, char *out, size_t out_cap)
{
    uint32_t len = rd32(a);
    size_t i = 0;
    while (i + 1 < len && i + 1 < out_cap) { out[i] = (char)a[4 + i]; i++; }
    out[i] = '\0';
    return len;
}

/* 读取附属 fd 上的 keymap 内容并统计字节数。 */
static void consume_keymap_fd(uint32_t size)
{
    if (g_rx_fd < 0) return;
    uint8_t buf[256];
    uint32_t off = 0u;
    while (off < size) {
        uint32_t want = sizeof(buf);
        if (want > size - off) want = size - off;
        long n = sx6(NR_read, (uint64_t)g_rx_fd,
                     (uint64_t)(uintptr_t)buf, (uint64_t)want, 0, 0, 0);
        if (n <= 0) break;
        off += (uint32_t)n;
    }
    g_keymap_bytes += off;
    (void)sx6(NR_close, (uint64_t)g_rx_fd, 0, 0, 0, 0, 0);
    g_rx_fd = -1;
}

/* -------------------------------------------------------------------------- */
/* 连接（重试循环）                                                            */
/* -------------------------------------------------------------------------- */
#define WL_SOCK_PATH "/tmp/wayland-0"

static int connect_retry(void)
{
    for (int attempt = 0; attempt < 200; attempt++) {
        int fd = (int)sx6(NR_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
        if (fd < 0) { sleep_ms(100); continue; }

        struct { uint16_t family; char path[108]; } addr;
        memzero(&addr, sizeof(addr));
        addr.family = AF_UNIX;
        const char *sp = WL_SOCK_PATH;
        size_t i = 0;
        while (sp[i] && i < sizeof(addr.path) - 1) { addr.path[i] = sp[i]; i++; }

        long rc = sx6(NR_connect, (uint64_t)fd, (uint64_t)(uintptr_t)&addr,
                      (uint64_t)(2 + i + 1), 0, 0, 0);
        if (rc >= 0) return fd;
        (void)sx6(NR_close, (uint64_t)fd, 0, 0, 0, 0, 0);
        sleep_ms(100);
    }
    return -1;
}

/* -------------------------------------------------------------------------- */
/* 出站便捷请求                                                                 */
/* -------------------------------------------------------------------------- */
static void wl_sync(int fd, uint32_t cb)
{
    msg_reset();
    msg_u32(cb);
    (void)msg_send_plain(fd, OBJ_DISPLAY, WL_DISPLAY_REQ_SYNC);
}

static void wl_get_registry(int fd, uint32_t reg)
{
    msg_reset();
    msg_u32(reg);
    (void)msg_send_plain(fd, OBJ_DISPLAY, WL_DISPLAY_REQ_GET_REGISTRY);
}

static void registry_bind(int fd, uint32_t name, const char *iface,
                          uint32_t version, uint32_t new_id)
{
    msg_reset();
    msg_u32(name);
    msg_str(iface);
    msg_u32(version);
    msg_u32(new_id);
    (void)msg_send_plain(fd, OBJ_REGISTRY, WL_REGISTRY_REQ_BIND);
}

static void shm_create_pool(int fd, uint32_t pool_id, int memfd, uint32_t size)
{
    msg_reset();
    msg_u32(pool_id);
    msg_u32(size);
    (void)msg_send_fds(fd, OBJ_SHM, WL_SHM_REQ_CREATE_POOL, memfd);
}

static void pool_create_buffer(int fd, uint32_t buf_id, int32_t offset,
                               int32_t w, int32_t h, int32_t stride,
                               uint32_t format)
{
    msg_reset();
    msg_u32(buf_id);
    msg_u32((uint32_t)offset);
    msg_u32((uint32_t)w);
    msg_u32((uint32_t)h);
    msg_u32((uint32_t)stride);
    msg_u32(format);
    (void)msg_send_plain(fd, OBJ_POOL, WL_SHM_POOL_REQ_CREATE_BUFFER);
}

static void compositor_create_surface(int fd, uint32_t surf)
{
    msg_reset();
    msg_u32(surf);
    (void)msg_send_plain(fd, OBJ_COMPOSITOR, WL_COMPOSITOR_REQ_CREATE_SURFACE);
}

static void xdg_base_get_surface(int fd, uint32_t xdg_surf, uint32_t surf)
{
    msg_reset();
    msg_u32(xdg_surf);
    msg_u32(surf);
    (void)msg_send_plain(fd, OBJ_XDG_BASE, XDG_WM_BASE_REQ_GET_SURFACE);
}

static void xdg_surf_get_toplevel(int fd, uint32_t top)
{
    msg_reset();
    msg_u32(top);
    (void)msg_send_plain(fd, OBJ_XDG_SURF, XDG_SURFACE_REQ_GET_TOPLEVEL);
}

static void toplevel_set_title(int fd, const char *title)
{
    msg_reset();
    msg_str(title);
    (void)msg_send_plain(fd, OBJ_TOPLEVEL, XDG_TOPLEVEL_REQ_SET_TITLE);
}

static void toplevel_set_app_id(int fd, const char *app_id)
{
    msg_reset();
    msg_str(app_id);
    (void)msg_send_plain(fd, OBJ_TOPLEVEL, XDG_TOPLEVEL_REQ_SET_APP_ID);
}

static void deco_get_decoration(int fd, uint32_t deco, uint32_t toplevel)
{
    msg_reset();
    msg_u32(deco);
    msg_u32(toplevel);
    (void)msg_send_plain(fd, OBJ_DECO_MGR, ZDECOR_MGR_REQ_GET_TOPLEVEL_DECO);
}

static void deco_set_mode(int fd, uint32_t mode)
{
    msg_reset();
    msg_u32(mode);
    (void)msg_send_plain(fd, OBJ_DECO, ZDECOR_REQ_SET_MODE);
}

static void surface_attach(int fd, uint32_t buf)
{
    msg_reset();
    msg_u32(buf);
    msg_u32(0); msg_u32(0);
    (void)msg_send_plain(fd, OBJ_SURFACE, WL_SURFACE_REQ_ATTACH);
}

static void surface_damage(int fd, int32_t x, int32_t y, int32_t w, int32_t h)
{
    msg_reset();
    msg_u32((uint32_t)x); msg_u32((uint32_t)y);
    msg_u32((uint32_t)w); msg_u32((uint32_t)h);
    (void)msg_send_plain(fd, OBJ_SURFACE, WL_SURFACE_REQ_DAMAGE);
}

static void surface_frame(int fd, uint32_t cb)
{
    msg_reset();
    msg_u32(cb);
    (void)msg_send_plain(fd, OBJ_SURFACE, WL_SURFACE_REQ_FRAME);
}

static void surface_commit(int fd)
{
    msg_reset();
    (void)msg_send_plain(fd, OBJ_SURFACE, WL_SURFACE_REQ_COMMIT);
}

static void xdg_surf_ack(int fd, uint32_t serial)
{
    msg_reset();
    msg_u32(serial);
    (void)msg_send_plain(fd, OBJ_XDG_SURF, XDG_SURFACE_REQ_ACK_CONFIGURE);
}

static void seat_get_pointer(int fd, uint32_t pointer)
{
    msg_reset();
    msg_u32(pointer);
    (void)msg_send_plain(fd, OBJ_SEAT, WL_SEAT_REQ_GET_POINTER);
}

static void seat_get_keyboard(int fd, uint32_t keyboard)
{
    msg_reset();
    msg_u32(keyboard);
    (void)msg_send_plain(fd, OBJ_SEAT, WL_SEAT_REQ_GET_KEYBOARD);
}

static void seat_get_touch(int fd, uint32_t touch)
{
    msg_reset();
    msg_u32(touch);
    (void)msg_send_plain(fd, OBJ_SEAT, WL_SEAT_REQ_GET_TOUCH);
}

/* -------------------------------------------------------------------------- */
/* 画面渲染                                                                    */
/* -------------------------------------------------------------------------- */
#define BTN_X 160
#define BTN_Y 210
#define BTN_W 240
#define BTN_H 64

static int point_in(int x, int y, int rx, int ry, int rw, int rh)
{
    return x >= rx && x < rx + rw && y >= ry && y < ry + rh;
}

static void render(void)
{
    char buf[48];

    vgrad(0, 0, DEMO_W, DEMO_H, COL(16, 36, 62), COL(10, 22, 38));
    vgrad(0, 0, DEMO_W, 38, COL(30, 58, 95), COL(22, 40, 63));
    text(16, 12, "Wayland Compositor Demo", COL(232, 238, 245));

    fill_rect(16, 56, 240, 120, COL(27, 42, 61));
    fill_rect(16, 56, 1, 120, COL(58, 90, 122));
    fill_rect(16, 56, 240, 1, COL(58, 90, 122));
    fill_rect(255, 56, 1, 120, COL(58, 90, 122));
    fill_rect(16, 175, 240, 1, COL(58, 90, 122));
    text(28, 66, "POINTER", COL(159, 180, 200));

    fmt_int(buf, g_st.mx);
    text(28, 86, "X:", COL(232, 238, 245));
    text(56, 86, buf, COL(232, 238, 245));
    fmt_int(buf, g_st.my);
    text(130, 86, "Y:", COL(232, 238, 245));
    text(158, 86, buf, COL(232, 238, 245));

    text(28, 106, "BTN:", COL(159, 180, 200));
    text(64, 106, (g_st.buttons & 1u) ? "L" : "-", COL(232, 238, 245));
    text(84, 106, (g_st.buttons & 2u) ? "M" : "-", COL(232, 238, 245));
    text(104, 106, (g_st.buttons & 4u) ? "R" : "-", COL(232, 238, 245));

    const char *ev = "NONE";
    switch (g_st.last_ev) {
        case 0: ev = "NONE"; break;
        case 1: ev = "MOVE"; break;
        case 2: ev = "DOWN"; break;
        case 3: ev = "UP"; break;
        case 4: ev = "KEY"; break;
        default: break;
    }
    text(28, 126, "EVENT:", COL(159, 180, 200));
    text(80, 126, ev, COL(232, 238, 245));

    fill_rect(304, 56, 240, 120, COL(27, 42, 61));
    fill_rect(304, 56, 1, 120, COL(58, 90, 122));
    fill_rect(304, 56, 240, 1, COL(58, 90, 122));
    fill_rect(543, 56, 1, 120, COL(58, 90, 122));
    fill_rect(304, 175, 240, 1, COL(58, 90, 122));
    text(316, 66, "KEYBOARD", COL(159, 180, 200));
    text(316, 106, "KEY:", COL(159, 180, 200));
    if (g_st.last_key >= 0x20u && g_st.last_key < 0x7Fu) {
        buf[0] = (char)g_st.last_key; buf[1] = '\0';
        text(352, 106, buf, COL(232, 238, 245));
    } else if (g_st.last_key != 0u) {
        fmt_int(buf, (int32_t)g_st.last_key);
        text(352, 106, buf, COL(232, 238, 245));
    } else {
        text(352, 106, "-", COL(90, 112, 136));
    }
    fmt_int(buf, (int32_t)g_st.clicks);
    text(316, 126, "CLICKS:", COL(159, 180, 200));
    text(372, 126, buf, COL(232, 238, 245));

    uint32_t btn_col = g_st.pressed ? COL(36, 86, 126)
                    : g_st.hover  ? COL(63, 143, 203)
                    :               COL(46, 109, 164);
    fill_rect(BTN_X, BTN_Y, BTN_W, BTN_H, btn_col);
    fill_rect(BTN_X, BTN_Y, BTN_W, 2, COL(22, 50, 74));
    fill_rect(BTN_X, BTN_Y + BTN_H - 2, BTN_W, 2, COL(22, 50, 74));
    fill_rect(BTN_X, BTN_Y, 2, BTN_H, COL(22, 50, 74));
    fill_rect(BTN_X + BTN_W - 2, BTN_Y, 2, BTN_H, COL(22, 50, 74));
    const char *label = "CLICK ME";
    text(BTN_X + (BTN_W - text_width(label)) / 2, BTN_Y + 18, label,
         COL(232, 238, 245));
    fmt_int(buf, (int32_t)g_st.clicks);
    text(BTN_X + (BTN_W - text_width(buf)) / 2, BTN_Y + 38, buf,
         COL(207, 224, 238));

    text(16, 342, "Close window or press Esc to exit", COL(126, 147, 168));
}

/* 提交一帧：damage + frame + commit。 */
static void commit_frame(int fd)
{
    surface_attach(fd, OBJ_BUFFER);
    surface_damage(fd, 0, 0, DEMO_W, DEMO_H);
    surface_frame(fd, OBJ_FRAME_CB);
    surface_commit(fd);
}

/* -------------------------------------------------------------------------- */
/* 量化指标汇总                                                                */
/* -------------------------------------------------------------------------- */
static void print_summary(void)
{
    log_str("[wldemo] === summary ===\n");
    log_int("[wldemo] globals:       ", g_n_globals);
    log_int("[wldemo] bound:         ", g_n_bound);
    log_int("[wldemo] outputs:       ", g_n_outputs);
    log_int("[wldemo] events:        ", g_ev_total);
    log_int("[wldemo] pointer ev:    ", g_pointer_ev);
    log_int("[wldemo] keyboard ev:   ", g_keyboard_ev);
    log_int("[wldemo] axis ev:       ", g_axis_ev);
    log_int("[wldemo] touch ev:      ", g_touch_ev);
    log_int("[wldemo] deco configure:", g_deco_cfg);
    log_int("[wldemo] keymap bytes:  ", g_keymap_bytes);
    log_int("[wldemo] errors:        ", g_errors);
}

/* -------------------------------------------------------------------------- */
/* 主流程                                                                      */
/* -------------------------------------------------------------------------- */
static int demo_main(void)
{
    g_st.mx = 0; g_st.my = 0; g_st.buttons = 0;
    g_st.last_key = 0; g_st.last_ev = 0; g_st.clicks = 0;
    g_st.hover = 0; g_st.pressed = 0;
    g_st.configured = 0; g_st.ready = 0;
    g_shm = 0;
    memzero(g_iface, sizeof(g_iface));
    for (unsigned i = 0; i < sizeof(g_iface); i++) g_iface[i] = 0xFFu;
    g_iface[OBJ_DISPLAY] = IF_DISPLAY;

    int fd = connect_retry();
    if (fd < 0) {
        log_str("[wldemo] connect failed\n");
        return 1;
    }
    log_str("[wldemo] connected\n");

    /* 握手：get_registry + sync，等 callback.done */
    wl_get_registry(fd, OBJ_REGISTRY);
    g_iface[OBJ_REGISTRY] = IF_REGISTRY;
    wl_sync(fd, OBJ_SYNC_CB);
    g_iface[OBJ_SYNC_CB] = IF_CALLBACK;

    uint32_t glob_name[8];
    char     glob_iface[8][32];
    uint32_t glob_version[8];
    int      n_glob = 0;
    int      got_done = 0;

    while (!got_done) {
        uint32_t obj, op; const uint8_t *a; size_t alen;
        if (read_event(fd, &obj, &op, &a, &alen) < 0) { print_summary(); return 1; }
        g_ev_total++;
        uint8_t iface = g_iface[obj];
        if (iface == IF_REGISTRY && op == WL_REGISTRY_EV_GLOBAL && n_glob < 8) {
            glob_name[n_glob] = rd32(a);
            parse_string(a + 4, glob_iface[n_glob], sizeof(glob_iface[n_glob]));
            glob_version[n_glob] = rd32(a + 4 + 4 +
                ((rd32(a + 4) + 3u) & ~3u));
            n_glob++;
            g_n_globals++;
        } else if (iface == IF_CALLBACK && op == WL_CALLBACK_EV_DONE) {
            got_done = 1;
        }
    }
    log_str("[wldemo] globals received\n");

    /* bind 全部识别全局；输出按出现顺序绑定到 OBJ_OUTPUT0/1。 */
    uint32_t out_id[2] = { OBJ_OUTPUT0, OBJ_OUTPUT1 };
    uint32_t out_slot = 0;
    for (int i = 0; i < n_glob; i++) {
        if (memeq(glob_iface[i], WL_IFACE_WL_COMPOSITOR)) {
            registry_bind(fd, glob_name[i], WL_IFACE_WL_COMPOSITOR,
                          glob_version[i], OBJ_COMPOSITOR);
            g_iface[OBJ_COMPOSITOR] = IF_COMPOSITOR; g_n_bound++;
        } else if (memeq(glob_iface[i], WL_IFACE_WL_SHM)) {
            registry_bind(fd, glob_name[i], WL_IFACE_WL_SHM,
                          glob_version[i], OBJ_SHM);
            g_iface[OBJ_SHM] = IF_SHM; g_n_bound++;
        } else if (memeq(glob_iface[i], WL_IFACE_WL_SEAT)) {
            registry_bind(fd, glob_name[i], WL_IFACE_WL_SEAT,
                          glob_version[i], OBJ_SEAT);
            g_iface[OBJ_SEAT] = IF_SEAT; g_n_bound++;
        } else if (memeq(glob_iface[i], WL_IFACE_WL_OUTPUT)) {
            if (out_slot < 2u) {
                registry_bind(fd, glob_name[i], WL_IFACE_WL_OUTPUT,
                              glob_version[i], out_id[out_slot]);
                g_iface[out_id[out_slot]] = IF_OUTPUT;
                out_slot++; g_n_outputs++; g_n_bound++;
            }
        } else if (memeq(glob_iface[i], WL_IFACE_XDG_WM_BASE)) {
            registry_bind(fd, glob_name[i], WL_IFACE_XDG_WM_BASE,
                          glob_version[i], OBJ_XDG_BASE);
            g_iface[OBJ_XDG_BASE] = IF_XDG_WM_BASE; g_n_bound++;
        } else if (memeq(glob_iface[i], WL_IFACE_ZDECOR_MGR)) {
            registry_bind(fd, glob_name[i], WL_IFACE_ZDECOR_MGR,
                          glob_version[i], OBJ_DECO_MGR);
            g_iface[OBJ_DECO_MGR] = IF_DECO_MGR; g_n_bound++;
        }
    }

    /* 共享内存：memfd + ftruncate + mmap */
    int memfd = (int)sx6(NR_memfd_create, (uint64_t)(uintptr_t)"sky-shm",
                         0u, 0, 0, 0, 0);
    if (memfd < 0) { log_str("[wldemo] memfd failed\n"); print_summary(); return 1; }
    (void)sx6(NR_ftruncate, (uint64_t)memfd, (uint64_t)SHM_SIZE,
              0, 0, 0, 0);
    int64_t shm_rv = sx6(NR_mmap, 0u, (uint64_t)SHM_SIZE,
              (uint64_t)(PROT_READ | PROT_WRITE), (uint64_t)MAP_SHARED,
              (uint64_t)memfd, 0u);
    if (shm_rv < 0 && shm_rv >= -4095) {
        log_int("[wldemo] mmap failed rc=", (uint32_t)(-(int32_t)shm_rv));
        print_summary();
        return 1;
    }
    g_shm = (uint32_t *)(uintptr_t)shm_rv;
    if (g_shm == (uint32_t *)(uintptr_t)-1) {
        log_str("[wldemo] mmap failed\n"); print_summary(); return 1;
    }

    shm_create_pool(fd, OBJ_POOL, memfd, SHM_SIZE);
    g_iface[OBJ_POOL] = IF_SHM;
    pool_create_buffer(fd, OBJ_BUFFER, 0, DEMO_W, DEMO_H, DEMO_STRIDE,
                       SHM_FORMAT_XRGB8888);
    g_iface[OBJ_BUFFER] = IF_SHM;

    compositor_create_surface(fd, OBJ_SURFACE);
    g_iface[OBJ_SURFACE] = IF_SURFACE;
    xdg_base_get_surface(fd, OBJ_XDG_SURF, OBJ_SURFACE);
    g_iface[OBJ_XDG_SURF] = IF_XDG_SURFACE;
    xdg_surf_get_toplevel(fd, OBJ_TOPLEVEL);
    g_iface[OBJ_TOPLEVEL] = IF_XDG_TOPLEVEL;

    toplevel_set_title(fd, "Wayland - wayland_demo");
    toplevel_set_app_id(fd, "wayland_demo");

    /* 装饰：绑定 decoration 代理并请求服务端装饰。 */
    deco_get_decoration(fd, OBJ_DECO, OBJ_TOPLEVEL);
    g_iface[OBJ_DECO] = IF_DECO;
    deco_set_mode(fd, ZDECOR_MODE_SERVER_SIDE);

    surface_commit(fd);   /* 初始 commit */

    /* 等待 configure（toplevel + xdg_surface serial） */
    uint32_t cfg_serial = 0;
    int got_toplevel_cfg = 0;
    while (!g_st.configured) {
        uint32_t obj, op; const uint8_t *a; size_t alen;
        if (read_event(fd, &obj, &op, &a, &alen) < 0) { print_summary(); return 1; }
        g_ev_total++;
        uint8_t iface = g_iface[obj];
        if (iface == IF_XDG_TOPLEVEL && op == XDG_TOPLEVEL_EV_CONFIGURE) {
            got_toplevel_cfg = 1;
        } else if (iface == IF_XDG_SURFACE && op == XDG_SURFACE_EV_CONFIGURE) {
            cfg_serial = rd32(a);
            g_st.configured = 1;
        } else if (iface == IF_SEAT && op == WL_SEAT_EV_CAPABILITIES) {
            uint32_t caps = rd32(a);
            if (caps & WL_SEAT_CAP_POINTER) {
                seat_get_pointer(fd, OBJ_POINTER);
                g_iface[OBJ_POINTER] = IF_POINTER;
            }
            if (caps & WL_SEAT_CAP_KEYBOARD) {
                seat_get_keyboard(fd, OBJ_KEYBOARD);
                g_iface[OBJ_KEYBOARD] = IF_KEYBOARD;
            }
            if (caps & WL_SEAT_CAP_TOUCH) {
                seat_get_touch(fd, OBJ_TOUCH);
                g_iface[OBJ_TOUCH] = IF_TOUCH;
            }
        } else if (iface == IF_DECO && op == ZDECOR_EV_CONFIGURE) {
            g_deco_cfg++;
        } else if (iface == IF_KEYBOARD && op == WL_KEYBOARD_EV_KEYMAP) {
            uint32_t size = rd32(a + 4u);
            consume_keymap_fd(size);
            g_keyboard_ev++;
        }
    }
    (void)got_toplevel_cfg;
    xdg_surf_ack(fd, cfg_serial);
    log_str("[wldemo] configured\n");

    /* 首帧 */
    render();
    commit_frame(fd);
    g_st.ready = 1;
    log_str("[wldemo] ready\n");

    /* 事件循环 */
    for (;;) {
        struct { int32_t fd; int16_t events; int16_t revents; } pfd;
        pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
        long pr = sx6(NR_poll, (uint64_t)(uintptr_t)&pfd, 1u, 1000u,
                      0, 0, 0);
        if (pr <= 0) continue;

        uint32_t obj, op; const uint8_t *a; size_t alen;
        if (read_event(fd, &obj, &op, &a, &alen) < 0) break;
        g_ev_total++;
        uint8_t iface = g_iface[obj];

        int quit = 0;
        int redraw = 0;

        if (iface == IF_POINTER) {
            g_pointer_ev++;
            switch (op) {
                case WL_POINTER_EV_ENTER:
                    g_st.mx = (int32_t)(int32_t)rd32(a + 8) >> 16;
                    g_st.my = (int32_t)(int32_t)rd32(a + 12) >> 16;
                    break;
                case WL_POINTER_EV_MOTION:
                    g_st.mx = (int32_t)(int32_t)rd32(a + 4) >> 16;
                    g_st.my = (int32_t)(int32_t)rd32(a + 8) >> 16;
                    g_st.hover = point_in(g_st.mx, g_st.my, BTN_X, BTN_Y,
                                          BTN_W, BTN_H);
                    g_st.last_ev = 1u;
                    redraw = 1;
                    break;
                case WL_POINTER_EV_BUTTON: {
                    uint32_t button = rd32(a + 8);
                    uint32_t state = rd32(a + 12);
                    uint32_t bit = (button == BTN_LEFT) ? 1u :
                                   (button == BTN_MIDDLE) ? 2u : 4u;
                    if (state == WL_POINTER_BUTTON_STATE_PRESSED)
                        g_st.buttons |= bit;
                    else
                        g_st.buttons &= ~bit;
                    if (state == WL_POINTER_BUTTON_STATE_PRESSED) {
                        g_st.last_ev = 2u;
                        if (g_st.hover && bit == 1u) {
                            g_st.pressed = 1; g_st.clicks++;
                        }
                    } else {
                        g_st.last_ev = 3u;
                        g_st.pressed = 0;
                    }
                    redraw = 1;
                    break;
                }
                case WL_POINTER_EV_AXIS:
                case WL_POINTER_EV_AXIS_SOURCE:
                case WL_POINTER_EV_AXIS_DISCRETE:
                case WL_POINTER_EV_AXIS_STOP:
                case WL_POINTER_EV_FRAME:
                    g_axis_ev++;
                    break;
                default: break;
            }
        } else if (iface == IF_KEYBOARD) {
            g_keyboard_ev++;
            if (op == WL_KEYBOARD_EV_KEYMAP) {
                uint32_t size = rd32(a + 4u);
                consume_keymap_fd(size);
            } else if (op == WL_KEYBOARD_EV_KEY) {
                uint32_t key = rd32(a + 8);
                uint32_t state = rd32(a + 12);
                if (state == WL_POINTER_BUTTON_STATE_PRESSED) {
                    g_st.last_key = key;
                    g_st.last_ev = 4u;
                    if (key == KEY_ESC) quit = 1;
                }
                redraw = 1;
            }
        } else if (iface == IF_TOUCH) {
            g_touch_ev++;
            /* 多触点 ID：down/motion/up 的参数区携带 touch_id；frame/cancel 无参。 */
            if (op == WL_TOUCH_EV_DOWN || op == WL_TOUCH_EV_UP ||
                op == WL_TOUCH_EV_MOTION) {
                (void)rd32(a + 4u);
            }
        } else if (iface == IF_OUTPUT) {
            /* geometry / mode / scale / name / description / done 仅记录。 */
        } else if (iface == IF_DECO && op == ZDECOR_EV_CONFIGURE) {
            g_deco_cfg++;
        } else if (iface == IF_XDG_TOPLEVEL && op == XDG_TOPLEVEL_EV_CLOSE) {
            quit = 1;
        } else if (iface == IF_SEAT && op == WL_SEAT_EV_CAPABILITIES) {
            uint32_t caps = rd32(a);
            if (caps & WL_SEAT_CAP_POINTER) {
                seat_get_pointer(fd, OBJ_POINTER);
                g_iface[OBJ_POINTER] = IF_POINTER;
            }
            if (caps & WL_SEAT_CAP_KEYBOARD) {
                seat_get_keyboard(fd, OBJ_KEYBOARD);
                g_iface[OBJ_KEYBOARD] = IF_KEYBOARD;
            }
            if (caps & WL_SEAT_CAP_TOUCH) {
                seat_get_touch(fd, OBJ_TOUCH);
                g_iface[OBJ_TOUCH] = IF_TOUCH;
            }
        } else if (iface == IF_DISPLAY && op == WL_DISPLAY_EV_ERROR) {
            g_errors++;
            quit = 1;
        }

        if (redraw) {
            render();
            commit_frame(fd);
        }
        if (quit) break;
    }

    log_str("[wldemo] exit\n");
    print_summary();
    (void)sx6(NR_close, (uint64_t)fd, 0, 0, 0, 0, 0);
    return 0;
}

__attribute__((noreturn, force_align_arg_pointer))
void _start(void)
{
    int code = demo_main();
    (void)sx6(NR_exit, (uint64_t)(uint32_t)code, 0, 0, 0, 0, 0);
    for (;;) { }
}
