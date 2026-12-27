//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * x11_server.c —— SkylineSystem X11 Core 协议子集服务端（无 libc 静态 ELF）。
 *
 * 职责：
 *  - AF_UNIX 监听 /tmp/.X11-unix/X0，poll 多路复用监听套接字与客户端套接字；
 *  - 完成 X11 Core 连接握手（Setup 请求 / Setup 成功回复，little-endian）；
 *  - 解析 CreateWindow / MapWindow / DestroyWindow / CreateGC / FreeGC /
 *    PolyFillRectangle / PutImage 等标准请求；
 *  - 把协议画面合成进 335 skygui 窗口（560x360，标题 "X11 - x11_demo"），
 *    PutImage 的 BGRX 像素转换为 ARGB8888 写入表面；
 *  - 轮询 skygui 输入并转换为真实 X11 事件（Expose / MotionNotify /
 *    ButtonPress / ButtonRelease / KeyPress / KeyRelease / DestroyNotify）。
 *
 * 编译口径与 SSFL/gui/build.sh 一致：-nostdlib -static -no-pie -ffreestanding，
 * 入口 _start，raw syscall 直调，无动态依赖。
 * ==========================================================================*/
#include <stdint.h>
#include <stddef.h>
#include "../skygui_client.h"

/* -------------------------------------------------------------------------- */
/* Linux x86_64 原生系统调用号（与 SSFL eco 表一致）                          */
/* -------------------------------------------------------------------------- */
#define LX_NR_read          0u
#define LX_NR_write         1u
#define LX_NR_close         3u
#define LX_NR_poll          7u
#define LX_NR_socket        41u
#define LX_NR_connect       42u
#define LX_NR_accept        43u
#define LX_NR_shutdown      48u
#define LX_NR_bind          49u
#define LX_NR_listen        50u
#define LX_NR_nanosleep     35u
#define LX_NR_sched_yield   24u
#define LX_NR_exit          60u

#define AF_UNIX             1u
#define SOCK_STREAM         1u

#define POLLIN              0x001u
#define POLLOUT             0x004u
#define POLLERR             0x008u
#define POLLHUP             0x010u

struct lx_pollfd {
    int32_t  fd;
    int16_t  events;
    int16_t  revents;
};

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

static inline long lx_sys3(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2)
{
    return lx_sys6(nr, a0, a1, a2, 0, 0, 0);
}

/* -------------------------------------------------------------------------- */
/* 无 libc 小工具                                                              */
/* -------------------------------------------------------------------------- */
static size_t xstrlen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static void xmemset(void *p, uint8_t v, size_t n)
{
    uint8_t *d = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) d[i] = v;
}

static void xmemcpy(void *d, const void *s, size_t n)
{
    uint8_t *dst = (uint8_t *)d;
    const uint8_t *src = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dst[i] = src[i];
}

static void xmemmove(void *d, const void *s, size_t n)
{
    uint8_t *dst = (uint8_t *)d;
    const uint8_t *src = (const uint8_t *)s;
    if (dst == src || n == 0u) return;
    if (dst < src) {
        for (size_t i = 0; i < n; i++) dst[i] = src[i];
    } else {
        for (size_t i = n; i > 0u; i--) dst[i - 1u] = src[i - 1u];
    }
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* -------------------------------------------------------------------------- */
/* 串口日志（raw write(1)，纯 ASCII）                                          */
/* -------------------------------------------------------------------------- */
static void log_str(const char *s)
{
    (void)lx_sys3(LX_NR_write, 1u, (uint64_t)(uintptr_t)s,
                  (uint64_t)xstrlen(s));
}

static void log_hex(uint32_t v)
{
    static const char h[] = "0123456789ABCDEF";
    char out[8];
    int p = 0;
    if (v == 0u) { out[p++] = '0'; }
    while (v > 0u) { out[p++] = h[v & 0xFu]; v >>= 4; }
    char rev[8];
    int q = 0;
    while (p > 0) rev[q++] = out[--p];
    (void)lx_sys3(LX_NR_write, 1u, (uint64_t)(uintptr_t)rev, (uint64_t)q);
}

/* -------------------------------------------------------------------------- */
/* X11 固定资源 id（与契约 Setup 回复一致）                                    */
/* -------------------------------------------------------------------------- */
#define X11_ROOT_ID       0x00000020u
#define X11_CMAP_ID      0x00000021u
#define X11_VISUAL_ID    0x00000022u

/* X11 事件类型号 */
#define X11_EV_KeyPress      2u
#define X11_EV_KeyRelease    3u
#define X11_EV_ButtonPress   4u
#define X11_EV_ButtonRelease 5u
#define X11_EV_MotionNotify  6u
#define X11_EV_Expose        12u
#define X11_EV_DestroyNotify 17u

/* X11 按钮号：1=左 2=中 3=右 4=滚轮上 5=滚轮下 */
#define X11_BTN_LEFT    1u
#define X11_BTN_MIDDLE  2u
#define X11_BTN_RIGHT   3u
#define X11_BTN_WHEEL_UP   4u
#define X11_BTN_WHEEL_DOWN 5u

/* X11 修饰键 / 按钮状态掩码 */
#define X11_MASK_Shift    0x0001u
#define X11_MASK_Control  0x0004u
#define X11_MASK_Mod1     0x0008u
#define X11_MASK_Btn1     0x0100u
#define X11_MASK_Btn2     0x0200u
#define X11_MASK_Btn3     0x0400u

/* CreateWindow value-mask 位 */
#define CW_BackPixel    0x00000002u
#define CW_BorderPixel  0x00000008u
#define CW_EventMask    0x00000800u

/* CreateGC value-mask 位 */
#define GC_Foreground   0x00000004u
#define GC_Background   0x00000008u

#define MAX_WIN_SLOTS 16u
#define MAX_GC_SLOTS  16u
#define RX_CAP        (65535u * 4u + 64u)

typedef struct {
    uint32_t used;
    uint32_t wid;
    int      mapped;
    int32_t  x, y, w, h;
} x11_win_t;

typedef struct {
    uint32_t used;
    uint32_t gc;
    uint32_t fg; /* 0x00RRGGBB */
} x11_gc_t;

static x11_win_t g_wins[MAX_WIN_SLOTS];
static x11_gc_t  g_gcs[MAX_GC_SLOTS];
static uint32_t  g_client_win = 0u;
static uint32_t  g_seq = 0u;
static uint32_t  g_time = 1u;
static uint32_t  g_prev_buttons = 0u;

static uint8_t  g_rx[RX_CAP];
static size_t   g_rx_len = 0u;

/* -------------------------------------------------------------------------- */
/* 网络发送（循环 write 直到全部发出）                                          */
/* -------------------------------------------------------------------------- */
static int send_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        long n = lx_sys3(LX_NR_write, (uint64_t)fd,
                         (uint64_t)(uintptr_t)(buf + off),
                         (uint64_t)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Setup 成功回复：按 X11 Core 协议布局逐字段拼装，little-endian。             */
/* 返回整帧长度（8 字节头 + additional 数据）。                                 */
/* -------------------------------------------------------------------------- */
static size_t build_setup_reply(uint8_t *out)
{
    uint8_t body[256];
    size_t o = 0;

    /* X11 Core connection-setup body（不含 8 字节连接头），逐字段对齐
     * xcb_setup_t / xcb_format_t / xcb_screen_t / xcb_depth_t / xcb_visualtype_t。 */
    wr32(body + o, 11);                 /* release-number */ o += 4;
    wr32(body + o, 0x02000000u);        /* resource-id-base */ o += 4;
    wr32(body + o, 0x001FFFFFu);         /* resource-id-mask */ o += 4;
    wr32(body + o, 256u);                /* motion-buffer-size */ o += 4;
    wr16(body + o, 7u);                  /* vendor-length ("Skyline") */ o += 2;
    wr16(body + o, 65535u);              /* maximum-request-length (words) */ o += 2;
    body[o++] = 1u;                      /* roots_len (screens) */
    body[o++] = 1u;                      /* pixmap_formats_len */
    body[o++] = 0u;                      /* image byte order: LSBFirst */
    body[o++] = 0u;                      /* bitmap format bit order: LSBFirst */
    body[o++] = 8u;                      /* bitmap format scanline unit (bits) */
    body[o++] = 32u;                     /* bitmap format scanline pad */
    body[o++] = 8u;                      /* min-keycode */
    body[o++] = 255u;                    /* max-keycode */
    wr32(body + o, 0u); o += 4;          /* pad */

    /* vendor 字符串，4 字节对齐填充 */
    const char *vendor = "Skyline";
    xmemcpy(body + o, vendor, 7u);
    o += 7u;
    while ((o & 3u) != 0u) body[o++] = 0u;

    /* pixmap format（xcb_format_t = 8 字节）：depth 24, bpp 32, pad 32 */
    body[o++] = 24u;
    body[o++] = 32u;
    body[o++] = 32u;
    body[o++] = 0u; body[o++] = 0u; body[o++] = 0u;
    body[o++] = 0u; body[o++] = 0u;

    /* ScreenInfo（xcb_screen_t = 40 字节） */
    wr32(body + o, X11_ROOT_ID);         /* root */ o += 4;
    wr32(body + o, X11_CMAP_ID);         /* default colormap */ o += 4;
    wr32(body + o, 0xFFFFFFu);          /* white pixel */ o += 4;
    wr32(body + o, 0u);                  /* black pixel */ o += 4;
    wr32(body + o, 0u);                  /* current input mask (CARD32) */ o += 4;
    wr16(body + o, 560u);                /* width in pixels */ o += 2;
    wr16(body + o, 360u);                /* height in pixels */ o += 2;
    wr16(body + o, 148u);                /* width in mm */ o += 2;
    wr16(body + o, 95u);                 /* height in mm */ o += 2;
    wr16(body + o, 1u);                  /* min installed maps */ o += 2;
    wr16(body + o, 1u);                  /* max installed maps */ o += 2;
    wr32(body + o, X11_VISUAL_ID);       /* root visual */ o += 4;
    body[o++] = 0u;                      /* backing stores: NotUseful */
    body[o++] = 0u;                      /* save unders: False */
    body[o++] = 24u;                     /* root depth */
    body[o++] = 1u;                      /* allowed depths count */

    /* Depth entry（xcb_depth_t = 8 字节）：depth 24, 1 visual */
    body[o++] = 24u;                     /* depth */
    body[o++] = 0u;                      /* pad */
    wr16(body + o, 1u); o += 2;          /* visuals_len */
    wr32(body + o, 0u); o += 4;          /* pad */

    /* VisualType（xcb_visualtype_t = 24 字节）：TrueColor, 8bpc, 256 entries */
    wr32(body + o, X11_VISUAL_ID); o += 4;
    body[o++] = 4u;                     /* class: TrueColor */
    body[o++] = 8u;                     /* bits-per-rgb-value */
    wr16(body + o, 256u); o += 2;        /* colormap-entries */
    wr32(body + o, 0xFF0000u); o += 4;   /* red mask */
    wr32(body + o, 0x00FF00u); o += 4;    /* green mask */
    wr32(body + o, 0x0000FFu); o += 4;    /* blue mask */
    wr32(body + o, 0u); o += 4;          /* pad */

    /* 连接头 8 字节 */
    out[0] = 1u;                         /* status: Success */
    out[1] = 0u;                         /* pad */
    wr16(out + 2, 11u);                  /* major version */
    wr16(out + 4, 0u);                   /* minor version */
    wr16(out + 6, (uint16_t)(o / 4u));   /* additional length (words) */
    xmemcpy(out + 8, body, o);
    return 8u + o;
}

/* -------------------------------------------------------------------------- */
/* 事件组装与发送（每个事件 32 字节，little-endian）                          */
/* -------------------------------------------------------------------------- */
static void ev_base(uint8_t *e, uint8_t type, uint8_t detail)
{
    xmemset(e, 0, 32u);
    e[0] = type;
    e[1] = detail;
    wr16(e + 2, (uint16_t)(g_seq & 0xFFFFu));
}

static void send_expose(int fd, uint32_t win, int32_t x, int32_t y,
                        int32_t w, int32_t h)
{
    uint8_t e[32];
    ev_base(e, X11_EV_Expose, 0u);
    wr32(e + 4, win);
    wr16(e + 8,  (uint16_t)x);
    wr16(e + 10, (uint16_t)y);
    wr16(e + 12, (uint16_t)w);
    wr16(e + 14, (uint16_t)h);
    wr16(e + 16, 0u);                    /* count */
    (void)send_all(fd, e, 32u);
}

static void send_notify(int fd, uint8_t type, uint8_t detail, uint32_t state,
                        int32_t x, int32_t y)
{
    uint8_t e[32];
    ev_base(e, type, detail);
    wr32(e + 4,  g_time);                /* time */
    wr32(e + 8,  X11_ROOT_ID);           /* root */
    wr32(e + 12, g_client_win);          /* event window */
    wr32(e + 16, 0u);                    /* child */
    wr16(e + 20, (uint16_t)x);           /* root-x */
    wr16(e + 22, (uint16_t)y);           /* root-y */
    wr16(e + 24, (uint16_t)x);           /* event-x */
    wr16(e + 26, (uint16_t)y);           /* event-y */
    wr16(e + 28, (uint16_t)state);       /* state */
    e[30] = 1u;                          /* same-screen: True */
    (void)send_all(fd, e, 32u);
    g_time++;
}

static void send_destroy(int fd, uint32_t win)
{
    uint8_t e[32];
    ev_base(e, X11_EV_DestroyNotify, 0u);
    wr32(e + 4, win);                    /* event */
    wr32(e + 8, win);                    /* window */
    (void)send_all(fd, e, 32u);
}

/* -------------------------------------------------------------------------- */
/* 窗口 / GC 表查询                                                            */
/* -------------------------------------------------------------------------- */
static x11_win_t *win_find(uint32_t wid)
{
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++) {
        if (g_wins[i].used && g_wins[i].wid == wid) return &g_wins[i];
    }
    return 0;
}

static x11_win_t *win_alloc(uint32_t wid)
{
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++) {
        if (!g_wins[i].used) {
            g_wins[i].used = 1u;
            g_wins[i].wid = wid;
            g_wins[i].mapped = 0;
            g_wins[i].x = 0; g_wins[i].y = 0;
            g_wins[i].w = 0; g_wins[i].h = 0;
            return &g_wins[i];
        }
    }
    return 0;
}

static x11_gc_t *gc_find(uint32_t gc)
{
    for (uint32_t i = 0; i < MAX_GC_SLOTS; i++) {
        if (g_gcs[i].used && g_gcs[i].gc == gc) return &g_gcs[i];
    }
    return 0;
}

static x11_gc_t *gc_alloc(uint32_t gc)
{
    for (uint32_t i = 0; i < MAX_GC_SLOTS; i++) {
        if (!g_gcs[i].used) {
            g_gcs[i].used = 1u;
            g_gcs[i].gc = gc;
            g_gcs[i].fg = 0x00FFFFFFu;
            return &g_gcs[i];
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* 协议画面合成：PutImage BGRX -> ARGB8888 表面写入（带裁剪）                  */
/* -------------------------------------------------------------------------- */
static void putimage_blit(skygui_win_t *win, const uint8_t *pix,
                          int32_t dx, int32_t dy, int32_t w, int32_t h)
{
    if (!win || !win->open) return;
    int32_t sw = (int32_t)win->info.width;
    int32_t sh = (int32_t)win->info.height;
    int32_t st = (int32_t)(win->info.pitch / 4u);
    uint32_t *base = (uint32_t *)(uintptr_t)win->info.surface_va;

    int32_t x0 = dx < 0 ? 0 : dx;
    int32_t y0 = dy < 0 ? 0 : dy;
    int32_t x1 = dx + w; if (x1 > sw) x1 = sw;
    int32_t y1 = dy + h; if (y1 > sh) y1 = sh;
    if (x0 >= x1 || y0 >= y1) return;

    for (int32_t sy = y0; sy < y1; sy++) {
        int32_t src_y = sy - dy;
        for (int32_t sx = x0; sx < x1; sx++) {
            int32_t src_x = sx - dx;
            const uint8_t *sp = pix + ((size_t)src_y * (size_t)w +
                                       (size_t)src_x) * 4u;
    uint32_t b = sp[0], g = sp[1], r = sp[2];
            base[(size_t)sy * (size_t)st + (size_t)sx] =
                0xFF000000u | (r << 16) | (g << 8) | b;
        }
    }
    win->dirty_full = 1;
    win->dirty_y0 = 0;
    win->dirty_y1 = 0;
}

/* -------------------------------------------------------------------------- */
/* 状态渲染：标题栏 + 鼠标坐标 / 按键状态（skygui_text 点阵）                 */
/* -------------------------------------------------------------------------- */
static void render_status(skygui_win_t *win, int32_t mx, int32_t my,
                         uint32_t buttons)
{
    char buf[24];
    if (!win || !win->open) return;

    skygui_fill_rect(win, 0, 0, 560, 20, 0xFF16283Fu);
    skygui_text(win, 8, 6, "X11 server - Skyline", 0xFFE8EEF5u, 0, 1);

    skygui_text(win, 8, 30, "X:", 0xFF9FB4C8u, 0, 1);
    /* 坐标转十进制 */
    int32_t v = mx; int p = 0; char tmp[12];
    if (v < 0) { buf[p++] = '-'; v = -v; }
    if (v == 0) tmp[p++] = '0';
    while (v > 0) { tmp[p++] = (char)('0' + (v % 10)); v /= 10; }
    int q = 2;
    while (p > 0) buf[q++] = tmp[--p];
    buf[q] = '\0';
    skygui_text(win, 24, 30, buf, 0xFFE8EEF5u, 0, 1);

    skygui_text(win, 72, 30, "Y:", 0xFF9FB4C8u, 0, 1);
    v = my; p = 0;
    if (v < 0) { buf[p++] = '-'; v = -v; }
    if (v == 0) tmp[p++] = '0';
    while (v > 0) { tmp[p++] = (char)('0' + (v % 10)); v /= 10; }
    q = 9;
    while (p > 0) buf[q++] = tmp[--p];
    buf[q] = '\0';
    skygui_text(win, 88, 30, buf, 0xFFE8EEF5u, 0, 1);

    skygui_text(win, 140, 30,
                (buttons & SKYGUI_BTN_LEFT)   ? "L" : "-", 0xFFE8EEF5u, 0, 1);
    skygui_text(win, 160, 30,
                (buttons & SKYGUI_BTN_MIDDLE) ? "M" : "-", 0xFFE8EEF5u, 0, 1);
    skygui_text(win, 180, 30,
                (buttons & SKYGUI_BTN_RIGHT)  ? "R" : "-", 0xFFE8EEF5u, 0, 1);
}

/* -------------------------------------------------------------------------- */
/* 单条请求解析与执行；返回 0 继续，1 断开连接。                              */
/* -------------------------------------------------------------------------- */
static int handle_request(int fd, skygui_win_t *win, const uint8_t *buf,
                          size_t total, int *done)
{
    uint8_t  op    = buf[0];
    uint8_t  b1    = buf[1];
    uint16_t words = rd16(buf + 2);
    (void)b1;

    switch (op) {
    case 1u: { /* CreateWindow */
        if (total < 32u) return 1;
        uint32_t wid    = rd32(buf + 4);
        int32_t  x      = (int16_t)rd16(buf + 12);
        int32_t  y      = (int16_t)rd16(buf + 14);
        int32_t  w      = (int16_t)rd16(buf + 16);
        int32_t  h      = (int16_t)rd16(buf + 18);
        uint32_t vmask  = rd32(buf + 28);
        uint32_t values_off = 32u;

        /* 跳过 value-mask 对应的每个 CARD32 值（未知位不报错）。 */
        for (uint32_t bit = 0u; bit < 32u; bit++) {
            if (vmask & (1u << bit)) values_off += 4u;
        }
        (void)values_off;

        x11_win_t *wn = win_find(wid);
        if (!wn) wn = win_alloc(wid);
        if (wn) {
            wn->x = x; wn->y = y; wn->w = w; wn->h = h;
            wn->mapped = 0;
        }
        if (g_client_win == 0u) g_client_win = wid;
        return 0;
    }

    case 8u: { /* MapWindow */
        if (total < 8u) return 1;
        uint32_t wid = rd32(buf + 4);
        x11_win_t *wn = win_find(wid);
        int32_t ew = 560, eh = 360, ex = 0, ey = 0;
        if (wn) {
            wn->mapped = 1;
            g_client_win = wid;
            ex = wn->x; ey = wn->y;
            ew = wn->w > 0 ? wn->w : 560;
            eh = wn->h > 0 ? wn->h : 360;
        }
        send_expose(fd, wid, ex, ey, ew, eh);
        log_str("[x11srv] window mapped\n");
        return 0;
    }

    case 4u: { /* DestroyWindow */
        if (total < 8u) return 1;
        uint32_t wid = rd32(buf + 4);
        send_destroy(fd, wid);
    *done = 1;
        return 0;
    }

    case 55u: { /* CreateGC */
        if (total < 16u) return 1;
        uint32_t gc    = rd32(buf + 4);
        uint32_t vmask = rd32(buf + 12);
        uint32_t voff  = 16u;
        uint32_t fg    = 0x00FFFFFFu;

        for (uint32_t bit = 0u; bit < 32u; bit++) {
            if (!(vmask & (1u << bit))) continue;
            uint32_t val = rd32(buf + voff);
            voff += 4u;
            if ((1u << bit) == GC_Foreground) fg = val;  /* GCForeground */
        }
        x11_gc_t *g = gc_find(gc);
        if (!g) g = gc_alloc(gc);
        if (g) g->fg = fg;
        return 0;
    }

    case 60u: { /* FreeGC */
        if (total < 8u) return 1;
        /* 释放由服务端回收，v1 忽略。 */
        return 0;
    }

    case 70u: { /* PolyFillRectangle */
        if (total < 12u) return 1;
        uint32_t gc = rd32(buf + 8);
        int32_t nrect = (int32_t)words - 3;
        if (nrect < 0) return 1;
        x11_gc_t *g = gc_find(gc);
        uint32_t argb = g ? (0xFF000000u | g->fg) : 0xFFFFFFFFu;

        const uint8_t *rp = buf + 12u;
        for (int32_t i = 0; i < nrect; i++) {
            int32_t rx = (int16_t)rd16(rp + 0);
            int32_t ry = (int16_t)rd16(rp + 2);
            int32_t rw = (int16_t)rd16(rp + 4);
            int32_t rh = (int16_t)rd16(rp + 6);
            skygui_fill_rect(win, rx, ry, rw, rh, argb);
            rp += 8u;
        }
        skygui_commit(win);
        return 0;
    }

    case 72u: { /* PutImage (ZPixmap) */
        if (total < 24u) return 1;
        int32_t pw = (int16_t)rd16(buf + 12);
        int32_t ph = (int16_t)rd16(buf + 14);
        int32_t px = (int16_t)rd16(buf + 16);
        int32_t py = (int16_t)rd16(buf + 18);
        if (pw <= 0 || ph <= 0) return 0;
        size_t nbytes = (size_t)pw * (size_t)ph * 4u;
        if (24u + nbytes > total) return 1;
        putimage_blit(win, buf + 24u, px, py, pw, ph);
        skygui_commit(win);
        log_str("[x11srv] putimage\n");
        return 0;
    }

    default: {
        log_str("[x11srv] unsupported op=");
        log_hex(op);
        log_str("\n");
        return 0;
    }
    }
}

static int process_requests(int fd, skygui_win_t *win, int *done)
{
    while (g_rx_len >= 4u) {
        uint16_t words = rd16(g_rx + 2);
        if (words < 1u) return 1;                 /* 非法长度：断开 */
        size_t total = (size_t)words * 4u;
        if (total > RX_CAP) return 1;             /* 超缓冲：拒绝并清理 */
        if (total > g_rx_len) break;              /* 等待剩余字节 */

        int rc = handle_request(fd, win, g_rx, total, done);
        if (rc != 0) return 1;

        g_rx_len -= total;
        if (g_rx_len > 0u) xmemmove(g_rx, g_rx + total, g_rx_len);
        g_seq++;
        if (*done) return 0;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* skygui 输入 -> X11 事件转换                                                 */
/* -------------------------------------------------------------------------- */
static uint32_t state_from_buttons(uint32_t buttons)
{
    uint32_t state = 0u;
    if (buttons & SKYGUI_BTN_LEFT)   state |= X11_MASK_Btn1;
    if (buttons & SKYGUI_BTN_MIDDLE) state |= X11_MASK_Btn2;
    if (buttons & SKYGUI_BTN_RIGHT)  state |= X11_MASK_Btn3;
    return state;
}

static uint8_t skygui_bit_to_x11(uint32_t bit)
{
    if (bit & SKYGUI_BTN_LEFT)   return X11_BTN_LEFT;
    if (bit & SKYGUI_BTN_MIDDLE) return X11_BTN_MIDDLE;
    if (bit & SKYGUI_BTN_RIGHT)  return X11_BTN_RIGHT;
    return 0u;
}

static void pump_input(int fd, skygui_win_t *win, int *done)
{
    skygui_event_t ev;
    int32_t last_x = 0, last_y = 0;
    uint32_t last_buttons = 0u;

    while (skygui_poll(win, &ev) == 1) {
        last_x = ev.x;
        last_y = ev.y;
        last_buttons = ev.buttons;

    switch (ev.type) {
    case SKYGUI_EV_MOUSE_MOVE:
        send_notify(fd, X11_EV_MotionNotify, 0u,
                    state_from_buttons(ev.buttons), ev.x, ev.y);
        break;

    case SKYGUI_EV_MOUSE_DOWN: {
        uint32_t newly = ev.buttons & ~g_prev_buttons;
        uint8_t btn = skygui_bit_to_x11(newly);
        if (btn != 0u)
            send_notify(fd, X11_EV_ButtonPress, btn,
                        state_from_buttons(ev.buttons), ev.x, ev.y);
        break;
    }

    case SKYGUI_EV_MOUSE_UP: {
        uint32_t released = g_prev_buttons & ~ev.buttons;
        uint8_t btn = skygui_bit_to_x11(released);
        if (btn != 0u)
            send_notify(fd, X11_EV_ButtonRelease, btn,
                        state_from_buttons(ev.buttons), ev.x, ev.y);
        break;
    }

    case SKYGUI_EV_WHEEL: {
        uint8_t btn = (ev.wheel > 0) ? X11_BTN_WHEEL_DOWN : X11_BTN_WHEEL_UP;
        send_notify(fd, X11_EV_ButtonPress, btn,
                    state_from_buttons(ev.buttons), ev.x, ev.y);
        send_notify(fd, X11_EV_ButtonRelease, btn,
                    state_from_buttons(ev.buttons), ev.x, ev.y);
        break;
    }

    case SKYGUI_EV_KEY_DOWN: {
        uint8_t detail = (ev.keycode >= SKYGUI_KEY_SPECIAL_BASE)
                         ? 0xFEu : (uint8_t)(ev.keycode & 0xFFu);
        send_notify(fd, X11_EV_KeyPress, detail, 0u, ev.x, ev.y);
        break;
    }

    case SKYGUI_EV_KEY_UP: {
        uint8_t detail = (ev.keycode >= SKYGUI_KEY_SPECIAL_BASE)
                         ? 0xFEu : (uint8_t)(ev.keycode & 0xFFu);
        send_notify(fd, X11_EV_KeyRelease, detail, 0u, ev.x, ev.y);
        break;
    }

    case SKYGUI_EV_CLOSE:
        *done = 1;
        break;

    default:
        break;
    }
    g_prev_buttons = ev.buttons;
    }

    /* 输入后局部刷新状态条（坐标 / 按键）。 */
    if (last_buttons != 0u || last_x != 0 || last_y != 0) {
        render_status(win, last_x, last_y, last_buttons);
        skygui_commit(win);
    }
}

/* -------------------------------------------------------------------------- */
/* 握手：读取 12 字节 Setup 请求，回 Setup 成功回复。                          */
/* -------------------------------------------------------------------------- */
static int read_exact(int fd, uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        long n = lx_sys3(LX_NR_read, (uint64_t)fd,
                         (uint64_t)(uintptr_t)(buf + off),
                         (uint64_t)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int do_handshake(int fd)
{
    uint8_t req[12];
    if (read_exact(fd, req, 12u) != 0) return -1;
    if (req[0] != 0x6Cu) return -1;          /* 仅支持 little-endian 客户端 */

    uint8_t reply[256];
    size_t rlen = build_setup_reply(reply);
    if (send_all(fd, reply, rlen) != 0) return -1;
    log_str("[x11srv] setup sent\n");
    return 0;
}

/* -------------------------------------------------------------------------- */
/* 主流程                                                                      */
/* -------------------------------------------------------------------------- */
static int srv_main(void)
{
    static const char kSockPath[] = "/tmp/.X11-unix/X0";
    struct { uint16_t family; char path[108]; } addr;

    xmemset(&addr, 0, sizeof(addr));
    addr.family = AF_UNIX;
    xmemcpy(addr.path, kSockPath, xstrlen(kSockPath) + 1u);
    size_t addrlen = 2u + xstrlen(kSockPath) + 1u;

    skygui_win_t win;
    int done = 0;

    int32_t lfd = (int32_t)lx_sys3(LX_NR_socket, AF_UNIX, SOCK_STREAM, 0u);
    if (lfd < 0) {
        log_str("[x11srv] socket failed\n");
        return 1;
    }
    long rc = lx_sys3(LX_NR_bind, (uint64_t)lfd,
                     (uint64_t)(uintptr_t)&addr, (uint64_t)addrlen);
    if (rc < 0) {
        log_str("[x11srv] bind failed\n");
        return 1;
    }
    rc = lx_sys3(LX_NR_listen, (uint64_t)lfd, 1u, 0u);
    if (rc < 0) {
        log_str("[x11srv] listen failed\n");
        return 1;
    }
    log_str("[x11srv] listening\n");

    /* 先创建 skygui 窗口并出首帧，保证 desktop 可枚举显示。 */
    rc = skygui_open(&win, 560u, 360u, "X11 - x11_demo");
    if (rc < 0) {
        log_str("[x11srv] skygui open failed\n");
        return 1;
    }
    skygui_clear(&win, 0xFF0A1626u);
    render_status(&win, 0, 0, 0u);
    skygui_text(&win, 16, 120, "Waiting for X11 client ...",
                0xFF7E93A8u, 0, 1);
    skygui_commit(&win);

    log_str("[x11srv] listening\n");

    int32_t cfd = -1;

    while (!done) {
        struct lx_pollfd fds[2];
        fds[0].fd = lfd; fds[0].events = (int16_t)POLLIN; fds[0].revents = 0;
        int32_t nfds = 1;
        if (cfd >= 0) {
            fds[1].fd = cfd;
            fds[1].events = (int16_t)POLLIN;
            fds[1].revents = 0;
            nfds = 2;
        }

        long pr = lx_sys6(LX_NR_poll, (uint64_t)(uintptr_t)fds,
                          (uint64_t)nfds, 100u, 0, 0, 0);
        if (pr < 0) { lx_sys3(LX_NR_sched_yield, 0, 0, 0); continue; }

        /* 监听套接字：接纳新连接（v1 单客户端）。 */
        if ((fds[0].revents & (int16_t)POLLIN) && cfd < 0) {
            int32_t nfd = (int32_t)lx_sys3(LX_NR_accept, (uint64_t)lfd, 0u, 0u);
            if (nfd >= 0) {
                cfd = nfd;
                g_rx_len = 0u;
                log_str("[x11srv] client connected\n");
                if (do_handshake(cfd) != 0) {
                    (void)lx_sys3(LX_NR_close, (uint64_t)cfd, 0, 0);
                    cfd = -1;
                }
                /* fds[1] 本轮尚未参与 poll，重新进入循环后再监听 cfd。 */
                continue;
            }
        }

        if (cfd < 0) continue;

        if (fds[1].revents & (int16_t)(POLLERR | POLLHUP)) {
            done = 1;
            break;
        }

        if (fds[1].revents & (int16_t)POLLIN) {
            size_t room = RX_CAP - g_rx_len;
            long n = lx_sys3(LX_NR_read, (uint64_t)cfd,
                             (uint64_t)(uintptr_t)(g_rx + g_rx_len),
                             (uint64_t)room);
            if (n <= 0) { done = 1; break; }
            g_rx_len += (size_t)n;
            if (process_requests(cfd, &win, &done) != 0) { done = 1; break; }
        }

        pump_input(cfd, &win, &done);
    }

    log_str("[x11srv] done\n");
    if (cfd >= 0) (void)lx_sys3(LX_NR_close, (uint64_t)cfd, 0, 0);
    (void)lx_sys3(LX_NR_close, (uint64_t)lfd, 0, 0);
    skygui_close(&win);
    return 0;
}

__attribute__((noreturn, force_align_arg_pointer))
void _start(void)
{
    int code = srv_main();
    (void)lx_sys6(LX_NR_exit, (uint64_t)(uint32_t)code, 0, 0, 0, 0, 0);
    for (;;) { }
}
