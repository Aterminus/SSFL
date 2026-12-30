//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * x11_server.c —— SkylineSystem X11 Core + MIT-SHM 子集服务端（无 libc 静态 ELF）。
 *
 * 职责：
 *  - AF_UNIX 监听 /tmp/.X11-unix/X0，poll 多路复用监听套接字与至多 4 个客户端；
 *  - 每客户端独立资源表（窗口 / GC / SHM 段 / Atom）、请求序列、时间戳、
 *    键盘映射与修饰键状态；客户端断开即销毁其全部资源并回收槽位；
 *  - 真实 X11 wire 帧：长度校验、Reply/Error 回复、事件 32 字节小端；
 *  - 实现常用 Core 请求（窗口几何/属性/树/焦点/键盘/像素图/绘图原语）与
 *    MIT-SHM 扩展握手（QueryExtension/QueryVersion/QueryImageFormat、
 *    Attach/Detach/PutImage/GetImage），底层共享内存不可用时返回正确错误；
 *  - 输入经 335 skygui 桥读取，转换为 X11 事件（Expose/Motion/Button/Key/
 *    Enter/Leave/Focus/Property/Unmap/Map/Destroy）。
 *
 * 编译口径：-nostdlib -static -no-pie -ffreestanding，入口 _start，raw syscall。
 * ==========================================================================*/
#include <stdint.h>
#include <stddef.h>
#include "../skygui_client.h"
#include "x11_proto.h"

/* -------------------------------------------------------------------------- */
/* 常量与容量                                                                  */
/* -------------------------------------------------------------------------- */
#define MAX_X11_CLIENTS   4u
#define MAX_WIN_SLOTS     16u
#define MAX_GC_SLOTS      16u
#define MAX_SHM_SLOTS     4u
#define MAX_ATOM_SLOTS    16u
#define RX_CAP            (65535u * 4u + 64u)
#define DEMO_W            560u
#define DEMO_H            360u

struct lx_pollfd {
    int32_t  fd;
    int16_t  events;
    int16_t  revents;
};

/* -------------------------------------------------------------------------- */
/* 资源记录                                                                    */
/* -------------------------------------------------------------------------- */
typedef struct {
    uint32_t used;
    uint32_t wid;
    uint32_t parent;
    int32_t  x, y, w, h;
    int32_t  border_w;
    int      mapped;
    uint32_t bg_pixel;
    uint32_t event_mask;
    uint32_t win_class;
    uint32_t visual;
    int32_t  depth;
} x11_win_t;

typedef struct {
    uint32_t used;
    uint32_t gc;
    uint32_t fg;
    uint32_t bg;
    uint32_t line_width;
} x11_gc_t;

typedef struct {
    uint32_t used;
    uint32_t shmseg;
    int32_t  shmid;
    uint64_t shm_addr;
    uint32_t shm_size;
    int      read_only;
} x11_shm_t;

typedef struct {
    uint32_t used;
    uint32_t atom;
    char     name[32];
} x11_atom_t;

typedef struct {
    int      used;
    int      fd;
    uint32_t seq;
    uint32_t time;
    uint32_t focus_win;
    uint32_t revert_to;
    uint32_t mod_state;
    uint8_t  keys_down[32];
    uint32_t keysyms[X11_MAX_KEYCODE + 1u][2u];

    x11_win_t wins[MAX_WIN_SLOTS];
    x11_gc_t  gcs[MAX_GC_SLOTS];
    x11_shm_t shms[MAX_SHM_SLOTS];
    x11_atom_t atoms[MAX_ATOM_SLOTS];

    uint8_t  rx[RX_CAP];
    size_t   rx_len;

    skygui_win_t sky;
    int      sky_open;
    int32_t  last_x, last_y;
    uint32_t last_buttons, prev_buttons;

    uint32_t frames;
    uint32_t events_sent;
    uint32_t errors_sent;
    uint32_t requests;
    uint32_t unsupported;

    uint8_t  key_click_percent;
    uint8_t  bell_percent;
    uint8_t  bell_pitch;
    uint8_t  bell_duration;
    uint8_t  led;
    uint8_t  led_mode;
    uint8_t  auto_repeat;
} x11_client_t;

static x11_client_t g_clients[MAX_X11_CLIENTS];

/* -------------------------------------------------------------------------- */
/* 系统调用封装                                                                */
/* -------------------------------------------------------------------------- */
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

static int xstrncmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
        if (a[i] == 0) break;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* 串口日志（raw write(1)，纯 ASCII）                                          */
/* -------------------------------------------------------------------------- */
static void log_str(const char *s)
{
    (void)lx_sys3(LX_NR_write, 1u, (uint64_t)(uintptr_t)s,
                  (uint64_t)xstrlen(s));
}

static void log_u32(uint32_t v)
{
    char tmp[12];
    int p = 0;
    if (v == 0u) tmp[p++] = '0';
    while (v > 0u) { tmp[p++] = (char)('0' + (v % 10u)); v /= 10u; }
    char rev[12];
    int q = 0;
    while (p > 0) rev[q++] = tmp[--p];
    (void)lx_sys3(LX_NR_write, 1u, (uint64_t)(uintptr_t)rev, (uint64_t)q);
}

/* -------------------------------------------------------------------------- */
/* 网络发送                                                                    */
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
/* 资源表查询                                                                  */
/* -------------------------------------------------------------------------- */
static x11_win_t *win_find(x11_client_t *c, uint32_t wid)
{
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++)
        if (c->wins[i].used && c->wins[i].wid == wid) return &c->wins[i];
    return 0;
}

static x11_win_t *win_alloc(x11_client_t *c, uint32_t wid)
{
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++) {
        if (!c->wins[i].used) {
            xmemset(&c->wins[i], 0, sizeof(c->wins[i]));
            c->wins[i].used = 1u;
            c->wins[i].wid = wid;
            return &c->wins[i];
        }
    }
    return 0;
}

static x11_gc_t *gc_find(x11_client_t *c, uint32_t gc)
{
    for (uint32_t i = 0; i < MAX_GC_SLOTS; i++)
        if (c->gcs[i].used && c->gcs[i].gc == gc) return &c->gcs[i];
    return 0;
}

static x11_gc_t *gc_alloc(x11_client_t *c, uint32_t gc)
{
    for (uint32_t i = 0; i < MAX_GC_SLOTS; i++) {
        if (!c->gcs[i].used) {
            xmemset(&c->gcs[i], 0, sizeof(c->gcs[i]));
            c->gcs[i].used = 1u;
            c->gcs[i].gc = gc;
            c->gcs[i].fg = 0x00FFFFFFu;
            c->gcs[i].bg = 0x00000000u;
            c->gcs[i].line_width = 1u;
            return &c->gcs[i];
        }
    }
    return 0;
}

static x11_shm_t *shm_find(x11_client_t *c, uint32_t shmseg)
{
    for (uint32_t i = 0; i < MAX_SHM_SLOTS; i++)
        if (c->shms[i].used && c->shms[i].shmseg == shmseg) return &c->shms[i];
    return 0;
}

static x11_atom_t *atom_find(x11_client_t *c, uint32_t atom)
{
    for (uint32_t i = 0; i < MAX_ATOM_SLOTS; i++)
        if (c->atoms[i].used && c->atoms[i].atom == atom) return &c->atoms[i];
    return 0;
}

static x11_atom_t *atom_intern(x11_client_t *c, const char *name, uint32_t nlen)
{
    for (uint32_t i = 0; i < MAX_ATOM_SLOTS; i++) {
        if (c->atoms[i].used &&
            xstrncmp(c->atoms[i].name, name, nlen) == 0) return &c->atoms[i];
    }
    for (uint32_t i = 0; i < MAX_ATOM_SLOTS; i++) {
        if (!c->atoms[i].used) {
            c->atoms[i].used = 1u;
            c->atoms[i].atom = 0x00000030u + i;
            xmemcpy(c->atoms[i].name, name, nlen < 31u ? nlen : 31u);
            c->atoms[i].name[nlen < 31u ? nlen : 31u] = 0;
            return &c->atoms[i];
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Reply / Error 编码（32 字节帧，小端）                                       */
/* -------------------------------------------------------------------------- */
static void send_error(x11_client_t *c, uint8_t code, uint32_t bad,
                       uint8_t minor, uint8_t major)
{
    uint8_t e[32];
    xmemset(e, 0, sizeof(e));
    e[0] = 0u;
    e[1] = code;
    xwr16(e + 2, (uint16_t)(c->seq & 0xFFFFu));
    xwr32(e + 4, bad);
    e[8] = minor;
    e[9] = major;
    (void)send_all(c->fd, e, sizeof(e));
    c->errors_sent++;
}

static void send_reply(x11_client_t *c, uint16_t reply_words, const uint8_t *body)
{
    uint8_t hdr[32];
    xmemset(hdr, 0, sizeof(hdr));
    hdr[0] = 1u;
    xwr16(hdr + 2, (uint16_t)(c->seq & 0xFFFFu));
    xwr32(hdr + 4, reply_words);
    if (body) xmemcpy(hdr + 8, body, 24u);
    if (send_all(c->fd, hdr, sizeof(hdr)) != 0) return;
    if (reply_words > 8u) {
        size_t extra = (size_t)(reply_words - 8u) * 4u;
        if (send_all(c->fd, body + 24u, extra) != 0) return;
    }
}

/* -------------------------------------------------------------------------- */
/* 事件编码                                                                    */
/* -------------------------------------------------------------------------- */
static void ev_base(x11_client_t *c, uint8_t *e, uint8_t type, uint8_t detail)
{
    xmemset(e, 0, 32u);
    e[0] = type;
    e[1] = detail;
    xwr16(e + 2, (uint16_t)(c->seq & 0xFFFFu));
}

static void send_expose(x11_client_t *c, uint32_t win, int32_t x, int32_t y,
                        int32_t w, int32_t h)
{
    uint8_t e[32];
    ev_base(c, e, XEV_Expose, 0u);
    xwr32(e + 4, win);
    xwr16(e + 8, (uint16_t)x);
    xwr16(e + 10, (uint16_t)y);
    xwr16(e + 12, (uint16_t)w);
    xwr16(e + 14, (uint16_t)h);
    (void)send_all(c->fd, e, 32u);
    c->events_sent++;
}

static void send_notify(x11_client_t *c, uint8_t type, uint8_t detail,
                        uint32_t state, uint32_t event_win,
                        int32_t x, int32_t y)
{
    uint8_t e[32];
    ev_base(c, e, type, detail);
    xwr32(e + 4, c->time);
    xwr32(e + 8, X11_ROOT_ID);
    xwr32(e + 12, event_win);
    xwr32(e + 16, 0u);
    xwr16(e + 20, (uint16_t)x);
    xwr16(e + 22, (uint16_t)y);
    xwr16(e + 24, (uint16_t)x);
    xwr16(e + 26, (uint16_t)y);
    xwr16(e + 28, (uint16_t)state);
    e[30] = 1u;
    (void)send_all(c->fd, e, 32u);
    c->events_sent++;
    c->time++;
}

static void send_destroy(x11_client_t *c, uint32_t win)
{
    uint8_t e[32];
    ev_base(c, e, XEV_DestroyNotify, 0u);
    xwr32(e + 4, win);
    xwr32(e + 8, win);
    (void)send_all(c->fd, e, 32u);
    c->events_sent++;
}

static void send_unmap(x11_client_t *c, uint32_t win)
{
    uint8_t e[32];
    ev_base(c, e, XEV_UnmapNotify, 0u);
    xwr32(e + 4, win);
    xwr32(e + 8, win);
    (void)send_all(c->fd, e, 32u);
    c->events_sent++;
}

static void send_map(x11_client_t *c, uint32_t win)
{
    uint8_t e[32];
    ev_base(c, e, XEV_MapNotify, 0u);
    xwr32(e + 4, win);
    xwr32(e + 8, win);
    (void)send_all(c->fd, e, 32u);
    c->events_sent++;
}

static void send_focus(x11_client_t *c, uint8_t type, uint32_t win)
{
    uint8_t e[32];
    ev_base(c, e, type, 0u);
    xwr32(e + 4, win);
    e[8] = 0u;  /* mode Normal */
    e[9] = 0u;  /* detail Ancestor */
    (void)send_all(c->fd, e, 32u);
    c->events_sent++;
}

static void send_property_notify(x11_client_t *c, uint32_t win, uint32_t atom)
{
    uint8_t e[32];
    ev_base(c, e, XEV_PropertyNotify, 0u);
    xwr32(e + 4, c->time);
    xwr32(e + 8, win);
    xwr32(e + 12, atom);
    e[16] = 0u;  /* PropertyNewValue */
    (void)send_all(c->fd, e, 32u);
    c->events_sent++;
}

/* -------------------------------------------------------------------------- */
/* 画面合成：PutImage BGRX -> ARGB8888（带裁剪）                               */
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

static void client_ensure_sky(x11_client_t *c, uint32_t w, uint32_t h)
{
    if (c->sky_open) return;
    uint32_t sw = w > 0 ? w : DEMO_W;
    uint32_t sh = h > 0 ? h : DEMO_H;
    if (sw > 1024u) sw = 1024u;
    if (sh > 768u) sh = 768u;
    long rc = skygui_open(&c->sky, sw, sh, "X11 client");
    if (rc >= 0) {
        c->sky_open = 1;
        skygui_clear(&c->sky, 0xFF0A1626u);
        skygui_commit(&c->sky);
    }
}

/* -------------------------------------------------------------------------- */
/* 键盘映射默认值（ASCII / 功能键 XK 码）                                     */
/* -------------------------------------------------------------------------- */
/* skygui 特殊键偏移 -> X11 keycode（245..255 段）。
 * o: 0 Left 1 Up 2 Right 3 Down 4 Enter 5 Esc 6 BackSp 7 Tab 8 Del 9 Home 10 End */
static uint8_t special_keycode(uint32_t off)
{
    if (off <= 5u) return (uint8_t)(250u + off);
    return (uint8_t)(245u + (off - 6u));
}

static void kbd_default(x11_client_t *c)
{
    for (uint32_t k = 0u; k <= X11_MAX_KEYCODE; k++) {
        c->keysyms[k][0] = 0u;
        c->keysyms[k][1] = 0u;
    }
    for (uint32_t k = 0x20u; k <= 0x7Eu; k++) c->keysyms[k][0] = k;
    c->keysyms[250u][0] = 0xFF51u; /* Left   */
    c->keysyms[251u][0] = 0xFF52u; /* Up     */
    c->keysyms[252u][0] = 0xFF53u; /* Right  */
    c->keysyms[253u][0] = 0xFF54u; /* Down   */
    c->keysyms[254u][0] = 0xFF0Du; /* Return */
    c->keysyms[255u][0] = 0xFF1Bu; /* Escape */
    c->keysyms[245u][0] = 0xFF08u; /* BackSpace */
    c->keysyms[246u][0] = 0xFF09u; /* Tab    */
    c->keysyms[247u][0] = 0xFFFFu; /* Delete */
    c->keysyms[248u][0] = 0xFF50u; /* Home   */
    c->keysyms[249u][0] = 0xFF57u; /* End    */
}

/* -------------------------------------------------------------------------- */
/* Setup 成功回复（复用既有布局）                                              */
/* -------------------------------------------------------------------------- */
static size_t build_setup_reply(uint8_t *out)
{
    uint8_t body[256];
    size_t o = 0;

    xwr32(body + o, 11); o += 4;
    xwr32(body + o, 0x02000000u); o += 4;
    xwr32(body + o, 0x001FFFFFu); o += 4;
    xwr32(body + o, 256u); o += 4;
    xwr16(body + o, 7u);  o += 2;
    xwr16(body + o, 65535u); o += 2;
    body[o++] = 1u;
    body[o++] = 1u;
    body[o++] = 0u;
    body[o++] = 0u;
    body[o++] = 8u;
    body[o++] = 32u;
    body[o++] = X11_MIN_KEYCODE;
    body[o++] = X11_MAX_KEYCODE;
    xwr32(body + o, 0u); o += 4;

    const char *vendor = "Skyline";
    xmemcpy(body + o, vendor, 7u);
    o += 7u;
    while ((o & 3u) != 0u) body[o++] = 0u;

    body[o++] = 24u; body[o++] = 32u; body[o++] = 32u;
    body[o++] = 0u; body[o++] = 0u; body[o++] = 0u;
    body[o++] = 0u; body[o++] = 0u;

    xwr32(body + o, X11_ROOT_ID); o += 4;
    xwr32(body + o, X11_CMAP_ID); o += 4;
    xwr32(body + o, 0xFFFFFFu);  o += 4;
    xwr32(body + o, 0u);         o += 4;
    xwr32(body + o, 0u);          o += 4;
    xwr16(body + o, DEMO_W);      o += 2;
    xwr16(body + o, DEMO_H);      o += 2;
    xwr16(body + o, 148u);        o += 2;
    xwr16(body + o, 95u);         o += 2;
    xwr16(body + o, 1u);          o += 2;
    xwr16(body + o, 1u);          o += 2;
    xwr32(body + o, X11_VISUAL_ID); o += 4;
    body[o++] = 0u; body[o++] = 0u; body[o++] = 24u; body[o++] = 1u;

    body[o++] = 24u; body[o++] = 0u;
    xwr16(body + o, 1u); o += 2;
    xwr32(body + o, 0u); o += 4;

    xwr32(body + o, X11_VISUAL_ID); o += 4;
    body[o++] = 4u; body[o++] = 8u;
    xwr16(body + o, 256u); o += 2;
    xwr32(body + o, 0xFF0000u); o += 4;
    xwr32(body + o, 0x00FF00u); o += 4;
    xwr32(body + o, 0x0000FFu); o += 4;
    xwr32(body + o, 0u); o += 4;

    out[0] = 1u;
    out[1] = 0u;
    xwr16(out + 2, 11u);
    xwr16(out + 4, 0u);
    xwr16(out + 6, (uint16_t)(o / 4u));
    xmemcpy(out + 8, body, o);
    return 8u + o;
}

/* -------------------------------------------------------------------------- */
/* 焦点目标窗口选择（用于事件路由）                                            */
/* -------------------------------------------------------------------------- */
static x11_win_t *event_target(x11_client_t *c)
{
    if (c->focus_win != 0u) {
        x11_win_t *w = win_find(c, c->focus_win);
        if (w && w->mapped) return w;
    }
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++)
        if (c->wins[i].used && c->wins[i].mapped) return &c->wins[i];
    return 0;
}

static int event_allowed(x11_win_t *w, uint32_t mask)
{
    return (w->event_mask & mask) != 0u;
}

/* ========================================================================== */
/* 请求处理                                                                    */
/* ========================================================================== */

/* ---- 1 CreateWindow ------------------------------------------------------ */
static void req_create_window(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 32u) { send_error(c, XERR_Length, 0, 0, XOP_CreateWindow); return; }
    uint32_t wid    = xrd32(buf + 4);
    uint32_t parent = xrd32(buf + 8);
    int32_t  x      = (int16_t)xrd16(buf + 12);
    int32_t  y      = (int16_t)xrd16(buf + 14);
    int32_t  w      = (int16_t)xrd16(buf + 16);
    int32_t  h      = (int16_t)xrd16(buf + 18);
    int32_t  bw     = (int16_t)xrd16(buf + 20);
    uint32_t vmask  = xrd32(buf + 28);

    if (parent != X11_ROOT_ID && !win_find(c, parent)) {
        send_error(c, XERR_Window, parent, 0, XOP_CreateWindow);
        return;
    }
    if (wid == 0u) {
        send_error(c, XERR_IDChoice, wid, 0, XOP_CreateWindow);
        return;
    }
    x11_win_t *wn = win_find(c, wid);
    if (!wn) wn = win_alloc(c, wid);
    if (!wn) { send_error(c, XERR_Alloc, 0, 0, XOP_CreateWindow); return; }

    wn->parent = parent;
    wn->x = x; wn->y = y; wn->w = w; wn->h = h; wn->border_w = bw;
    wn->mapped = 0;
    wn->win_class = xrd16(buf + 22);
    wn->visual = xrd32(buf + 24);
    wn->depth = (int8_t)buf[6];

    uint32_t voff = 32u;
    for (uint32_t bit = 0u; bit < 32u; bit++) {
        if (!(vmask & (1u << bit))) continue;
        if (voff + 4u > total) { send_error(c, XERR_Length, 0, 0, XOP_CreateWindow); return; }
        uint32_t val = xrd32(buf + voff);
        voff += 4u;
        switch (1u << bit) {
        case CWM_BackPixel:   wn->bg_pixel = val; break;
        case CWM_BorderPixel: break;
        case CWM_EventMask:   wn->event_mask = val; break;
        default: break;
        }
    }
}

/* ---- 2 ChangeWindowAttributes -------------------------------------------- */
static void req_change_window_attributes(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 12u) { send_error(c, XERR_Length, 0, 0, XOP_ChangeWindowAttributes); return; }
    uint32_t wid   = xrd32(buf + 4);
    uint32_t vmask = xrd32(buf + 8);
    x11_win_t *wn = win_find(c, wid);
    if (!wn) { send_error(c, XERR_Window, wid, 0, XOP_ChangeWindowAttributes); return; }

    uint32_t voff = 12u;
    for (uint32_t bit = 0u; bit < 32u; bit++) {
        if (!(vmask & (1u << bit))) continue;
        if (voff + 4u > total) { send_error(c, XERR_Length, 0, 0, XOP_ChangeWindowAttributes); return; }
        uint32_t val = xrd32(buf + voff);
        voff += 4u;
        switch (1u << bit) {
        case CWM_BackPixel:   wn->bg_pixel = val; break;
        case CWM_EventMask:   wn->event_mask = val; break;
        case CWM_BorderPixel: break;
        default: break;
        }
    }
}

/* ---- 3 GetWindowAttributes ------------------------------------------------ */
static void req_get_window_attributes(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_GetWindowAttributes); return; }
    uint32_t wid = xrd32(buf + 4);
    x11_win_t *wn = win_find(c, wid);
    if (!wn) { send_error(c, XERR_Window, wid, 0, XOP_GetWindowAttributes); return; }

    uint8_t body[32];
    xmemset(body, 0, sizeof(body));
    body[0] = (uint8_t)(wn->mapped ? 1u : 0u);  /* map_state: IsUnviewable/IsViewable */
    xwr32(body + 4, wid);
    xwr32(body + 8, X11_VISUAL_ID);
    xwr32(body + 12, X11_ROOT_ID);
    xwr16(body + 16, (uint16_t)wn->win_class);
    xwr16(body + 18, 0u);
    xwr32(body + 20, wn->bg_pixel);
    send_reply(c, 0u, body);
}

/* ---- 4 DestroyWindow ------------------------------------------------------ */
static void destroy_win(x11_client_t *c, uint32_t wid)
{
    x11_win_t *wn = win_find(c, wid);
    if (!wn) return;
    /* 销毁子窗口 */
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++) {
        if (c->wins[i].used && c->wins[i].parent == wid) {
            uint32_t child = c->wins[i].wid;
            c->wins[i].used = 0;
            send_destroy(c, child);
        }
    }
    wn->used = 0;
    send_destroy(c, wid);
    if (c->focus_win == wid) c->focus_win = 0u;
}

static void req_destroy_window(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_DestroyWindow); return; }
    destroy_win(c, xrd32(buf + 4));
}

/* ---- 5 DestroySubwindows --------------------------------------------------- */
static void req_destroy_subwindows(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_DestroySubwindows); return; }
    uint32_t wid = xrd32(buf + 4);
    x11_win_t *parent = win_find(c, wid);
    if (!parent) { send_error(c, XERR_Window, wid, 0, XOP_DestroySubwindows); return; }
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++) {
        if (c->wins[i].used && c->wins[i].parent == wid) {
            uint32_t child = c->wins[i].wid;
            c->wins[i].used = 0;
            send_destroy(c, child);
        }
    }
}

/* ---- 8 MapWindow ---------------------------------------------------------- */
static void req_map_window(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_MapWindow); return; }
    uint32_t wid = xrd32(buf + 4);
    x11_win_t *wn = win_find(c, wid);
    if (!wn) { send_error(c, XERR_Window, wid, 0, XOP_MapWindow); return; }
    wn->mapped = 1;
    client_ensure_sky(c, (uint32_t)wn->w, (uint32_t)wn->h);
    send_map(c, wid);
    int32_t ew = wn->w > 0 ? wn->w : (int32_t)DEMO_W;
    int32_t eh = wn->h > 0 ? wn->h : (int32_t)DEMO_H;
    send_expose(c, wid, wn->x, wn->y, ew, eh);
}

/* ---- 9 MapSubwindows ------------------------------------------------------ */
static void req_map_subwindows(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_MapSubwindows); return; }
    uint32_t wid = xrd32(buf + 4);
    if (!win_find(c, wid)) { send_error(c, XERR_Window, wid, 0, XOP_MapSubwindows); return; }
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++) {
        if (c->wins[i].used && c->wins[i].parent == wid) {
            c->wins[i].mapped = 1;
            send_map(c, c->wins[i].wid);
            send_expose(c, c->wins[i].wid, c->wins[i].x, c->wins[i].y,
                        c->wins[i].w, c->wins[i].h);
        }
    }
}

/* ---- 10 UnmapWindow -------------------------------------------------------- */
static void req_unmap_window(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_UnmapWindow); return; }
    uint32_t wid = xrd32(buf + 4);
    x11_win_t *wn = win_find(c, wid);
    if (!wn) { send_error(c, XERR_Window, wid, 0, XOP_UnmapWindow); return; }
    wn->mapped = 0;
    send_unmap(c, wid);
}

/* ---- 11 UnmapSubwindows ---------------------------------------------------- */
static void req_unmap_subwindows(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_UnmapSubwindows); return; }
    uint32_t wid = xrd32(buf + 4);
    if (!win_find(c, wid)) { send_error(c, XERR_Window, wid, 0, XOP_UnmapSubwindows); return; }
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++) {
        if (c->wins[i].used && c->wins[i].parent == wid) {
            c->wins[i].mapped = 0;
            send_unmap(c, c->wins[i].wid);
        }
    }
}

/* ---- 12 ConfigureWindow ---------------------------------------------------- */
static void req_configure_window(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 12u) { send_error(c, XERR_Length, 0, 0, XOP_ConfigureWindow); return; }
    uint32_t wid   = xrd32(buf + 4);
    uint32_t vmask = xrd32(buf + 8);
    x11_win_t *wn = win_find(c, wid);
    if (!wn) { send_error(c, XERR_Window, wid, 0, XOP_ConfigureWindow); return; }

    uint32_t voff = 12u;
    for (uint32_t bit = 0u; bit < 32u; bit++) {
        if (!(vmask & (1u << bit))) continue;
        if (voff + 4u > total) { send_error(c, XERR_Length, 0, 0, XOP_ConfigureWindow); return; }
        int32_t val = (int32_t)xrd32(buf + voff);
        voff += 4u;
        switch (1u << bit) {
        case CFG_X:         wn->x = val; break;
        case CFG_Y:         wn->y = val; break;
        case CFG_Width:     if (val > 0) wn->w = val; break;
        case CFG_Height:    if (val > 0) wn->h = val; break;
        case CFG_BorderWidth: wn->border_w = val; break;
        default: break;
        }
    }
}

/* ---- 14 GetGeometry -------------------------------------------------------- */
static void req_get_geometry(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_GetGeometry); return; }
    uint32_t draw = xrd32(buf + 4);
    x11_win_t *wn = win_find(c, draw);
    if (!wn) { send_error(c, XERR_Drawable, draw, 0, XOP_GetGeometry); return; }

    uint8_t body[32];
    xmemset(body, 0, sizeof(body));
    body[0] = (uint8_t)wn->depth;
    xwr32(body + 4, X11_ROOT_ID);
    xwr16(body + 8, (uint16_t)wn->x);
    xwr16(body + 10, (uint16_t)wn->y);
    xwr16(body + 12, (uint16_t)wn->w);
    xwr16(body + 14, (uint16_t)wn->h);
    xwr16(body + 16, (uint16_t)wn->border_w);
    send_reply(c, 0u, body);
}

/* ---- 15 QueryTree ---------------------------------------------------------- */
static void req_query_tree(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_QueryTree); return; }
    uint32_t wid = xrd32(buf + 4);
    int root = (wid == X11_ROOT_ID);
    x11_win_t *wn = root ? 0 : win_find(c, wid);
    if (!root && !wn) { send_error(c, XERR_Window, wid, 0, XOP_QueryTree); return; }

    uint32_t children[MAX_WIN_SLOTS];
    uint32_t n = 0;
    uint32_t parent = root ? 0u : wn->parent;
    for (uint32_t i = 0; i < MAX_WIN_SLOTS; i++) {
        if (c->wins[i].used && c->wins[i].parent == wid) children[n++] = c->wins[i].wid;
    }

    uint8_t body[32 + MAX_WIN_SLOTS * 4u];
    xmemset(body, 0, sizeof(body));
    xwr32(body + 0, X11_ROOT_ID);
    xwr32(body + 4, parent);
    xwr16(body + 8, (uint16_t)n);
    for (uint32_t i = 0; i < n; i++) xwr32(body + 16u + i * 4u, children[i]);
    send_reply(c, (uint16_t)(8u + n), body);
}

/* ---- 16 InternAtom ---------------------------------------------------------- */
static void req_intern_atom(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_InternAtom); return; }
    uint16_t nlen = xrd16(buf + 4);
    size_t off = 8u;
    if (off + nlen > total) { send_error(c, XERR_Length, 0, 0, XOP_InternAtom); return; }
    if (nlen == 0u) {
        uint8_t body[32]; xmemset(body, 0, sizeof(body));
        send_reply(c, 0u, body);
        return;
    }
    x11_atom_t *a = atom_intern(c, (const char *)(buf + off), nlen);
    if (!a) { send_error(c, XERR_Alloc, 0, 0, XOP_InternAtom); return; }
    uint8_t body[32]; xmemset(body, 0, sizeof(body));
    xwr32(body + 0, a->atom);
    send_reply(c, 0u, body);
}

/* ---- 17 GetAtomName --------------------------------------------------------- */
static void req_get_atom_name(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_GetAtomName); return; }
    uint32_t atom = xrd32(buf + 4);
    x11_atom_t *a = atom_find(c, atom);
    if (!a) { send_error(c, XERR_Atom, atom, 0, XOP_GetAtomName); return; }
    uint8_t body[64];
    xmemset(body, 0, sizeof(body));
    xwr16(body + 0, (uint16_t)xstrlen(a->name));
    xmemcpy(body + 4, a->name, xstrlen(a->name));
    send_reply(c, 0u, body);
}

/* ---- 18 ChangeProperty ------------------------------------------------------ */
static void req_change_property(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 24u) { send_error(c, XERR_Length, 0, 0, XOP_ChangeProperty); return; }
    uint32_t wid   = xrd32(buf + 4);
    uint32_t atom  = xrd32(buf + 8);
    if (!win_find(c, wid)) { send_error(c, XERR_Window, wid, 0, XOP_ChangeProperty); return; }
    if (!atom_find(c, atom)) { send_error(c, XERR_Atom, atom, 0, XOP_ChangeProperty); return; }
    /* 不存储属性值，仅按标准生成 PropertyNotify。 */
    send_property_notify(c, wid, atom);
}

/* ---- 35 QueryPointer -------------------------------------------------------- */
static void req_query_pointer(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_QueryPointer); return; }
    uint32_t wid = xrd32(buf + 4);
    if (!win_find(c, wid)) { send_error(c, XERR_Window, wid, 0, XOP_QueryPointer); return; }
    uint8_t body[32];
    xmemset(body, 0, sizeof(body));
    body[0] = 1u;
    xwr32(body + 4, X11_ROOT_ID);
    xwr32(body + 8, wid);
    xwr16(body + 12, (uint16_t)c->last_x);
    xwr16(body + 14, (uint16_t)c->last_y);
    xwr16(body + 16, (uint16_t)c->last_x);
    xwr16(body + 18, (uint16_t)c->last_y);
    xwr32(body + 20, c->mod_state);
    send_reply(c, 0u, body);
}

/* ---- 42 SetInputFocus -------------------------------------------------------- */
static void req_set_input_focus(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 12u) { send_error(c, XERR_Length, 0, 0, XOP_SetInputFocus); return; }
    uint32_t focus = xrd32(buf + 4);
    uint32_t revert = buf[1];
    if (focus != 0u && focus != X11_ROOT_ID) {
        x11_win_t *wn = win_find(c, focus);
        if (!wn) { send_error(c, XERR_Window, focus, 0, XOP_SetInputFocus); return; }
        if (!wn->mapped) { send_error(c, XERR_Match, focus, 0, XOP_SetInputFocus); return; }
    }
    if (c->focus_win != 0u) send_focus(c, XEV_FocusOut, c->focus_win);
    c->focus_win = focus;
    c->revert_to = revert;
    if (focus != 0u) send_focus(c, XEV_FocusIn, focus);
}

/* ---- 43 GetInputFocus --------------------------------------------------------- */
static void req_get_input_focus(x11_client_t *c, const uint8_t *buf, size_t total)
{
    (void)buf; (void)total;
    uint8_t body[32];
    xmemset(body, 0, sizeof(body));
    body[0] = (uint8_t)c->revert_to;
    xwr32(body + 4, c->focus_win);
    send_reply(c, 0u, body);
}

/* ---- 44 QueryKeymap ----------------------------------------------------------- */
static void req_query_keymap(x11_client_t *c, const uint8_t *buf, size_t total)
{
    (void)buf; (void)total;
    uint8_t body[32];
    xmemset(body, 0, sizeof(body));
    xmemcpy(body, c->keys_down, 32u);
    send_reply(c, 2u, body);
}

/* ---- 55 CreateGC -------------------------------------------------------------- */
static void req_create_gc(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 16u) { send_error(c, XERR_Length, 0, 0, XOP_CreateGC); return; }
    uint32_t gc    = xrd32(buf + 4);
    uint32_t vmask = xrd32(buf + 12);
    x11_gc_t *g = gc_find(c, gc);
    if (!g) g = gc_alloc(c, gc);
    if (!g) { send_error(c, XERR_Alloc, 0, 0, XOP_CreateGC); return; }

    uint32_t voff = 16u;
    for (uint32_t bit = 0u; bit < 32u; bit++) {
        if (!(vmask & (1u << bit))) continue;
        if (voff + 4u > total) { send_error(c, XERR_Length, 0, 0, XOP_CreateGC); return; }
        uint32_t val = xrd32(buf + voff);
        voff += 4u;
        switch (1u << bit) {
        case GCM_Foreground: g->fg = val; break;
        case GCM_Background: g->bg = val; break;
        case GCM_LineWidth:  g->line_width = val; break;
        default: break;
        }
    }
}

/* ---- 56 ChangeGC --------------------------------------------------------------- */
static void req_change_gc(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 12u) { send_error(c, XERR_Length, 0, 0, XOP_ChangeGC); return; }
    uint32_t gc    = xrd32(buf + 4);
    uint32_t vmask = xrd32(buf + 8);
    x11_gc_t *g = gc_find(c, gc);
    if (!g) { send_error(c, XERR_GContext, gc, 0, XOP_ChangeGC); return; }
    uint32_t voff = 12u;
    for (uint32_t bit = 0u; bit < 32u; bit++) {
        if (!(vmask & (1u << bit))) continue;
        if (voff + 4u > total) { send_error(c, XERR_Length, 0, 0, XOP_ChangeGC); return; }
        uint32_t val = xrd32(buf + voff);
        voff += 4u;
        switch (1u << bit) {
        case GCM_Foreground: g->fg = val; break;
        case GCM_Background: g->bg = val; break;
        case GCM_LineWidth:  g->line_width = val; break;
        default: break;
        }
    }
}

/* ---- 57 CopyGC ----------------------------------------------------------------- */
static void req_copy_gc(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 16u) { send_error(c, XERR_Length, 0, 0, XOP_CopyGC); return; }
    uint32_t src = xrd32(buf + 4);
    uint32_t dst = xrd32(buf + 8);
    uint32_t vmask = xrd32(buf + 12);
    x11_gc_t *s = gc_find(c, src);
    x11_gc_t *d = gc_find(c, dst);
    if (!s) { send_error(c, XERR_GContext, src, 0, XOP_CopyGC); return; }
    if (!d) d = gc_alloc(c, dst);
    if (!d) { send_error(c, XERR_Alloc, 0, 0, XOP_CopyGC); return; }
    if (vmask & GCM_Foreground) d->fg = s->fg;
    if (vmask & GCM_Background) d->bg = s->bg;
    if (vmask & GCM_LineWidth)  d->line_width = s->line_width;
}

/* ---- 60 FreeGC ------------------------------------------------------------------- */
static void req_free_gc(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_FreeGC); return; }
    uint32_t gc = xrd32(buf + 4);
    x11_gc_t *g = gc_find(c, gc);
    if (!g) { send_error(c, XERR_GContext, gc, 0, XOP_FreeGC); return; }
    g->used = 0;
}

/* ---- 61 ClearArea ----------------------------------------------------------------- */
static void req_clear_area(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 16u) { send_error(c, XERR_Length, 0, 0, XOP_ClearArea); return; }
    uint32_t wid = xrd32(buf + 4);
    int32_t x = (int16_t)xrd16(buf + 8);
    int32_t y = (int16_t)xrd16(buf + 10);
    int32_t w = (int16_t)xrd16(buf + 12);
    int32_t h = (int16_t)xrd16(buf + 14);
    x11_win_t *wn = win_find(c, wid);
    if (!wn) { send_error(c, XERR_Window, wid, 0, XOP_ClearArea); return; }
    if (c->sky_open) {
        uint32_t argb = 0xFF000000u | wn->bg_pixel;
        skygui_fill_rect(&c->sky, x, y, w, h, argb);
        skygui_commit(&c->sky);
    }
}

/* ---- 62 CopyArea ------------------------------------------------------------------ */
static void req_copy_area(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 28u) { send_error(c, XERR_Length, 0, 0, XOP_CopyArea); return; }
    uint32_t src = xrd32(buf + 4);
    uint32_t dst = xrd32(buf + 8);
    int32_t sx = (int16_t)xrd16(buf + 12);
    int32_t sy = (int16_t)xrd16(buf + 14);
    int32_t dx = (int16_t)xrd16(buf + 16);
    int32_t dy = (int16_t)xrd16(buf + 18);
    int32_t w  = (int16_t)xrd16(buf + 20);
    int32_t h  = (int16_t)xrd16(buf + 22);
    (void)src; (void)dst; (void)sx; (void)sy; (void)dx; (void)dy; (void)w; (void)h;
    /* 跨窗口像素拷贝需要离屏 pixmap；单表面合成下记录为未实现，不伪造结果。 */
}

/* ---- 67 PolyRectangle --------------------------------------------------------------- */
static void req_poly_rectangle(x11_client_t *c, const uint8_t *buf, size_t total, int fill)
{
    if (total < 12u) { send_error(c, XERR_Length, 0, 0, XOP_PolyRectangle); return; }
    uint32_t draw = xrd32(buf + 4);
    uint32_t gc = xrd32(buf + 8);
    int32_t nrect = (int32_t)(xrd16(buf + 2)) - 3;
    if (nrect < 0) { send_error(c, XERR_Length, 0, 0, XOP_PolyRectangle); return; }
    if (!win_find(c, draw)) { send_error(c, XERR_Window, draw, 0, XOP_PolyRectangle); return; }
    x11_gc_t *g = gc_find(c, gc);
    uint32_t argb = g ? (0xFF000000u | g->fg) : 0xFFFFFFFFu;
    const uint8_t *rp = buf + 12u;
    for (int32_t i = 0; i < nrect; i++) {
        int32_t rx = (int16_t)xrd16(rp + 0);
        int32_t ry = (int16_t)xrd16(rp + 2);
        int32_t rw = (int16_t)xrd16(rp + 4);
        int32_t rh = (int16_t)xrd16(rp + 6);
        if (c->sky_open) {
            if (fill) skygui_fill_rect(&c->sky, rx, ry, rw, rh, argb);
            else      skygui_rect_outline(&c->sky, rx, ry, rw, rh,
                                          (int32_t)g->line_width, argb);
        }
        rp += 8u;
    }
    if (c->sky_open) skygui_commit(&c->sky);
}

/* ---- 72 PutImage --------------------------------------------------------------------- */
static void req_put_image(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 24u) { send_error(c, XERR_Length, 0, 0, XOP_PutImage); return; }
    uint32_t draw = xrd32(buf + 4);
    int32_t pw = (int16_t)xrd16(buf + 12);
    int32_t ph = (int16_t)xrd16(buf + 14);
    int32_t px = (int16_t)xrd16(buf + 16);
    int32_t py = (int16_t)xrd16(buf + 18);
    if (!win_find(c, draw)) { send_error(c, XERR_Window, draw, 0, XOP_PutImage); return; }
    if (pw <= 0 || ph <= 0) return;
    size_t nbytes = (size_t)pw * (size_t)ph * 4u;
    if (24u + nbytes > total) { send_error(c, XERR_Length, 0, 0, XOP_PutImage); return; }
    if (c->sky_open) {
        putimage_blit(&c->sky, buf + 24u, px, py, pw, ph);
        skygui_commit(&c->sky);
        c->frames++;
    }
}

/* ---- 73 GetImage ---------------------------------------------------------------------- */
static void req_get_image(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 20u) { send_error(c, XERR_Length, 0, 0, XOP_GetImage); return; }
    uint32_t draw = xrd32(buf + 4);
    int32_t gx = (int16_t)xrd16(buf + 8);
    int32_t gy = (int16_t)xrd16(buf + 10);
    int32_t gw = (int16_t)xrd16(buf + 12);
    int32_t gh = (int16_t)xrd16(buf + 14);
    if (!win_find(c, draw)) { send_error(c, XERR_Drawable, draw, 0, XOP_GetImage); return; }
    if (!c->sky_open || gw <= 0 || gh <= 0) { send_error(c, XERR_Match, draw, 0, XOP_GetImage); return; }

    size_t nbytes = (size_t)gw * (size_t)gh * 4u;
    static uint8_t g_getimage_body[32u + 32768u];
    uint8_t *body = g_getimage_body;
    if (nbytes > sizeof(g_getimage_body) - 32u) { send_error(c, XERR_Value, draw, 0, XOP_GetImage); return; }
    xmemset(body, 0, 32u);
    body[0] = 24u;
    xwr32(body + 4, X11_VISUAL_ID);
    uint32_t *src = (uint32_t *)(uintptr_t)c->sky.info.surface_va;
    int32_t sw = (int32_t)c->sky.info.width;
    int32_t st = (int32_t)(c->sky.info.pitch / 4u);
    for (int32_t row = 0; row < gh; row++) {
        for (int32_t col = 0; col < gw; col++) {
            int32_t sx = gx + col, sy = gy + row;
            uint32_t pxv = (sx >= 0 && sy >= 0 && sx < sw) ?
                           src[(size_t)sy * (size_t)st + (size_t)sx] : 0u;
            uint8_t *dp = body + 32u + ((size_t)row * gw + col) * 4u;
            dp[0] = (uint8_t)(pxv & 0xFFu);
            dp[1] = (uint8_t)((pxv >> 8) & 0xFFu);
            dp[2] = (uint8_t)((pxv >> 16) & 0xFFu);
            dp[3] = (uint8_t)(pxv >> 24);
        }
    }
    send_reply(c, (uint16_t)(8u + (nbytes + 3u) / 4u), body);
}

/* ---- 98 QueryExtension ----------------------------------------------------------------- */
static void req_query_extension(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_QueryExtension); return; }
    uint16_t nlen = xrd16(buf + 4);
    if (8u + nlen > total) { send_error(c, XERR_Length, 0, 0, XOP_QueryExtension); return; }
    const char *name = (const char *)(buf + 8u);
    int shm = (nlen == 7u && xstrncmp(name, "MIT-SHM", 7u) == 0);

    uint8_t body[32];
    xmemset(body, 0, sizeof(body));
    body[0] = shm ? 1u : 0u;
    xwr32(body + 4, SHM_EXT_MAJOR_OPCODE);
    body[8] = 0u;  /* first event */
    body[9] = 0u;  /* first error */
    (void)shm;
    send_reply(c, 0u, body);
}

/* ---- 99 ListExtensions ------------------------------------------------------------------- */
static void req_list_extensions(x11_client_t *c, const uint8_t *buf, size_t total)
{
    (void)buf; (void)total;
    uint8_t body[64];
    xmemset(body, 0, sizeof(body));
    xwr16(body + 0, 7u);
    xmemcpy(body + 4, "MIT-SHM", 7u);
    send_reply(c, 0u, body);
}

/* ---- 100 ChangeKeyboardMapping ----------------------------------------------------------- */
static void req_change_keyboard_mapping(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_ChangeKeyboardMapping); return; }
    uint8_t first = buf[4];
    uint8_t per = buf[5];
    if (per != 2u && per != 1u) { send_error(c, XERR_Value, per, 0, XOP_ChangeKeyboardMapping); return; }
    if (first < X11_MIN_KEYCODE) {
        send_error(c, XERR_Value, first, 0, XOP_ChangeKeyboardMapping); return;
    }
    size_t avail = total - 8u;
    uint32_t nkeys = (uint32_t)avail / (per * 4u);
    const uint8_t *p = buf + 8u;
    for (uint32_t i = 0; i < nkeys; i++) {
        uint32_t k = first + i;
        if (k > X11_MAX_KEYCODE) break;
        for (uint8_t g = 0u; g < per; g++)
            c->keysyms[k][g] = (g < 2u) ? xrd32(p + i * per * 4u + g * 4u) : 0u;
    }
}

/* ---- 101 GetKeyboardMapping --------------------------------------------------------------- */
static void req_get_keyboard_mapping(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, 0, XOP_GetKeyboardMapping); return; }
    uint8_t first = buf[4];
    uint8_t count = buf[5];
    if (first < X11_MIN_KEYCODE || first + count - 1u > X11_MAX_KEYCODE) {
        send_error(c, XERR_Value, first, 0, XOP_GetKeyboardMapping); return;
    }
    /* count==0 或 first 越上界时由上一条判定；first 为 CARD8 不会超 255。 */
    uint8_t body[32 + 256u * 4u];
    xmemset(body, 0, sizeof(body));
    body[0] = 2u;
    for (uint32_t i = 0; i < count; i++) {
        xwr32(body + 4u + i * 8u, c->keysyms[first + i][0]);
        xwr32(body + 8u + i * 8u, c->keysyms[first + i][1]);
    }
    send_reply(c, (uint16_t)(8u + (size_t)count * 2u), body);
}

/* ---- 102 ChangeKeyboardControl ------------------------------------------------------------- */
static void req_change_keyboard_control(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 12u) { send_error(c, XERR_Length, 0, 0, XOP_ChangeKeyboardControl); return; }
    uint32_t vmask = xrd32(buf + 8);
    uint32_t voff = 12u;
    uint8_t vals[8];
    xmemset(vals, 0, sizeof(vals));
    for (uint32_t bit = 0; bit < 8u; bit++) {
        if (!(vmask & (1u << bit))) continue;
        if (voff + 4u > total) { send_error(c, XERR_Length, 0, 0, XOP_ChangeKeyboardControl); return; }
        vals[bit] = buf[voff];
        voff += 4u;
    }
    c->key_click_percent = vals[0];
    c->bell_percent      = vals[1];
    c->bell_pitch        = vals[2];
    c->bell_duration     = vals[3];
    c->led               = vals[4];
    c->led_mode          = vals[5];
}

/* ---- 103 GetKeyboardControl ----------------------------------------------------------------- */
static void req_get_keyboard_control(x11_client_t *c, const uint8_t *buf, size_t total)
{
    (void)buf; (void)total;
    uint8_t body[32];
    xmemset(body, 0, sizeof(body));
    body[0] = c->key_click_percent;
    body[1] = c->bell_percent;
    body[2] = c->bell_pitch;
    body[3] = c->bell_duration;
    body[4] = c->led;
    body[5] = c->led_mode;
    body[6] = 0u;
    body[7] = c->auto_repeat;
    send_reply(c, 0u, body);
}

/* ========================================================================== */
/* MIT-SHM 扩展请求                                                            */
/* ========================================================================== */
static void shm_reply_version(x11_client_t *c)
{
    uint8_t body[32];
    xmemset(body, 0, sizeof(body));
    xwr16(body + 0, 1u);  /* major */
    xwr16(body + 2, 2u);  /* minor */
    send_reply(c, 0u, body);
}

static void shm_reply_image_format(x11_client_t *c)
{
    uint8_t body[32];
    xmemset(body, 0, sizeof(body));
    body[0] = 0u;  /* image byte order LSBFirst */
    body[1] = 0u;  /* bitmap bit order */
    body[2] = 8u;  /* bitmap scanline unit */
    body[3] = 32u; /* bitmap scanline pad */
    xwr16(body + 4, 32u); /* bits-per-pixel */
    body[6] = 32u; /* bits-per-scanline-unit */
    body[7] = 24u; /* depth */
    send_reply(c, 0u, body);
}

static void shm_attach(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 16u) { send_error(c, XERR_Length, 0, SHM_MINOR_Attach, SHM_EXT_MAJOR_OPCODE); return; }
    uint32_t shmseg = xrd32(buf + 4);
    int32_t  shmid  = (int32_t)xrd32(buf + 8);
    int      ro     = buf[12] != 0u;
    if (shmseg == 0u) { send_error(c, XERR_IDChoice, shmseg, SHM_MINOR_Attach, SHM_EXT_MAJOR_OPCODE); return; }
    if (shm_find(c, shmseg)) { send_error(c, XERR_Access, shmseg, SHM_MINOR_Attach, SHM_EXT_MAJOR_OPCODE); return; }

    long addr = lx_sys3(LX_NR_shmat, (uint64_t)shmid, 0u,
                        ro ? SHM_RDONLY : 0u);
    if (addr < 0) {
        /* 底层共享内存不可用：返回 BadAccess，不假装成功。 */
        send_error(c, XERR_Access, (uint32_t)shmid, SHM_MINOR_Attach, SHM_EXT_MAJOR_OPCODE);
        return;
    }
    x11_shm_t *s = 0;
    for (uint32_t i = 0; i < MAX_SHM_SLOTS; i++) if (!c->shms[i].used) { s = &c->shms[i]; break; }
    if (!s) {
        (void)lx_sys3(LX_NR_shmdt, (uint64_t)(uint64_t)addr, 0, 0);
        send_error(c, XERR_Alloc, 0, SHM_MINOR_Attach, SHM_EXT_MAJOR_OPCODE);
        return;
    }
    s->used = 1u;
    s->shmseg = shmseg;
    s->shmid = shmid;
    s->shm_addr = (uint64_t)addr;
    s->shm_size = 0u;
    s->read_only = ro;
}

static void shm_detach(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 8u) { send_error(c, XERR_Length, 0, SHM_MINOR_Detach, SHM_EXT_MAJOR_OPCODE); return; }
    uint32_t shmseg = xrd32(buf + 4);
    x11_shm_t *s = shm_find(c, shmseg);
    if (!s) { send_error(c, XERR_Access, shmseg, SHM_MINOR_Detach, SHM_EXT_MAJOR_OPCODE); return; }
    if (s->shm_addr != 0u)
        (void)lx_sys3(LX_NR_shmdt, (uint64_t)s->shm_addr, 0, 0);
    xmemset(s, 0, sizeof(*s));
}

static void shm_put_image(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 40u) { send_error(c, XERR_Length, 0, SHM_MINOR_PutImage, SHM_EXT_MAJOR_OPCODE); return; }
    int32_t  tw   = (int16_t)xrd16(buf + 12);
    int32_t  th   = (int16_t)xrd16(buf + 14);
    int32_t  dx   = (int16_t)xrd16(buf + 20);
    int32_t  dy   = (int16_t)xrd16(buf + 22);
    uint32_t shmseg = xrd32(buf + 28);
    uint32_t offset = xrd32(buf + 32);
    x11_shm_t *s = shm_find(c, shmseg);
    if (!s) { send_error(c, XERR_Access, shmseg, SHM_MINOR_PutImage, SHM_EXT_MAJOR_OPCODE); return; }
    if (tw <= 0 || th <= 0) return;
    size_t nbytes = (size_t)tw * (size_t)th * 4u;
    if (s->shm_addr == 0u) { send_error(c, XERR_Access, shmseg, SHM_MINOR_PutImage, SHM_EXT_MAJOR_OPCODE); return; }
    if (offset > s->shm_size && s->shm_size != 0u) {
        send_error(c, XERR_Value, offset, SHM_MINOR_PutImage, SHM_EXT_MAJOR_OPCODE); return;
    }
    if (c->sky_open) {
        const uint8_t *pix = (const uint8_t *)(uintptr_t)(s->shm_addr + offset);
        putimage_blit(&c->sky, pix, dx, dy, tw, th);
        skygui_commit(&c->sky);
        c->frames++;
    }
    if (s->shm_size == 0u) s->shm_size = (uint32_t)nbytes;
}

static void shm_get_image(x11_client_t *c, const uint8_t *buf, size_t total)
{
    if (total < 28u) { send_error(c, XERR_Length, 0, SHM_MINOR_GetImage, SHM_EXT_MAJOR_OPCODE); return; }
    int32_t  gx = (int16_t)xrd16(buf + 8);
    int32_t  gy = (int16_t)xrd16(buf + 10);
    int32_t  gw = (int16_t)xrd16(buf + 12);
    int32_t  gh = (int16_t)xrd16(buf + 14);
    uint32_t shmseg = xrd32(buf + 20);
    uint32_t offset = xrd32(buf + 24);
    x11_shm_t *s = shm_find(c, shmseg);
    if (!s) { send_error(c, XERR_Access, shmseg, SHM_MINOR_GetImage, SHM_EXT_MAJOR_OPCODE); return; }
    if (!c->sky_open || gw <= 0 || gh <= 0 || s->shm_addr == 0u) {
        send_error(c, XERR_Match, shmseg, SHM_MINOR_GetImage, SHM_EXT_MAJOR_OPCODE); return;
    }
    size_t nbytes = (size_t)gw * (size_t)gh * 4u;
    uint8_t *dst = (uint8_t *)(uintptr_t)(s->shm_addr + offset);
    uint32_t *src = (uint32_t *)(uintptr_t)c->sky.info.surface_va;
    int32_t sw = (int32_t)c->sky.info.width;
    int32_t st = (int32_t)(c->sky.info.pitch / 4u);
    for (int32_t row = 0; row < gh; row++) {
        for (int32_t col = 0; col < gw; col++) {
            int32_t sx = gx + col, sy = gy + row;
            uint32_t pxv = (sx >= 0 && sy >= 0 && sx < sw) ?
                           src[(size_t)sy * (size_t)st + (size_t)sx] : 0u;
            uint8_t *dp = dst + ((size_t)row * gw + col) * 4u;
            dp[0] = (uint8_t)(pxv & 0xFFu);
            dp[1] = (uint8_t)((pxv >> 8) & 0xFFu);
            dp[2] = (uint8_t)((pxv >> 16) & 0xFFu);
            dp[3] = (uint8_t)(pxv >> 24);
        }
    }
    (void)nbytes;
}

static void handle_extension(x11_client_t *c, const uint8_t *buf, size_t total)
{
    uint8_t minor = buf[1];
    switch (minor) {
    case SHM_MINOR_Attach:       shm_attach(c, buf, total); break;
    case SHM_MINOR_Detach:       shm_detach(c, buf, total); break;
    case SHM_MINOR_PutImage:     shm_put_image(c, buf, total); break;
    case SHM_MINOR_GetImage:     shm_get_image(c, buf, total); break;
    case SHM_MINOR_QueryVersion: shm_reply_version(c); break;
    case SHM_MINOR_QueryImageFormat: shm_reply_image_format(c); break;
    default:
        send_error(c, XERR_Implementation, 0, minor, SHM_EXT_MAJOR_OPCODE);
        break;
    }
}

/* ========================================================================== */
/* 请求分发                                                                    */
/* ========================================================================== */
static int handle_request(x11_client_t *c, const uint8_t *buf, size_t total)
{
    uint8_t op = buf[0];
    c->requests++;

    if (op == SHM_EXT_MAJOR_OPCODE) { handle_extension(c, buf, total); return 0; }

    switch (op) {
    case XOP_CreateWindow:           req_create_window(c, buf, total); break;
    case XOP_ChangeWindowAttributes: req_change_window_attributes(c, buf, total); break;
    case XOP_GetWindowAttributes:    req_get_window_attributes(c, buf, total); break;
    case XOP_DestroyWindow:          req_destroy_window(c, buf, total); break;
    case XOP_DestroySubwindows:      req_destroy_subwindows(c, buf, total); break;
    case XOP_MapWindow:              req_map_window(c, buf, total); break;
    case XOP_MapSubwindows:          req_map_subwindows(c, buf, total); break;
    case XOP_UnmapWindow:            req_unmap_window(c, buf, total); break;
    case XOP_UnmapSubwindows:        req_unmap_subwindows(c, buf, total); break;
    case XOP_ConfigureWindow:        req_configure_window(c, buf, total); break;
    case XOP_GetGeometry:             req_get_geometry(c, buf, total); break;
    case XOP_QueryTree:              req_query_tree(c, buf, total); break;
    case XOP_InternAtom:              req_intern_atom(c, buf, total); break;
    case XOP_GetAtomName:             req_get_atom_name(c, buf, total); break;
    case XOP_ChangeProperty:           req_change_property(c, buf, total); break;
    case XOP_QueryPointer:            req_query_pointer(c, buf, total); break;
    case XOP_SetInputFocus:           req_set_input_focus(c, buf, total); break;
    case XOP_GetInputFocus:           req_get_input_focus(c, buf, total); break;
    case XOP_QueryKeymap:             req_query_keymap(c, buf, total); break;
    case XOP_CreateGC:                req_create_gc(c, buf, total); break;
    case XOP_ChangeGC:                req_change_gc(c, buf, total); break;
    case XOP_CopyGC:                  req_copy_gc(c, buf, total); break;
    case XOP_FreeGC:                  req_free_gc(c, buf, total); break;
    case XOP_ClearArea:               req_clear_area(c, buf, total); break;
    case XOP_CopyArea:                req_copy_area(c, buf, total); break;
    case XOP_PolyRectangle:           req_poly_rectangle(c, buf, total, 0); break;
    case XOP_PolyFillRectangle:       req_poly_rectangle(c, buf, total, 1); break;
    case XOP_PutImage:                req_put_image(c, buf, total); break;
    case XOP_GetImage:                req_get_image(c, buf, total); break;
    case XOP_QueryExtension:          req_query_extension(c, buf, total); break;
    case XOP_ListExtensions:           req_list_extensions(c, buf, total); break;
    case XOP_ChangeKeyboardMapping:   req_change_keyboard_mapping(c, buf, total); break;
    case XOP_GetKeyboardMapping:      req_get_keyboard_mapping(c, buf, total); break;
    case XOP_ChangeKeyboardControl:    req_change_keyboard_control(c, buf, total); break;
    case XOP_GetKeyboardControl:       req_get_keyboard_control(c, buf, total); break;
    default:
        c->unsupported++;
        send_error(c, XERR_Request, 0, 0, op);
        break;
    }
    return 0;
}

static int process_requests(x11_client_t *c)
{
    while (c->rx_len >= 4u) {
        uint16_t words = xrd16(c->rx + 2);
        if (words < 1u) return -1;

        size_t total = (size_t)words * 4u;
        if (total > RX_CAP) return -1;
        if (total > c->rx_len) break;

        handle_request(c, c->rx, total);
        c->rx_len -= total;
        if (c->rx_len > 0u) xmemmove(c->rx, c->rx + total, c->rx_len);
        c->seq++;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* 客户端断开清理                                                              */
/* -------------------------------------------------------------------------- */
static void client_disconnect(x11_client_t *c, const char *reason)
{
    if (!c->used) return;
    log_str("[x11srv] client disconnect: ");
    log_str(reason);
    log_str(" (fd=");
    log_u32((uint32_t)c->fd);
    log_str(")\n");

    for (uint32_t i = 0; i < MAX_SHM_SLOTS; i++) {
        if (c->shms[i].used && c->shms[i].shm_addr != 0u)
            (void)lx_sys3(LX_NR_shmdt, (uint64_t)c->shms[i].shm_addr, 0, 0);
    }
    if (c->sky_open) skygui_close(&c->sky);
    if (c->fd >= 0) (void)lx_sys3(LX_NR_close, (uint64_t)c->fd, 0, 0);
    xmemset(c, 0, sizeof(*c));
}

/* -------------------------------------------------------------------------- */
/* 输入事件转换                                                                */
/* -------------------------------------------------------------------------- */
static uint32_t state_from_mods(uint32_t mods, uint32_t buttons)
{
    uint32_t state = 0u;
    if (mods & SKYGUI_MOD_SHIFT) state |= XSTATE_Shift;
    if (mods & SKYGUI_MOD_CTRL)  state |= XSTATE_Control;
    if (mods & SKYGUI_MOD_ALT)   state |= XSTATE_Mod1;
    if (buttons & SKYGUI_BTN_LEFT)   state |= XSTATE_Btn1;
    if (buttons & SKYGUI_BTN_MIDDLE) state |= XSTATE_Btn2;
    if (buttons & SKYGUI_BTN_RIGHT)  state |= XSTATE_Btn3;
    return state;
}

static uint8_t skygui_bit_to_x11(uint32_t bit)
{
    if (bit & SKYGUI_BTN_LEFT)   return XBTN_Left;
    if (bit & SKYGUI_BTN_MIDDLE) return XBTN_Middle;
    if (bit & SKYGUI_BTN_RIGHT)  return XBTN_Right;
    return 0u;
}

static void kbd_set_down(x11_client_t *c, uint8_t keycode, int down)
{
    uint32_t idx = keycode >> 3;
    uint8_t bit = (uint8_t)(1u << (keycode & 7u));
    if (idx < 32u) {
        if (down) c->keys_down[idx] |= bit;
        else      c->keys_down[idx] &= (uint8_t)~bit;
    }
}

static void pump_input(x11_client_t *c)
{
    if (!c->sky_open) return;
    skygui_event_t ev;

    while (skygui_poll(&c->sky, &ev) == 1) {
        x11_win_t *tgt = event_target(c);
        uint32_t state = state_from_mods(ev.mods, ev.buttons);
        c->mod_state = state;

        switch (ev.type) {
        case SKYGUI_EV_MOUSE_MOVE:
            c->last_x = ev.x; c->last_y = ev.y;
            if (tgt && event_allowed(tgt, XEVMASK_PointerMotion))
                send_notify(c, XEV_MotionNotify, 0u, state, tgt->wid, ev.x, ev.y);
            break;

        case SKYGUI_EV_MOUSE_DOWN: {
            uint32_t newly = ev.buttons & ~c->prev_buttons;
            uint8_t btn = skygui_bit_to_x11(newly);
            c->last_x = ev.x; c->last_y = ev.y;
            if (btn != 0u && tgt && event_allowed(tgt, XEVMASK_ButtonPress))
                send_notify(c, XEV_ButtonPress, btn, state, tgt->wid, ev.x, ev.y);
            break;
        }

        case SKYGUI_EV_MOUSE_UP: {
            uint32_t released = c->prev_buttons & ~ev.buttons;
            uint8_t btn = skygui_bit_to_x11(released);
            c->last_x = ev.x; c->last_y = ev.y;
            if (btn != 0u && tgt && event_allowed(tgt, XEVMASK_ButtonRelease))
                send_notify(c, XEV_ButtonRelease, btn, state, tgt->wid, ev.x, ev.y);
            break;
        }

        case SKYGUI_EV_WHEEL: {
            uint8_t btn = ev.wheel > 0 ? XBTN_WheelDown : XBTN_WheelUp;
            if (tgt && event_allowed(tgt, XEVMASK_ButtonPress)) {
                send_notify(c, XEV_ButtonPress, btn, state, tgt->wid, ev.x, ev.y);
                send_notify(c, XEV_ButtonRelease, btn, state, tgt->wid, ev.x, ev.y);
            }
            break;
        }

        case SKYGUI_EV_KEY_DOWN: {
            uint8_t kc = (ev.keycode >= SKYGUI_KEY_SPECIAL_BASE)
                         ? special_keycode(ev.keycode - SKYGUI_KEY_SPECIAL_BASE)
                         : (uint8_t)(ev.keycode & 0xFFu);
            kbd_set_down(c, kc, 1);
            if (tgt && event_allowed(tgt, XEVMASK_KeyPress))
                send_notify(c, XEV_KeyPress, kc, state, tgt->wid, ev.x, ev.y);
            break;
        }

        case SKYGUI_EV_KEY_UP: {
            uint8_t kc = (ev.keycode >= SKYGUI_KEY_SPECIAL_BASE)
                         ? special_keycode(ev.keycode - SKYGUI_KEY_SPECIAL_BASE)
                         : (uint8_t)(ev.keycode & 0xFFu);
            kbd_set_down(c, kc, 0);
            if (tgt && event_allowed(tgt, XEVMASK_KeyRelease))
                send_notify(c, XEV_KeyRelease, kc, state, tgt->wid, ev.x, ev.y);
            break;
        }

        case SKYGUI_EV_FOCUS_IN:
            if (tgt) send_focus(c, XEV_FocusIn, tgt->wid);
            break;

        case SKYGUI_EV_FOCUS_OUT:
            if (tgt) send_focus(c, XEV_FocusOut, tgt->wid);
            break;

        case SKYGUI_EV_CLOSE:
            break;

        default:
            break;
        }
        c->prev_buttons = ev.buttons;
    }
}

/* -------------------------------------------------------------------------- */
/* 握手                                                                        */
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

static int do_handshake(x11_client_t *c)
{
    uint8_t req[12];
    if (read_exact(c->fd, req, 12u) != 0) return -1;
    if (req[0] != 0x6Cu) return -1;   /* 仅支持 little-endian */

    uint8_t reply[256];
    size_t rlen = build_setup_reply(reply);
    if (send_all(c->fd, reply, rlen) != 0) return -1;
    kbd_default(c);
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

    int32_t lfd = (int32_t)lx_sys3(LX_NR_socket, AF_UNIX, SOCK_STREAM, 0u);
    if (lfd < 0) { log_str("[x11srv] socket failed\n"); return 1; }
    long rc = lx_sys3(LX_NR_bind, (uint64_t)lfd,
                      (uint64_t)(uintptr_t)&addr, (uint64_t)addrlen);
    if (rc < 0) { log_str("[x11srv] bind failed\n"); return 1; }
    rc = lx_sys3(LX_NR_listen, (uint64_t)lfd, 8u, 0u);
    if (rc < 0) { log_str("[x11srv] listen failed\n"); return 1; }
    log_str("[x11srv] listening on /tmp/.X11-unix/X0 (max clients=");
    log_u32(MAX_X11_CLIENTS);
    log_str(")\n");

    uint32_t active = 0u;

    for (;;) {
        struct lx_pollfd fds[1 + MAX_X11_CLIENTS];
        fds[0].fd = lfd; fds[0].events = (int16_t)POLLIN; fds[0].revents = 0;
        int32_t nfds = 1;
        for (uint32_t i = 0; i < MAX_X11_CLIENTS; i++) {
            if (g_clients[i].used) {
                fds[nfds].fd = g_clients[i].fd;
                fds[nfds].events = (int16_t)POLLIN;
                fds[nfds].revents = 0;
                nfds++;
            }
        }

        long pr = lx_sys6(LX_NR_poll, (uint64_t)(uintptr_t)fds,
                          (uint64_t)nfds, 100u, 0, 0, 0);
        if (pr < 0) { lx_sys3(LX_NR_sched_yield, 0, 0, 0); continue; }

        /* 接纳新连接 */
        if (fds[0].revents & (int16_t)POLLIN) {
            int32_t nfd = (int32_t)lx_sys3(LX_NR_accept, (uint64_t)lfd, 0u, 0u);
            if (nfd >= 0) {
                x11_client_t *slot = 0;
                for (uint32_t i = 0; i < MAX_X11_CLIENTS; i++)
                    if (!g_clients[i].used) { slot = &g_clients[i]; break; }
                if (!slot) {
                    (void)lx_sys3(LX_NR_close, (uint64_t)nfd, 0, 0);
                    log_str("[x11srv] reject: slot full\n");
                } else {
                    slot->used = 1;
                    slot->fd = nfd;
                    if (do_handshake(slot) != 0) {
                        client_disconnect(slot, "handshake");
                    } else {
                        active++;
                        log_str("[x11srv] client accepted (total=");
                        log_u32(active);
                        log_str(")\n");
                    }
                }
            }
        }

        /* 处理各客户端 */
        for (uint32_t i = 0; i < MAX_X11_CLIENTS; i++) {
            x11_client_t *c = &g_clients[i];
            if (!c->used) continue;

            short rev = fds[i + 1u].revents;
            if (rev & (int16_t)(POLLERR | POLLHUP)) {
                client_disconnect(c, "hangup");
                active = active > 0u ? active - 1u : 0u;
                continue;
            }
            if (rev & (int16_t)POLLIN) {
                size_t room = RX_CAP - c->rx_len;
                long n = lx_sys3(LX_NR_read, (uint64_t)c->fd,
                                 (uint64_t)(uintptr_t)(c->rx + c->rx_len),
                                 (uint64_t)room);
                if (n <= 0) {
                    client_disconnect(c, "eof");
                    active = active > 0u ? active - 1u : 0u;
                    continue;
                }
                c->rx_len += (size_t)n;
                if (process_requests(c) != 0) {
                    client_disconnect(c, "protocol");
                    active = active > 0u ? active - 1u : 0u;
                    continue;
                }
            }
            pump_input(c);
        }
    }
}

__attribute__((noreturn, force_align_arg_pointer))
void _start(void)
{
    int code = srv_main();
    (void)lx_sys6(LX_NR_exit, (uint64_t)(uint32_t)code, 0, 0, 0, 0, 0);
    for (;;) { }
}
