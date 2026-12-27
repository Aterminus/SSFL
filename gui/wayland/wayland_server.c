//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * wayland_server.c —— SkylineSystem Wayland 合成器服务端（无 libc 静态 ELF）。
 *
 * 在 skygui 通道之上实现真实 Wayland wire 协议子集（wl_display / wl_registry /
 * wl_compositor / wl_shm / wl_shm_pool / wl_buffer / wl_surface / wl_callback /
 * wl_seat / wl_pointer / wl_keyboard / xdg_wm_base / xdg_surface /
 * xdg_toplevel v1）。服务端绑定 AF_UNIX 流套接字 /tmp/wayland-0，单客户端：
 *   - 经 recvmsg 的 SCM_RIGHTS 接收 shm pool memfd，mmap 后按 stride/format 合成
 *     进 skygui 窗口（首次 commit 按标题创建 560x360 窗口，默认标题
 *     "Wayland - wayland_demo"）；
 *   - 轮询 skygui 输入，转换为 wl_pointer / wl_keyboard 事件回送；
 *   - 窗口关闭时向 xdg_toplevel 发 close 并清理退出。
 *
 * 编译口径见同目录 Makefile / build.sh：-nostdlib -static -no-pie -ffreestanding，
 * 入口 _start，raw syscall 直调，无动态依赖。SCM_RIGHTS 由 SSFL 内核层
 * （Agent 3，tool_id=3 对应 /mp/wayland_server）在 recvmsg 的 msg_control 中
 * 写回；本文件只做稳健的 cmsg 解析（对齐、长度边界检查），不修改 SSFL 模块。
 * ==========================================================================*/
#include <stdint.h>
#include <stddef.h>
#include "skygui_client.h"

/* -------------------------------------------------------------------------- */
/* Linux x86_64 原生系统调用号（与 SSFL 兼容层行号一致）                        */
/* -------------------------------------------------------------------------- */
#define LX_NR_write          1u
#define LX_NR_close          3u
#define LX_NR_poll           7u
#define LX_NR_mmap           9u
#define LX_NR_munmap         11u
#define LX_NR_nanosleep      35u
#define LX_NR_socket         41u
#define LX_NR_accept         43u
#define LX_NR_sendmsg        46u
#define LX_NR_recvmsg        47u
#define LX_NR_shutdown       48u
#define LX_NR_bind           49u
#define LX_NR_listen         50u
#define LX_NR_exit           60u
#define LX_NR_clock_gettime  228u

/* ---- 套接字 / 内存 / poll 常量（Linux x86_64） --------------------------- */
#define AF_UNIX              1u
#define SOCK_STREAM          1u
#define SOCK_CLOEXEC         0x80000u
#define SOL_SOCKET           1u
#define SCM_RIGHTS           1u

#define PROT_READ            1u
#define PROT_WRITE           2u
#define MAP_SHARED           1u
#define MAP_ANONYMOUS        0x20u

#define POLLIN               0x001u
#define POLLERR              0x008u
#define POLLHUP              0x010u

/* ---- Wayland SHM 格式 ----------------------------------------------------- */
#define WL_SHM_FORMAT_ARGB8888 0u
#define WL_SHM_FORMAT_XRGB8888 1u

/* ---- 事件状态位（wl_seat.capabilities） ---------------------------------- */
#define WL_SEAT_CAP_POINTER  1u
#define WL_SEAT_CAP_KEYBOARD 2u

/* ---- 输入按键（evdev 键码） ---------------------------------------------- */
#define BTN_LEFT             0x110u
#define BTN_RIGHT            0x111u
#define BTN_MIDDLE           0x112u

/* ---- 服务端内部对象类型 --------------------------------------------------- */
enum wl_obj_kind {
    WL_OBJ_NONE = 0,
    WL_OBJ_DISPLAY,
    WL_OBJ_REGISTRY,
    WL_OBJ_CALLBACK,
    WL_OBJ_COMPOSITOR,
    WL_OBJ_SHM,
    WL_OBJ_SHM_POOL,
    WL_OBJ_SURFACE,
    WL_OBJ_BUFFER,
    WL_OBJ_SEAT,
    WL_OBJ_POINTER,
    WL_OBJ_KEYBOARD,
    WL_OBJ_XDG_WM_BASE,
    WL_OBJ_XDG_SURFACE,
    WL_OBJ_XDG_TOPLEVEL
};

#define WL_MAX_OBJ           40u
#define WL_MAX_TITLE         48u
#define WL_RX_CAP            8192u
#define WL_TX_CAP            4096u
#define WL_MSG_MAX           4096u

typedef struct {
    uint32_t used;
    uint32_t kind;
    /* 表面 */
    uint32_t buffer;        /* 已 attach 的 wl_buffer object id，0 = 无 */
    int32_t  attach_dx;
    int32_t  attach_dy;
    uint32_t frame_cb;      /* wl_surface.frame 注册的 callback object id */
    uint32_t xdg_surface;
    /* buffer */
    uint32_t pool;
    int32_t  off;
    int32_t  bw;
    int32_t  bh;
    int32_t  bstride;
    uint32_t bformat;
    /* pool */
    int32_t  pool_fd;
    uint32_t pool_size;
    uint64_t pool_map;
    /* xdg 关联 */
    uint32_t xtoplevel;
    uint32_t surf;          /* xdg_surface/toplevel -> 所属 wl_surface */
    char     title[WL_MAX_TITLE];
} wl_obj_t;

/* -------------------------------------------------------------------------- */
/* 全局状态                                                                   */
/* -------------------------------------------------------------------------- */
static wl_obj_t  g_obj[WL_MAX_OBJ];
static int32_t   g_client_fd = -1;
static uint32_t  g_serial = 1u;
static uint32_t  g_pointer = 0u;
static uint32_t  g_keyboard = 0u;
static uint32_t  g_pointer_surface = 0u;
static int       g_pointer_entered = 0;
static int       g_keyboard_entered = 0;
static int       g_win_open = 0;
static int       g_first_frame = 0;
static skygui_win_t g_win;
static int32_t    g_pending_scm_fd = -1;
static char      g_window_title[WL_MAX_TITLE] = "Wayland - wayland_demo";

static uint8_t   g_rx[WL_RX_CAP];
static uint32_t  g_rx_len = 0u;

/* -------------------------------------------------------------------------- */
/* 原始系统调用封装（无 libc）                                                 */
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

static void log_write(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    (void)lx_sys6(LX_NR_write, 1u, (uint64_t)(uintptr_t)s,
                  (uint64_t)n, 0, 0, 0);
}

static void log_int(const char *pre, int32_t v)
{
    char tmp[16];
    char out[24];
    int p = 0, q = 0;
    log_write(pre);
    if (v < 0) { out[q++] = '-'; v = -v; }
    if (v == 0) tmp[p++] = '0';
    while (v > 0) { tmp[p++] = (char)('0' + (v % 10)); v /= 10; }
    while (p > 0) out[q++] = tmp[--p];
    out[q] = '\0';
    log_write(out);
    log_write("\n");
}

struct lx_timespec { int64_t sec; int64_t nsec; };

static void sleep_ms(uint32_t ms)
{
    struct lx_timespec req, rem;
    req.sec = (int64_t)(ms / 1000u);
    req.nsec = (int64_t)((ms % 1000u) * 1000000u);
    rem.sec = 0;
    rem.nsec = 0;
    long rc = lx_sys6(LX_NR_nanosleep, (uint64_t)(uintptr_t)&req,
                      (uint64_t)(uintptr_t)&rem, 0, 0, 0, 0);
    if (rc >= 0) return;
    struct lx_timespec t0, t1;
    (void)lx_sys6(LX_NR_clock_gettime, 1u, (uint64_t)(uintptr_t)&t0,
                  0, 0, 0, 0);
    int64_t target_ns = (int64_t)ms * 1000000;
    for (;;) {
        (void)lx_sys6(LX_NR_clock_gettime, 1u, (uint64_t)(uintptr_t)&t1,
                      0, 0, 0, 0);
        int64_t el = (t1.sec - t0.sec) * 1000000000ll + (t1.nsec - t0.nsec);
        if (el >= target_ns) break;
    }
}

/* -------------------------------------------------------------------------- */
/* 小型内存 / 字符串工具                                                      */
/* -------------------------------------------------------------------------- */
static void wl_memset(void *d, uint8_t v, size_t n)
{
    uint8_t *p = (uint8_t *)d;
    for (size_t i = 0; i < n; i++) p[i] = v;
}

static void wl_memcpy(void *d, const void *s, size_t n)
{
    uint8_t *dp = (uint8_t *)d;
    const uint8_t *sp = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
}

static int wl_strcmp(const char *a, const char *b)
{
    while (*a && (*a == *b)) { a++; b++; }
    return (int)((unsigned char)*a - (unsigned char)*b);
}

static size_t wl_strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static void wl_strncpy(char *out, size_t cap, const char *in, size_t n)
{
    size_t i = 0;
    for (; i + 1 < cap && i < n && in[i]; i++) out[i] = in[i];
    for (; i < cap; i++) out[i] = '\0';
}

/* -------------------------------------------------------------------------- */
/* 对象表                                                                     */
/* -------------------------------------------------------------------------- */
static wl_obj_t *obj_find(uint32_t id)
{
    if (id == 0u || id >= WL_MAX_OBJ) return 0;
    wl_obj_t *o = &g_obj[id];
    return o->used ? o : 0;
}

static wl_obj_t *obj_new(uint32_t id, uint32_t kind)
{
    if (id == 0u || id >= WL_MAX_OBJ) return 0;
    wl_obj_t *o = &g_obj[id];
    wl_memset(o, 0, sizeof(*o));
    o->used = 1u;
    o->kind = kind;
    return o;
}

/* -------------------------------------------------------------------------- */
/* 发送侧：wire 编码缓冲                                                      */
/* -------------------------------------------------------------------------- */
static uint8_t  g_tx[WL_TX_CAP];
static uint32_t g_tx_len = 0u;
static uint32_t g_tx_obj = 0u;
static uint32_t g_tx_op = 0u;

static void tx_begin(uint32_t obj, uint32_t opcode)
{
    g_tx_len = 8u;
    g_tx_obj = obj;
    g_tx_op = opcode;
}

static int tx_put(const void *data, uint32_t n)
{
    if (g_tx_len + n > WL_TX_CAP) return -1;
    wl_memcpy(g_tx + g_tx_len, data, n);
    g_tx_len += n;
    return 0;
}

static void tx_u32(uint32_t v)
{
    (void)tx_put(&v, 4u);
}

static void tx_i32(int32_t v)
{
    uint32_t u = (uint32_t)v;
    (void)tx_put(&u, 4u);
}

static void tx_fixed(int32_t v)
{
    int32_t f = v * 65536;
    (void)tx_put(&f, 4u);
}

static void tx_string(const char *s)
{
    uint32_t len = (uint32_t)wl_strlen(s);
    uint32_t total = len + 1u;            /* 含 NUL */
    uint32_t pad = (4u - (total & 3u)) & 3u;
    tx_u32(total);
    (void)tx_put(s, len);
    uint8_t zero = 0u;
    (void)tx_put(&zero, 1u);
    for (uint32_t i = 0; i < pad; i++) (void)tx_put(&zero, 1u);
}

static void tx_array(const uint8_t *data, uint32_t len)
{
    uint32_t pad = (4u - (len & 3u)) & 3u;
    tx_u32(len);
    if (len) (void)tx_put(data, len);
    uint8_t zero = 0u;
    for (uint32_t i = 0; i < pad; i++) (void)tx_put(&zero, 1u);
}

static int tx_flush(void)
{
    /* 补齐到 4 字节对齐（消息体已在各类型中对齐，这里仅兜底整包长度）。 */
    uint32_t aligned = (g_tx_len + 3u) & ~3u;
    while (g_tx_len < aligned) { g_tx[g_tx_len++] = 0u; }
    g_tx[0] = (uint8_t)(g_tx_obj & 0xFFu);
    g_tx[1] = (uint8_t)((g_tx_obj >> 8) & 0xFFu);
    g_tx[2] = (uint8_t)((g_tx_obj >> 16) & 0xFFu);
    g_tx[3] = (uint8_t)((g_tx_obj >> 24) & 0xFFu);
    uint32_t head = (g_tx_len << 16) | (g_tx_op & 0xFFFFu);
    g_tx[4] = (uint8_t)(head & 0xFFu);
    g_tx[5] = (uint8_t)((head >> 8) & 0xFFu);
    g_tx[6] = (uint8_t)((head >> 16) & 0xFFu);
    g_tx[7] = (uint8_t)((head >> 24) & 0xFFu);

    uint32_t off = 0u;
    while (off < g_tx_len) {
        long n = lx_sys6(LX_NR_write, (uint64_t)g_client_fd,
                         (uint64_t)(uintptr_t)(g_tx + off),
                         (uint64_t)(g_tx_len - off), 0, 0, 0);
        if (n <= 0) return -1;
        off += (uint32_t)n;
    }
    return 0;
}

static uint32_t next_serial(void)
{
    uint32_t s = g_serial;
    g_serial++;
    return s;
}

/* -------------------------------------------------------------------------- */
/* 服务端 -> 客户端事件封装                                                   */
/* -------------------------------------------------------------------------- */
static void ev_registry_global(uint32_t reg, uint32_t name,
                               const char *iface, uint32_t ver)
{
    tx_begin(reg, 0u);
    tx_u32(name);
    tx_string(iface);
    tx_u32(ver);
    (void)tx_flush();
}

static void ev_callback_done(uint32_t cb, uint32_t serial)
{
    tx_begin(cb, 0u);
    tx_u32(serial);
    (void)tx_flush();
}

static void ev_shm_format(uint32_t shm, uint32_t fmt)
{
    tx_begin(shm, 0u);
    tx_u32(fmt);
    (void)tx_flush();
}

static void ev_seat_caps(uint32_t seat, uint32_t caps)
{
    tx_begin(seat, 0u);
    tx_u32(caps);
    (void)tx_flush();
}

static void ev_toplevel_configure(uint32_t tl, int32_t w, int32_t h)
{
    tx_begin(tl, 0u);
    tx_i32(w);
    tx_i32(h);
    tx_array(0, 0u);                 /* 空 states 数组 */
    (void)tx_flush();
}

static void ev_surface_configure(uint32_t xs, uint32_t serial)
{
    tx_begin(xs, 0u);
    tx_u32(serial);
    (void)tx_flush();
}

static void ev_pointer_enter(uint32_t ptr, uint32_t serial, uint32_t surf,
                             int32_t x, int32_t y)
{
    tx_begin(ptr, 0u);
    tx_u32(serial);
    tx_u32(surf);
    tx_fixed(x);
    tx_fixed(y);
    (void)tx_flush();
}

static void ev_pointer_leave(uint32_t ptr, uint32_t serial, uint32_t surf)
{
    tx_begin(ptr, 1u);
    tx_u32(serial);
    tx_u32(surf);
    (void)tx_flush();
}

static void ev_pointer_motion(uint32_t ptr, uint32_t time, int32_t x, int32_t y)
{
    tx_begin(ptr, 2u);
    tx_u32(time);
    tx_fixed(x);
    tx_fixed(y);
    (void)tx_flush();
}

static void ev_pointer_button(uint32_t ptr, uint32_t serial, uint32_t time,
                              uint32_t button, uint32_t state)
{
    tx_begin(ptr, 3u);
    tx_u32(serial);
    tx_u32(time);
    tx_u32(button);
    tx_u32(state);
    (void)tx_flush();
}

static void ev_pointer_axis(uint32_t ptr, uint32_t time, uint32_t axis,
                            int32_t value)
{
    tx_begin(ptr, 4u);
    tx_u32(time);
    tx_u32(axis);
    tx_fixed(value);
    (void)tx_flush();
}

static void ev_keyboard_enter(uint32_t kb, uint32_t serial, uint32_t surf)
{
    tx_begin(kb, 1u);
    tx_u32(serial);
    tx_u32(surf);
    tx_array(0, 0u);
    (void)tx_flush();
}

static void ev_keyboard_leave(uint32_t kb, uint32_t serial, uint32_t surf)
{
    tx_begin(kb, 2u);
    tx_u32(serial);
    tx_u32(surf);
    (void)tx_flush();
}

static void ev_keyboard_key(uint32_t kb, uint32_t serial, uint32_t time,
                            uint32_t key, uint32_t state)
{
    tx_begin(kb, 3u);
    tx_u32(serial);
    tx_u32(time);
    tx_u32(key);
    tx_u32(state);
    (void)tx_flush();
}

static void ev_buffer_release(uint32_t buffer)
{
    tx_begin(buffer, 0u);
    (void)tx_flush();
}

static void ev_toplevel_close(uint32_t tl)
{
    tx_begin(tl, 1u);
    (void)tx_flush();
}

/* -------------------------------------------------------------------------- */
/* 接收侧：wire 消息解析游标                                                  */
/* -------------------------------------------------------------------------- */
typedef struct {
    const uint8_t *p;
    uint32_t len;
    uint32_t off;
} rd_t;

static uint32_t rd_u32(rd_t *r)
{
    if (r->off + 4u > r->len) return 0u;
    const uint8_t *q = r->p + r->off;
    r->off += 4u;
    return (uint32_t)q[0] | ((uint32_t)q[1] << 8) |
           ((uint32_t)q[2] << 16) | ((uint32_t)q[3] << 24);
}

static int32_t rd_i32(rd_t *r) { return (int32_t)rd_u32(r); }

static int rd_string(rd_t *r, char *out, size_t cap)
{
    uint32_t total = rd_u32(r);
    if (total == 0u || r->off > r->len || total > r->len - r->off) return -1;
    uint32_t avail = r->len - r->off;
    uint32_t n = total - 1u;                 /* 去掉 NUL */
    if (n > avail) n = avail;
    if (n > cap - 1u) n = (uint32_t)(cap - 1u);
    wl_memcpy(out, r->p + r->off, n);
    out[n] = '\0';
    uint32_t pad = (4u - (total & 3u)) & 3u;
    if (r->off + total + pad > r->len) return -1;
    r->off += total + pad;
    return 0;
}

/* -------------------------------------------------------------------------- */
/* 全局公告                                                                   */
/* -------------------------------------------------------------------------- */
static void announce_globals(uint32_t reg)
{
    ev_registry_global(reg, 1u, "wl_compositor", 1u);
    ev_registry_global(reg, 2u, "wl_shm", 1u);
    ev_registry_global(reg, 3u, "wl_seat", 1u);
    ev_registry_global(reg, 4u, "xdg_wm_base", 1u);
    log_write("[wlsrv] registry sent\n");
}

/* -------------------------------------------------------------------------- */
/* SCM_RIGHTS 稳健解析：从 msg_control 中取首个 SCM_RIGHTS 描述符。            */
/* 返回 -1 表示无合法 fd；长度 / 对齐 / level / type 全部做边界检查。          */
/* -------------------------------------------------------------------------- */
struct lx_cmsghdr {
    uint64_t cmsg_len;
    int32_t  cmsg_level;
    int32_t  cmsg_type;
};

static uint32_t cmsg_align(uint32_t len)
{
    return (len + 7u) & ~7u;
}

static int32_t parse_scm_rights(const uint8_t *ctrl, size_t ctrl_len)
{
    if (!ctrl || ctrl_len < sizeof(struct lx_cmsghdr)) return -1;
    size_t off = 0;
    while (off + sizeof(struct lx_cmsghdr) <= ctrl_len) {
        const struct lx_cmsghdr *c = (const struct lx_cmsghdr *)(ctrl + off);
        uint64_t clen = c->cmsg_len;
        if (clen < sizeof(struct lx_cmsghdr)) break;
        if (clen > ctrl_len - off) break;
        if (c->cmsg_level == (int32_t)SOL_SOCKET &&
            c->cmsg_type == (int32_t)SCM_RIGHTS) {
            size_t data_off = off + cmsg_align((uint32_t)sizeof(struct lx_cmsghdr));
            if (data_off + 4u > ctrl_len) break;
            if (clen - cmsg_align((uint32_t)sizeof(struct lx_cmsghdr)) < 4u) break;
            const uint8_t *dp = ctrl + data_off;
            int32_t fd = (int32_t)dp[0] | ((int32_t)dp[1] << 8) |
                         ((int32_t)dp[2] << 16) | ((int32_t)dp[3] << 24);
            return fd;
        }
        uint32_t aligned = cmsg_align((uint32_t)clen);
        if (aligned == 0u) break;
        off += aligned;
    }
    return -1;
}

/* -------------------------------------------------------------------------- */
/* shm pool / buffer 合成                                                      */
/* -------------------------------------------------------------------------- */
static int32_t pool_map(wl_obj_t *pool)
{
    if (pool->pool_map != 0u) return 0;
    if (pool->pool_fd < 0 || pool->pool_size == 0u) return -1;
    uint32_t len = (pool->pool_size + 4095u) & ~4095u;
    uint64_t va = (uint64_t)lx_sys6(LX_NR_mmap, 0u, (uint64_t)len,
                                    (uint64_t)(PROT_READ | PROT_WRITE),
                                    (uint64_t)MAP_SHARED,
                                    (uint64_t)pool->pool_fd, 0u);
    if ((int64_t)va < 0) {
        log_int("[wlsrv] pool mmap failed rc=", (int32_t)(int64_t)va);
        return -1;
    }
    pool->pool_map = va;
    return 0;
}

static void compose_buffer(const wl_obj_t *buf)
{
    const wl_obj_t *pool = obj_find(buf->pool);
    if (!pool || pool->pool_map == 0u) return;
    if (buf->bw <= 0 || buf->bh <= 0 || buf->bstride < 4) return;

    const uint8_t *src = (const uint8_t *)(uintptr_t)pool->pool_map +
                         (uint64_t)buf->off;
    int32_t w = buf->bw;
    int32_t h = buf->bh;
    int32_t dst_w = (int32_t)g_win.info.width;
    int32_t dst_h = (int32_t)g_win.info.height;
    int32_t dst_st = (int32_t)(g_win.info.pitch / 4u);
    uint32_t *dst = (uint32_t *)(uintptr_t)g_win.info.surface_va;
    if (w > dst_w) w = dst_w;
    if (h > dst_h) h = dst_h;

    for (int32_t y = 0; y < h; y++) {
        const uint8_t *srow = src + (size_t)y * (size_t)buf->bstride;
        uint32_t *drow = dst + (size_t)y * (size_t)dst_st;
        for (int32_t x = 0; x < w; x++) {
            const uint8_t *px = srow + (size_t)x * 4u;
            uint32_t v = (uint32_t)px[0] | ((uint32_t)px[1] << 8) |
                         ((uint32_t)px[2] << 16) | ((uint32_t)px[3] << 24);
            if (buf->bformat == WL_SHM_FORMAT_XRGB8888) {
                v |= 0xFF000000u;         /* XRGB -> 强制不透明 */
            }
            drow[x] = v;
        }
    }
}

static void surface_commit(uint32_t surf_id, wl_obj_t *surf)
{
    wl_obj_t *buf = obj_find(surf->buffer);
    if (buf && buf->kind == WL_OBJ_BUFFER) {
        wl_obj_t *pool = obj_find(buf->pool);
        if (pool) {
            if (pool_map(pool) == 0) {
                if (!g_win_open) {
                    long rc = skygui_open(&g_win, 560u, 360u, g_window_title);
                    if (rc < 0) {
                        log_int("[wlsrv] skygui open failed rc=", (int32_t)rc);
                        return;
                    }
                    g_win_open = 1;
                    skygui_clear(&g_win, 0xFF0A1626u);
                }
                compose_buffer(buf);
                if (g_pointer_entered && g_pointer_surface != surf_id) {
                    ev_pointer_leave(g_pointer, next_serial(), g_pointer_surface);
                    g_pointer_entered = 0;
                }
                g_pointer_surface = surf_id;
                skygui_commit(&g_win);
                log_write("[wlsrv] surface committed\n");
                if (!g_first_frame) {
                    g_first_frame = 1;
                    log_write("[wlsrv] first frame\n");
                }
                /* 帧回调 */
                if (surf->frame_cb != 0u) {
                    ev_callback_done(surf->frame_cb, next_serial());
                    surf->frame_cb = 0u;
                }
                /* 缓冲释放 */
                ev_buffer_release(surf->buffer);
            }
        }
    } else {
        /* 无缓冲：仅标记提交，不合成。 */
        if (g_win_open) skygui_commit(&g_win);
        log_write("[wlsrv] surface committed\n");
    }
}

/* -------------------------------------------------------------------------- */
/* 客户端 -> 服务端请求分发                                                    */
/* -------------------------------------------------------------------------- */
static void dispatch(uint32_t obj_id, uint32_t opcode,
                     const uint8_t *payload, uint32_t len, int32_t scm_fd)
{
    wl_obj_t *o = obj_find(obj_id);
    if (!o) {
        log_write("[wlsrv] unknown object id\n");
        return;
    }
    rd_t rd = { payload, len, 0u };

    /* SCM_RIGHTS 可能随之前残留的流字节一起被 recvmsg 读出，且 fd 只属于
     * wl_shm.create_pool；先挂起，等真正的 create_pool 消息再消费。 */
    if (scm_fd >= 0) g_pending_scm_fd = scm_fd;

    switch (o->kind) {

    case WL_OBJ_DISPLAY:
        if (opcode == 0u) {                      /* sync(new_id) */
            uint32_t cb = rd_u32(&rd);
            (void)obj_new(cb, WL_OBJ_CALLBACK);
            ev_callback_done(cb, next_serial());
        } else if (opcode == 1u) {               /* get_registry(new_id) */
            uint32_t reg = rd_u32(&rd);
            (void)obj_new(reg, WL_OBJ_REGISTRY);
            announce_globals(reg);
        }
        break;

    case WL_OBJ_REGISTRY:
        if (opcode == 0u) {                       /* bind */
            uint32_t name = rd_u32(&rd);
            char iface[64];
            if (rd_string(&rd, iface, sizeof(iface)) < 0) break;
            uint32_t ver = rd_u32(&rd);
            uint32_t id = rd_u32(&rd);
            (void)name; (void)ver;
            if (!wl_strcmp(iface, "wl_compositor")) {
                (void)obj_new(id, WL_OBJ_COMPOSITOR);
            } else if (!wl_strcmp(iface, "wl_shm")) {
                (void)obj_new(id, WL_OBJ_SHM);
                ev_shm_format(id, WL_SHM_FORMAT_ARGB8888);
                ev_shm_format(id, WL_SHM_FORMAT_XRGB8888);
            } else if (!wl_strcmp(iface, "wl_seat")) {
                (void)obj_new(id, WL_OBJ_SEAT);
                ev_seat_caps(id, WL_SEAT_CAP_POINTER | WL_SEAT_CAP_KEYBOARD);
            } else if (!wl_strcmp(iface, "xdg_wm_base")) {
                (void)obj_new(id, WL_OBJ_XDG_WM_BASE);
            } else {
                log_write("[wlsrv] unsupported interface\n");
            }
        }
        break;

    case WL_OBJ_COMPOSITOR:
        if (opcode == 0u) {                       /* create_surface */
            uint32_t id = rd_u32(&rd);
            (void)obj_new(id, WL_OBJ_SURFACE);
        } else if (opcode == 1u) {                /* create_region: 忽略 */
            uint32_t id = rd_u32(&rd);
            (void)obj_new(id, WL_OBJ_NONE);
        }
        break;

    case WL_OBJ_SHM:
        if (opcode == 0u) {                        /* create_pool */
            uint32_t id = rd_u32(&rd);
            uint32_t size = rd_u32(&rd);
            wl_obj_t *pool = obj_new(id, WL_OBJ_SHM_POOL);
            int32_t pool_fd = g_pending_scm_fd;
            g_pending_scm_fd = -1;
            if (pool) {
                pool->pool_fd = pool_fd;
                pool->pool_size = size;
            }
        }
        break;

    case WL_OBJ_SHM_POOL:
        if (opcode == 0u) {                        /* create_buffer */
            uint32_t id = rd_u32(&rd);
            int32_t off = rd_i32(&rd);
            int32_t bw = rd_i32(&rd);
            int32_t bh = rd_i32(&rd);
            int32_t stride = rd_i32(&rd);
            uint32_t fmt = rd_u32(&rd);
            wl_obj_t *buf = obj_new(id, WL_OBJ_BUFFER);
            if (buf) {
                buf->pool = obj_id;
                buf->off = off;
                buf->bw = bw;
                buf->bh = bh;
                buf->bstride = stride;
                buf->bformat = fmt;
            }
        } else if (opcode == 2u) {                /* resize */
            o->pool_size = rd_u32(&rd);
        }
        break;

    case WL_OBJ_BUFFER:
        /* destroy(opcode 0) 由客户端回收，服务端无需动作。 */
        break;

    case WL_OBJ_SURFACE:
        switch (opcode) {
        case 1u: {                                /* attach */
            uint32_t buf = rd_u32(&rd);
            int32_t dx = rd_i32(&rd);
            int32_t dy = rd_i32(&rd);
            o->buffer = buf;
            o->attach_dx = dx;
            o->attach_dy = dy;
            break;
        }
        case 2u: case 9u: {                       /* damage / damage_buffer */
            (void)rd_i32(&rd); (void)rd_i32(&rd);
            (void)rd_i32(&rd); (void)rd_i32(&rd);
            break;
        }
        case 3u: {                                /* frame */
            o->frame_cb = rd_u32(&rd);
            break;
        }
        case 4u: case 5u: case 7u: case 8u:       /* region / transform / scale */
            break;
        case 6u:                                  /* commit */
            surface_commit(obj_id, o);
            break;
        default:
            break;
        }
        break;

    case WL_OBJ_XDG_WM_BASE:
        if (opcode == 2u) {                       /* get_xdg_surface */
            uint32_t id = rd_u32(&rd);
            uint32_t surf = rd_u32(&rd);
            wl_obj_t *xs = obj_new(id, WL_OBJ_XDG_SURFACE);
            wl_obj_t *s = obj_find(surf);
            if (xs && s) {
                xs->surf = surf;
                s->xdg_surface = id;
            }
        }
        break;

    case WL_OBJ_XDG_SURFACE:
        if (opcode == 1u) {                        /* get_toplevel */
            uint32_t id = rd_u32(&rd);
            wl_obj_t *tl = obj_new(id, WL_OBJ_XDG_TOPLEVEL);
            wl_obj_t *s = obj_find(o->surf);
            if (tl && s) {
                tl->xtoplevel = id;
                o->xtoplevel = id;
                tl->surf = o->surf;
                /* configure 序列：toplevel 先 configure，surface 后 configure。 */
                ev_toplevel_configure(id, 0, 0);
                ev_surface_configure(obj_id, next_serial());
            }
        } else if (opcode == 4u) {                  /* ack_configure */
            (void)rd_u32(&rd);
        }
        break;

    case WL_OBJ_XDG_TOPLEVEL:
        if (opcode == 2u) {                        /* set_title */
            char t[WL_MAX_TITLE];
            if (rd_string(&rd, t, sizeof(t)) == 0) {
                wl_strncpy(g_window_title, sizeof(g_window_title), t,
                          wl_strlen(t));
                wl_strncpy(o->title, sizeof(o->title), t, wl_strlen(t));
            }
        } else if (opcode == 3u) {                 /* set_app_id: 忽略 */
            char app[64];
            (void)rd_string(&rd, app, sizeof(app));
        }
        break;

    case WL_OBJ_SEAT:
        if (opcode == 0u) {                         /* get_pointer */
            uint32_t id = rd_u32(&rd);
            (void)obj_new(id, WL_OBJ_POINTER);
            g_pointer = id;
        } else if (opcode == 1u) {                  /* get_keyboard */
            uint32_t id = rd_u32(&rd);
            (void)obj_new(id, WL_OBJ_KEYBOARD);
            g_keyboard = id;
        } else if (opcode == 2u) {                  /* get_touch: 忽略 */
            (void)rd_u32(&rd);
        }
        break;

    case WL_OBJ_POINTER:
        /* set_cursor 等请求 v1 忽略。 */
        break;

    case WL_OBJ_KEYBOARD:
        break;

    default:
        break;
    }
}

/* -------------------------------------------------------------------------- */
/* 键盘键码映射：skygui keycode -> evdev 键码                                */
/* -------------------------------------------------------------------------- */
static uint32_t keycode_to_evdev(uint32_t k)
{
    if (k >= 0x30u && k <= 0x39u) return 0x0Bu + (k - 0x30u); /* 0-9 */
    if (k >= 'a' && k <= 'z') return 0x1Eu + (k - 'a');
    if (k >= 'A' && k <= 'Z') return 0x1Eu + (k - 'A');
    switch (k) {
    case SKYGUI_KEY_ENTER:   return 28u;
    case SKYGUI_KEY_ESC:     return 1u;
    case SKYGUI_KEY_BACKSPACE: return 14u;
    case SKYGUI_KEY_TAB:     return 15u;
    case SKYGUI_KEY_LEFT:     return 105u;
    case SKYGUI_KEY_UP:       return 103u;
    case SKYGUI_KEY_RIGHT:    return 106u;
    case SKYGUI_KEY_DOWN:     return 108u;
    case SKYGUI_KEY_DELETE:   return 111u;
    case SKYGUI_KEY_HOME:     return 102u;
    case SKYGUI_KEY_END:      return 107u;
    case ' ':                 return 57u;
    case '.':                 return 52u;
    case ',':                 return 51u;
    case '-':                 return 12u;
    case '=':                 return 13u;
    case '/':                 return 53u;
    case ';':                 return 39u;
    case '\'':                return 40u;
    case '[':                 return 26u;
    case ']':                 return 27u;
    case '\\':                return 43u;
    case '`':                 return 41u;
    case '*':                 return 55u;
    case '+':                 return 48u;
    default:                  return k;
    }
}

/* -------------------------------------------------------------------------- */
/* 输入轮询：skygui 事件 -> Wayland 事件                                       */
/* 返回 1 表示收到窗口关闭请求。                                               */
/* -------------------------------------------------------------------------- */
static int poll_input(void)
{
    if (!g_win_open) return 0;
    skygui_event_t ev;
    while (skygui_poll(&g_win, &ev) == 1) {
        switch (ev.type) {
        case SKYGUI_EV_MOUSE_MOVE:
            if (g_pointer != 0u) {
                if (!g_pointer_entered) {
                    ev_pointer_enter(g_pointer, next_serial(),
                                     g_pointer_surface, ev.x, ev.y);
                    g_pointer_entered = 1;
                } else {
                    ev_pointer_motion(g_pointer, 0u, ev.x, ev.y);
                }
            }
            break;
        case SKYGUI_EV_MOUSE_DOWN:
        case SKYGUI_EV_MOUSE_UP: {
            uint32_t button = 0u;
            uint32_t state = (ev.type == SKYGUI_EV_MOUSE_DOWN) ? 1u : 0u;
            if (ev.buttons & SKYGUI_BTN_LEFT)  button = BTN_LEFT;
            else if (ev.buttons & SKYGUI_BTN_RIGHT) button = BTN_RIGHT;
            else if (ev.buttons & SKYGUI_BTN_MIDDLE) button = BTN_MIDDLE;
            else if (ev.type == SKYGUI_EV_MOUSE_DOWN) button = BTN_LEFT;
            if (button != 0u && g_pointer != 0u) {
                if (!g_pointer_entered) {
                    ev_pointer_enter(g_pointer, next_serial(),
                                     g_pointer_surface, ev.x, ev.y);
                    g_pointer_entered = 1;
                }
                ev_pointer_button(g_pointer, next_serial(), 0u, button, state);
            }
            break;
        }
        case SKYGUI_EV_WHEEL:
            if (g_pointer != 0u) {
                int32_t val = ev.wheel > 0 ? 1 : -1;
                ev_pointer_axis(g_pointer, 0u, 0u, val);
            }
            break;
        case SKYGUI_EV_KEY_DOWN:
        case SKYGUI_EV_KEY_UP: {
            uint32_t state = (ev.type == SKYGUI_EV_KEY_DOWN) ? 1u : 0u;
            uint32_t key = keycode_to_evdev(ev.keycode);
            if (g_keyboard != 0u) {
                if (!g_keyboard_entered) {
                    ev_keyboard_enter(g_keyboard, next_serial(), g_pointer_surface);
                    g_keyboard_entered = 1;
                }
                ev_keyboard_key(g_keyboard, next_serial(), 0u, key, state);
            }
            break;
        }
        case SKYGUI_EV_CLOSE:
            return 1;
        default:
            break;
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* 连接接收：msgsghdr / iovec / cmsg 本地布局（x86_64）                       */
/* -------------------------------------------------------------------------- */
struct lx_iovec {
    uint64_t iov_base;
    uint64_t iov_len;
};

struct lx_msghdr {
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

static uint8_t g_ctrl[256];

/* 从连接接收并解析尽可能多的完整消息；返回 0 正常，<0 连接错误。 */
static int recv_dispatch(void)
{
    struct lx_iovec iov;
    struct lx_msghdr msg;
    uint8_t one[4096];

    iov.iov_base = (uint64_t)(uintptr_t)one;
    iov.iov_len = sizeof(one);
    wl_memset(&msg, 0, sizeof(msg));
    msg.msg_iov = (uint64_t)(uintptr_t)&iov;
    msg.msg_iovlen = 1u;
    msg.msg_control = (uint64_t)(uintptr_t)g_ctrl;
    msg.msg_controllen = sizeof(g_ctrl);

    long n = lx_sys6(LX_NR_recvmsg, (uint64_t)g_client_fd,
                     (uint64_t)(uintptr_t)&msg, 0u, 0, 0, 0);
    if (n <= 0) return -1;

    int32_t scm_fd = -1;
    if (msg.msg_controllen > 0u) {
        scm_fd = parse_scm_rights(g_ctrl, (size_t)msg.msg_controllen);
    }

    uint32_t got = (uint32_t)n;
    if (g_rx_len + got > WL_RX_CAP) return -1;
    wl_memcpy(g_rx + g_rx_len, one, got);
    g_rx_len += got;

    uint32_t off = 0u;
    while (off + 8u <= g_rx_len) {
        const uint8_t *h = g_rx + off;
        uint32_t obj_id = (uint32_t)h[0] | ((uint32_t)h[1] << 8) |
                          ((uint32_t)h[2] << 16) | ((uint32_t)h[3] << 24);
        uint32_t size_op = (uint32_t)h[4] | ((uint32_t)h[5] << 8) |
                           ((uint32_t)h[6] << 16) | ((uint32_t)h[7] << 24);
        uint32_t size = size_op >> 16;
        uint32_t opcode = size_op & 0xFFFFu;
        if (size < 8u || size > WL_MSG_MAX || (size & 3u) != 0u) return -1;
        if (off + size > g_rx_len) break;          /* 消息未到齐 */
        dispatch(obj_id, opcode, g_rx + off + 8u, size - 8u, scm_fd);
        scm_fd = -1;                               /* fd 仅归属首条消息 */
        off += size;
    }
    /* 已消费部分前移。 */
    if (off > 0u) {
        g_rx_len -= off;
        if (g_rx_len > 0u) wl_memcpy(g_rx, g_rx + off, g_rx_len);
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* 主流程                                                                     */
/* -------------------------------------------------------------------------- */
static int wayland_server_main(void)
{
    struct sockaddr_un {
        uint16_t family;
        char path[108];
    } addr;
    wl_memset(&addr, 0, sizeof(addr));
    addr.family = AF_UNIX;
    const char *path = "/tmp/wayland-0";
    wl_strncpy(addr.path, sizeof(addr.path), path, wl_strlen(path));
    uint32_t addrlen = (uint32_t)(2u + wl_strlen(path) + 1u);

    int32_t lfd = (int32_t)lx_sys6(LX_NR_socket, (uint64_t)AF_UNIX,
                                   (uint64_t)(SOCK_STREAM | SOCK_CLOEXEC),
                                   0u, 0, 0, 0);
    if (lfd < 0) {
        log_int("[wlsrv] socket failed rc=", lfd);
        return 1;
    }
    long rc = lx_sys6(LX_NR_bind, (uint64_t)lfd,
                      (uint64_t)(uintptr_t)&addr, (uint64_t)addrlen, 0, 0, 0);
    if (rc < 0) {
        log_int("[wlsrv] bind failed rc=", (int32_t)rc);
        (void)lx_sys6(LX_NR_close, (uint64_t)lfd, 0, 0, 0, 0, 0);
        return 1;
    }
    rc = lx_sys6(LX_NR_listen, (uint64_t)lfd, 1u, 0, 0, 0, 0);
    if (rc < 0) {
        log_int("[wlsrv] listen failed rc=", (int32_t)rc);
        (void)lx_sys6(LX_NR_close, (uint64_t)lfd, 0, 0, 0, 0, 0);
        return 1;
    }
    log_write("[wlsrv] listening\n");

    int32_t cfd = (int32_t)lx_sys6(LX_NR_accept, (uint64_t)lfd, 0u, 0u, 0, 0, 0);
    if (cfd < 0) {
        log_int("[wlsrv] accept failed rc=", cfd);
        (void)lx_sys6(LX_NR_close, (uint64_t)lfd, 0, 0, 0, 0, 0);
        return 1;
    }
    g_client_fd = cfd;
    log_write("[wlsrv] client connected\n");

    /* 注册 display 对象（id 1，标准约定）。 */
    (void)obj_new(1u, WL_OBJ_DISPLAY);

    struct {
        int32_t  fd;
        uint16_t events;
        uint16_t revents;
    } pfd[1];

    int closed = 0;
    while (!closed) {
        pfd[0].fd = cfd;
        pfd[0].events = (uint16_t)POLLIN;
        pfd[0].revents = 0u;
        long pr = lx_sys6(LX_NR_poll, (uint64_t)(uintptr_t)pfd, 1u, 50u,
                          0, 0, 0);
        if (pr > 0) {
            if (pfd[0].revents & (POLLERR | POLLHUP)) {
                closed = 1;
                break;
            }
            if (pfd[0].revents & POLLIN) {
                if (recv_dispatch() < 0) { closed = 1; break; }
            }
        }
        if (poll_input()) {
            /* 离开指针/键盘焦点，随后向客户端发送 toplevel.close。 */
            if (g_pointer_entered && g_pointer != 0u) {
                ev_pointer_leave(g_pointer, next_serial(), g_pointer_surface);
                g_pointer_entered = 0;
            }
            if (g_keyboard_entered && g_keyboard != 0u) {
                ev_keyboard_leave(g_keyboard, next_serial(), g_pointer_surface);
                g_keyboard_entered = 0;
            }
            for (uint32_t i = 1u; i < WL_MAX_OBJ; i++) {
                wl_obj_t *o = &g_obj[i];
                if (o->used && o->kind == WL_OBJ_XDG_TOPLEVEL) {
                    ev_toplevel_close(i);
                    break;
                }
            }
            sleep_ms(50u);
            closed = 1;
            break;
        }
    }

    log_write("[wlsrv] done\n");
    if (g_win_open) skygui_close(&g_win);
    (void)lx_sys6(LX_NR_shutdown, (uint64_t)cfd, 2u, 0, 0, 0, 0);
    (void)lx_sys6(LX_NR_close, (uint64_t)cfd, 0, 0, 0, 0, 0);
    (void)lx_sys6(LX_NR_close, (uint64_t)lfd, 0, 0, 0, 0, 0);
    return 0;
}

__attribute__((noreturn, force_align_arg_pointer))
void _start(void)
{
    int code = wayland_server_main();
    (void)lx_sys6(LX_NR_exit, (uint64_t)(uint32_t)code, 0, 0, 0, 0, 0);
    for (;;) { }
}
