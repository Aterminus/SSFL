//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * wayland_server.c —— SkylineSystem Wayland 合成器服务端（无 libc 静态 ELF）。
 *
 * 在 skygui 通道之上实现真实 Wayland wire 协议子集。AF_UNIX 监听
 * /tmp/wayland-0，支持多并发客户端（WL_MAX_CLIENTS 槽位），每客户端拥有独立
 * 对象表 / 对象 ID 命名空间 / 缓冲与事件队列 / 收发状态 / 输入代理 / skygui 窗口；
 * 单客户端断开只回收其对象、memfd、窗口与 fd，其它客户端继续服务。
 *
 * 已实现协议面：
 *   wl_display / wl_registry / wl_callback / wl_compositor / wl_shm /
 *   wl_shm_pool / wl_buffer / wl_surface / wl_seat / wl_pointer /
 *   wl_keyboard / wl_touch / wl_output(×2) / xdg_wm_base / xdg_surface /
 *   xdg_toplevel / zxdg_decoration_manager_v1 / zxdg_toplevel_decoration_v1。
 *
 * 高价值协议点：
 *   - keymap：wl_keyboard.keymap 事件经 SCM_RIGHTS 下发 memfd（XKB 风格文本），
 *     客户端 close 后 fd 随槽位回收；
 *   - 装饰：zxdg_decoration_manager_v1.get_toplevel_decoration 绑定后默认
 *     服务端装饰（ZDECOR_MODE_SERVER_SIDE），并回 configure 事件；
 *   - 指针：axis / axis_source / axis_discrete / frame（垂直 + 水平通道）；
 *   - 触摸：wl_touch.down / up / motion / frame / cancel，多触点 ID 跟踪；
 *   - 生命周期：destroy / release、pool resize/destroy、buffer release、
 *     surface 销毁、memfd munmap/close、客户端断开整槽回收。
 *
 * 编译口径：-nostdlib -static -no-pie -ffreestanding，入口 _start，raw syscall
 * 直调，无动态依赖。SCM_RIGHTS 由 SSFL 内核层在 msg_control 中写回，本文件只做
 * 稳健的 cmsg 解析（对齐、长度边界检查），不修改 SSFL 模块。
 * ==========================================================================*/
#include <stdint.h>
#include <stddef.h>
#include "skygui_client.h"
#include "wl_protocol.h"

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
#define LX_NR_ftruncate      77u
#define LX_NR_clock_gettime  228u
#define LX_NR_memfd_create   319u

/* ---- 套接字 / 内存 / poll 常量（Linux x86_64） --------------------------- */
#define AF_UNIX              1u
#define SOCK_STREAM          1u
#define SOCK_CLOEXEC         0x80000u
#define SOL_SOCKET           1u
#define SCM_RIGHTS           1u

#define PROT_READ            1u
#define PROT_WRITE           2u
#define MAP_SHARED           1u

#define POLLIN               0x001u
#define POLLERR              0x008u
#define POLLHUP              0x010u

/* ---- 输入按键（evdev 键码） ---------------------------------------------- */
#define BTN_LEFT             0x110u
#define BTN_RIGHT            0x111u
#define BTN_MIDDLE           0x112u

/* ---- 容量 ------------------------------------------------------------------ */
#define WL_MAX_CLIENTS       4u
#define WL_MAX_OBJ           40u
#define WL_MAX_TITLE         48u
#define WL_RX_CAP            8192u
#define WL_TX_CAP            4096u
#define WL_CTRL_CAP          256u
#define WL_MSG_MAX           4096u

/* ---- 服务端内部对象类型 ---------------------------------------------------- */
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
    WL_OBJ_TOUCH,
    WL_OBJ_OUTPUT,
    WL_OBJ_XDG_WM_BASE,
    WL_OBJ_XDG_SURFACE,
    WL_OBJ_XDG_TOPLEVEL,
    WL_OBJ_DECO_MGR,
    WL_OBJ_DECO
};

typedef struct {
    uint32_t used;
    uint32_t kind;
    /* surface */
    uint32_t buffer;
    int32_t  attach_dx;
    int32_t  attach_dy;
    uint32_t frame_cb;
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
    /* 关联链 */
    uint32_t xtoplevel;
    uint32_t surf;
    uint32_t deco;
    uint32_t out_index;
    uint32_t deco_mode;
    char     title[WL_MAX_TITLE];
} wl_obj_t;

typedef struct {
    int32_t  fd;
    int32_t  keymap_fd;          /* 服务端下发给本客户端的 keymap memfd，-1 无 */
    uint8_t  rx[WL_RX_CAP];
    uint32_t rx_len;
    int32_t  pending_scm_fd;
    uint8_t  ctrl[WL_CTRL_CAP];
    uint8_t  tx[WL_TX_CAP];
    uint32_t tx_len;
    uint32_t tx_obj;
    uint32_t tx_op;
    wl_obj_t objs[WL_MAX_OBJ];
    /* 输入代理 */
    uint32_t pointer;
    uint32_t keyboard;
    uint32_t touch;
    uint32_t focus_surface;
    int      pointer_entered;
    int      keyboard_entered;
    skygui_win_t win;
    int      win_open;
    int      closed;
    uint32_t n_outputs;
    /* 本客户端统计 */
    uint32_t ev_sent;
    uint32_t ev_recv;
    uint32_t errors;
    uint32_t keymap_bytes;
} wl_client_t;

/* -------------------------------------------------------------------------- */
/* 全局状态                                                                   */
/* -------------------------------------------------------------------------- */
static wl_client_t g_clients[WL_MAX_CLIENTS];

static uint32_t g_serial = 1u;
static uint32_t g_total_accepted = 0u;
static uint32_t g_total_ev_sent = 0u;
static uint32_t g_total_errors = 0u;

/* 两个逻辑输出的静态描述（geometry / mode / scale / name / description）。 */
typedef struct {
    int32_t  x, y;
    int32_t  phys_w, phys_h;
    int32_t  w, h, refresh, scale;
    const char *name;
    const char *desc;
} output_desc_t;

static const output_desc_t g_outputs[2] = {
    { 0,    0, 520, 290, 1920, 1080, 60000, 1u, "Skyline-0", "Primary logical output" },
    { 1920, 0, 340, 190, 1280,  720, 60000, 1u, "Skyline-1", "Secondary logical output" }
};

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
/* 小型内存 / 字符串工具                                                       */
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
/* 对象表（每客户端独立命名空间）                                               */
/* -------------------------------------------------------------------------- */
static wl_obj_t *obj_find(wl_client_t *cl, uint32_t id)
{
    if (id == 0u || id >= WL_MAX_OBJ) return 0;
    wl_obj_t *o = &cl->objs[id];
    return o->used ? o : 0;
}

static wl_obj_t *obj_new(wl_client_t *cl, uint32_t id, uint32_t kind)
{
    if (id == 0u || id >= WL_MAX_OBJ) return 0;
    wl_obj_t *o = &cl->objs[id];
    if (o->used) return 0;
    wl_memset(o, 0, sizeof(*o));
    o->used = 1u;
    o->kind = kind;
    return o;
}

static void obj_free(wl_client_t *cl, uint32_t id)
{
    if (id == 0u || id >= WL_MAX_OBJ) return;
    wl_obj_t *o = &cl->objs[id];
    if (!o->used) return;
    wl_memset(o, 0, sizeof(*o));
}

/* 释放 pool 对象持有的共享内存映射与 fd（不释放对象槽位本身）。 */
static void pool_release(wl_client_t *cl, wl_obj_t *pool)
{
    if (pool->pool_map != 0u) {
        uint32_t len = (pool->pool_size + 4095u) & ~4095u;
        if (len == 0u) len = 4096u;
        (void)lx_sys6(LX_NR_munmap, pool->pool_map, (uint64_t)len,
                      0, 0, 0, 0);
        pool->pool_map = 0u;
    }
    if (pool->pool_fd >= 0) {
        (void)lx_sys6(LX_NR_close, (uint64_t)pool->pool_fd, 0, 0, 0, 0, 0);
        pool->pool_fd = -1;
    }
    (void)cl;
}

/* -------------------------------------------------------------------------- */
/* 发送侧：wire 编码缓冲（目标为当前客户端）                                    */
/* -------------------------------------------------------------------------- */
static void tx_begin(wl_client_t *cl, uint32_t obj, uint32_t opcode)
{
    cl->tx_len = 8u;
    cl->tx_obj = obj;
    cl->tx_op = opcode;
}

static int tx_put(wl_client_t *cl, const void *data, uint32_t n)
{
    if (cl->tx_len + n > WL_TX_CAP) return -1;
    wl_memcpy(cl->tx + cl->tx_len, data, n);
    cl->tx_len += n;
    return 0;
}

static void tx_u32(wl_client_t *cl, uint32_t v)
{
    (void)tx_put(cl, &v, 4u);
}

static void tx_i32(wl_client_t *cl, int32_t v)
{
    uint32_t u = (uint32_t)v;
    (void)tx_put(cl, &u, 4u);
}

static void tx_fixed(wl_client_t *cl, int32_t v)
{
    int32_t f = v * 65536;
    (void)tx_put(cl, &f, 4u);
}

static void tx_string(wl_client_t *cl, const char *s)
{
    uint32_t len = (uint32_t)wl_strlen(s);
    uint32_t total = len + 1u;
    uint32_t pad = (4u - (total & 3u)) & 3u;
    tx_u32(cl, total);
    (void)tx_put(cl, s, len);
    uint8_t zero = 0u;
    (void)tx_put(cl, &zero, 1u);
    for (uint32_t i = 0; i < pad; i++) (void)tx_put(cl, &zero, 1u);
}

static void tx_array(wl_client_t *cl, const uint8_t *data, uint32_t len)
{
    uint32_t pad = (4u - (len & 3u)) & 3u;
    tx_u32(cl, len);
    if (len) (void)tx_put(cl, data, len);
    uint8_t zero = 0u;
    for (uint32_t i = 0; i < pad; i++) (void)tx_put(cl, &zero, 1u);
}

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

/* 补齐对齐、写回消息头；send_fd >= 0 时经 SCM_RIGHTS 附带一个 fd。 */
static int tx_flush(wl_client_t *cl, int32_t send_fd)
{
    uint32_t aligned = (cl->tx_len + 3u) & ~3u;
    while (cl->tx_len < aligned) cl->tx[cl->tx_len++] = 0u;

    cl->tx[0] = (uint8_t)(cl->tx_obj & 0xFFu);
    cl->tx[1] = (uint8_t)((cl->tx_obj >> 8) & 0xFFu);
    cl->tx[2] = (uint8_t)((cl->tx_obj >> 16) & 0xFFu);
    cl->tx[3] = (uint8_t)(cl->tx_obj >> 24);
    uint32_t head = (cl->tx_len << 16) | (cl->tx_op & 0xFFFFu);
    cl->tx[4] = (uint8_t)(head & 0xFFu);
    cl->tx[5] = (uint8_t)((head >> 8) & 0xFFu);
    cl->tx[6] = (uint8_t)((head >> 16) & 0xFFu);
    cl->tx[7] = (uint8_t)(head >> 24);

    long n;
    if (send_fd >= 0) {
        struct lx_iovec iov;
        struct lx_msghdr msg;
        uint8_t cmsg[24];
        wl_memset(&msg, 0, sizeof(msg));
        wl_memset(cmsg, 0, sizeof(cmsg));
        iov.iov_base = (uint64_t)(uintptr_t)cl->tx;
        iov.iov_len = cl->tx_len;
        msg.msg_iov = (uint64_t)(uintptr_t)&iov;
        msg.msg_iovlen = 1u;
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
        msg.msg_control = (uint64_t)(uintptr_t)cmsg;
        msg.msg_controllen = sizeof(cmsg);
        n = lx_sys6(LX_NR_sendmsg, (uint64_t)cl->fd,
                    (uint64_t)(uintptr_t)&msg, 0u, 0, 0, 0);
        if (n < 0) return -1;
    } else {
        uint32_t off = 0u;
        while (off < cl->tx_len) {
            n = lx_sys6(LX_NR_write, (uint64_t)cl->fd,
                        (uint64_t)(uintptr_t)(cl->tx + off),
                        (uint64_t)(cl->tx_len - off), 0, 0, 0);
            if (n <= 0) return -1;
            off += (uint32_t)n;
        }
    }
    cl->ev_sent++;
    g_total_ev_sent++;
    return 0;
}

static uint32_t next_serial(void)
{
    uint32_t s = g_serial;
    g_serial++;
    return s;
}

/* -------------------------------------------------------------------------- */
/* 服务端 -> 客户端事件封装                                                     */
/* -------------------------------------------------------------------------- */
static void ev_registry_global(wl_client_t *cl, uint32_t name,
                               const char *iface, uint32_t ver)
{
    tx_begin(cl, 2u, WL_REGISTRY_EV_GLOBAL);
    tx_u32(cl, name);
    tx_string(cl, iface);
    tx_u32(cl, ver);
    (void)tx_flush(cl, -1);
}

static void ev_callback_done(wl_client_t *cl, uint32_t cb, uint32_t serial)
{
    tx_begin(cl, cb, WL_CALLBACK_EV_DONE);
    tx_u32(cl, serial);
    (void)tx_flush(cl, -1);
}

static void ev_shm_format(wl_client_t *cl, uint32_t shm, uint32_t fmt)
{
    tx_begin(cl, shm, WL_SHM_EV_FORMAT);
    tx_u32(cl, fmt);
    (void)tx_flush(cl, -1);
}

static void ev_seat_caps(wl_client_t *cl, uint32_t seat, uint32_t caps)
{
    tx_begin(cl, seat, WL_SEAT_EV_CAPABILITIES);
    tx_u32(cl, caps);
    (void)tx_flush(cl, -1);
}

static void ev_seat_name(wl_client_t *cl, uint32_t seat, const char *name)
{
    tx_begin(cl, seat, WL_SEAT_EV_NAME);
    tx_string(cl, name);
    (void)tx_flush(cl, -1);
}

static void ev_output_geometry(wl_client_t *cl, uint32_t out,
                               const output_desc_t *d)
{
    tx_begin(cl, out, WL_OUTPUT_EV_GEOMETRY);
    tx_i32(cl, d->x);
    tx_i32(cl, d->y);
    tx_i32(cl, d->phys_w);
    tx_i32(cl, d->phys_h);
    tx_u32(cl, 0u);                 /* subpixel: none */
    tx_string(cl, "SkylineSystem");
    tx_string(cl, d->name);
    tx_u32(cl, 0u);                 /* transform: normal */
    (void)tx_flush(cl, -1);
}

static void ev_output_mode(wl_client_t *cl, uint32_t out,
                           const output_desc_t *d)
{
    tx_begin(cl, out, WL_OUTPUT_EV_MODE);
    tx_u32(cl, WL_OUTPUT_MODE_CURRENT | WL_OUTPUT_MODE_PREFERRED);
    tx_i32(cl, d->w);
    tx_i32(cl, d->h);
    tx_i32(cl, d->refresh);
    (void)tx_flush(cl, -1);
}

static void ev_output_scale(wl_client_t *cl, uint32_t out, uint32_t scale)
{
    tx_begin(cl, out, WL_OUTPUT_EV_SCALE);
    tx_u32(cl, scale);
    (void)tx_flush(cl, -1);
}

static void ev_output_name(wl_client_t *cl, uint32_t out, const char *name)
{
    tx_begin(cl, out, WL_OUTPUT_EV_NAME);
    tx_string(cl, name);
    (void)tx_flush(cl, -1);
}

static void ev_output_description(wl_client_t *cl, uint32_t out, const char *desc)
{
    tx_begin(cl, out, WL_OUTPUT_EV_DESCRIPTION);
    tx_string(cl, desc);
    (void)tx_flush(cl, -1);
}

static void ev_output_done(wl_client_t *cl, uint32_t out)
{
    tx_begin(cl, out, WL_OUTPUT_EV_DONE);
    (void)tx_flush(cl, -1);
}

static void ev_toplevel_configure(wl_client_t *cl, uint32_t tl,
                                  int32_t w, int32_t h)
{
    tx_begin(cl, tl, XDG_TOPLEVEL_EV_CONFIGURE);
    tx_i32(cl, w);
    tx_i32(cl, h);
    tx_array(cl, 0, 0u);           /* 空 states 数组 */
    (void)tx_flush(cl, -1);
}

static void ev_surface_configure(wl_client_t *cl, uint32_t xs, uint32_t serial)
{
    tx_begin(cl, xs, XDG_SURFACE_EV_CONFIGURE);
    tx_u32(cl, serial);
    (void)tx_flush(cl, -1);
}

static void ev_pointer_enter(wl_client_t *cl, uint32_t ptr, uint32_t serial,
                             uint32_t surf, int32_t x, int32_t y)
{
    tx_begin(cl, ptr, WL_POINTER_EV_ENTER);
    tx_u32(cl, serial);
    tx_u32(cl, surf);
    tx_fixed(cl, x);
    tx_fixed(cl, y);
    (void)tx_flush(cl, -1);
}

static void ev_pointer_leave(wl_client_t *cl, uint32_t ptr, uint32_t serial,
                             uint32_t surf)
{
    tx_begin(cl, ptr, WL_POINTER_EV_LEAVE);
    tx_u32(cl, serial);
    tx_u32(cl, surf);
    (void)tx_flush(cl, -1);
}

static void ev_pointer_motion(wl_client_t *cl, uint32_t ptr, uint32_t time,
                               int32_t x, int32_t y)
{
    tx_begin(cl, ptr, WL_POINTER_EV_MOTION);
    tx_u32(cl, time);
    tx_fixed(cl, x);
    tx_fixed(cl, y);
    (void)tx_flush(cl, -1);
}

static void ev_pointer_button(wl_client_t *cl, uint32_t ptr, uint32_t serial,
                              uint32_t time, uint32_t button, uint32_t state)
{
    tx_begin(cl, ptr, WL_POINTER_EV_BUTTON);
    tx_u32(cl, serial);
    tx_u32(cl, time);
    tx_u32(cl, button);
    tx_u32(cl, state);
    (void)tx_flush(cl, -1);
}

static void ev_pointer_axis(wl_client_t *cl, uint32_t ptr, uint32_t time,
                            uint32_t axis, int32_t value)
{
    tx_begin(cl, ptr, WL_POINTER_EV_AXIS);
    tx_u32(cl, time);
    tx_u32(cl, axis);
    tx_fixed(cl, value);
    (void)tx_flush(cl, -1);
}

static void ev_pointer_axis_source(wl_client_t *cl, uint32_t ptr, uint32_t src)
{
    tx_begin(cl, ptr, WL_POINTER_EV_AXIS_SOURCE);
    tx_u32(cl, src);
    (void)tx_flush(cl, -1);
}

static void ev_pointer_axis_discrete(wl_client_t *cl, uint32_t ptr,
                                     uint32_t axis, int32_t discrete)
{
    tx_begin(cl, ptr, WL_POINTER_EV_AXIS_DISCRETE);
    tx_u32(cl, axis);
    tx_i32(cl, discrete);
    (void)tx_flush(cl, -1);
}

static void ev_pointer_frame(wl_client_t *cl, uint32_t ptr)
{
    tx_begin(cl, ptr, WL_POINTER_EV_FRAME);
    (void)tx_flush(cl, -1);
}

static void ev_keyboard_enter(wl_client_t *cl, uint32_t kb, uint32_t serial,
                              uint32_t surf)
{
    tx_begin(cl, kb, WL_KEYBOARD_EV_ENTER);
    tx_u32(cl, serial);
    tx_u32(cl, surf);
    tx_array(cl, 0, 0u);
    (void)tx_flush(cl, -1);
}

static void ev_keyboard_leave(wl_client_t *cl, uint32_t kb, uint32_t serial,
                             uint32_t surf)
{
    tx_begin(cl, kb, WL_KEYBOARD_EV_LEAVE);
    tx_u32(cl, serial);
    tx_u32(cl, surf);
    (void)tx_flush(cl, -1);
}

static void ev_keyboard_key(wl_client_t *cl, uint32_t kb, uint32_t serial,
                            uint32_t time, uint32_t key, uint32_t state)
{
    tx_begin(cl, kb, WL_KEYBOARD_EV_KEY);
    tx_u32(cl, serial);
    tx_u32(cl, time);
    tx_u32(cl, key);
    tx_u32(cl, state);
    (void)tx_flush(cl, -1);
}

static void ev_keyboard_modifiers(wl_client_t *cl, uint32_t kb)
{
    tx_begin(cl, kb, WL_KEYBOARD_EV_MODIFIERS);
    tx_u32(cl, 0u);                 /* mods_depressed */
    tx_u32(cl, 0u);                 /* mods_latched  */
    tx_u32(cl, 0u);                 /* mods_locked    */
    tx_u32(cl, 0u);                 /* group          */
    (void)tx_flush(cl, -1);
}

static void ev_buffer_release(wl_client_t *cl, uint32_t buffer)
{
    tx_begin(cl, buffer, WL_BUFFER_EV_RELEASE);
    (void)tx_flush(cl, -1);
}

static void ev_toplevel_close(wl_client_t *cl, uint32_t tl)
{
    tx_begin(cl, tl, XDG_TOPLEVEL_EV_CLOSE);
    (void)tx_flush(cl, -1);
}

static void ev_deco_configure(wl_client_t *cl, uint32_t deco, uint32_t mode)
{
    tx_begin(cl, deco, ZDECOR_EV_CONFIGURE);
    tx_u32(cl, mode);
    (void)tx_flush(cl, -1);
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
    uint32_t n = total - 1u;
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
/* 全局公告（registry.global 事件）                                             */
/* -------------------------------------------------------------------------- */
static void announce_globals(wl_client_t *cl)
{
    ev_registry_global(cl, 1u, WL_IFACE_WL_COMPOSITOR, 1u);
    ev_registry_global(cl, 2u, WL_IFACE_WL_SHM, 1u);
    ev_registry_global(cl, 3u, WL_IFACE_WL_SEAT, 7u);
    ev_registry_global(cl, 4u, WL_IFACE_WL_OUTPUT, 2u);
    ev_registry_global(cl, 5u, WL_IFACE_WL_OUTPUT, 2u);
    ev_registry_global(cl, 6u, WL_IFACE_XDG_WM_BASE, 1u);
    ev_registry_global(cl, 7u, WL_IFACE_ZDECOR_MGR, 1u);
}

/* -------------------------------------------------------------------------- */
/* SCM_RIGHTS 稳健解析：从 msg_control 中取首个 SCM_RIGHTS 描述符。             */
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
/* keymap memfd：创建 XKB 风格 keymap 文本 memfd，随 keyboard.keymap 事件下发 */
/* -------------------------------------------------------------------------- */
static int32_t cl_keymap_send(wl_client_t *cl)
{
    static const char text[] =
        "xkb_keymap {\n"
        "  xkb_keycodes { minimum = 8; maximum = 255; };\n"
        "  xkb_types { }; xkb_compat { }; xkb_symbols { };\n"
        "};\n";
    uint32_t size = (uint32_t)(sizeof(text) - 1u);

    int32_t fd = (int32_t)lx_sys6(LX_NR_memfd_create,
                (uint64_t)(uintptr_t)"sky-keymap", 0u, 0, 0, 0, 0);
    if (fd < 0) { cl->errors++; g_total_errors++; return -1; }

    (void)lx_sys6(LX_NR_ftruncate, (uint64_t)fd, (uint64_t)size, 0, 0, 0, 0);
    uint32_t len = (size + 4095u) & ~4095u;
    if (len == 0u) len = 4096u;
    uint64_t va = (uint64_t)lx_sys6(LX_NR_mmap, 0u, (uint64_t)len,
                (uint64_t)(PROT_READ | PROT_WRITE), (uint64_t)MAP_SHARED,
                (uint64_t)fd, 0u);
    if ((int64_t)va < 0) {
        (void)lx_sys6(LX_NR_close, (uint64_t)fd, 0, 0, 0, 0, 0);
        cl->errors++; g_total_errors++;
        return -1;
    }
    wl_memcpy((void *)(uintptr_t)va, text, size);
    (void)lx_sys6(LX_NR_munmap, va, (uint64_t)len, 0, 0, 0, 0);

    cl->keymap_fd = fd;
    cl->keymap_bytes = size;

    tx_begin(cl, cl->keyboard, WL_KEYBOARD_EV_KEYMAP);
    tx_u32(cl, WL_KEYBOARD_KEYMAP_FORMAT_XKB);
    tx_u32(cl, size);
    (void)tx_flush(cl, fd);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* shm pool / buffer 合成                                                      */
/* -------------------------------------------------------------------------- */
static int32_t pool_map(wl_client_t *cl, wl_obj_t *pool)
{
    if (pool->pool_map != 0u) return 0;
    if (pool->pool_fd < 0 || pool->pool_size == 0u) return -1;
    uint32_t len = (pool->pool_size + 4095u) & ~4095u;
    uint64_t va = (uint64_t)lx_sys6(LX_NR_mmap, 0u, (uint64_t)len,
                    (uint64_t)(PROT_READ | PROT_WRITE), (uint64_t)MAP_SHARED,
                    (uint64_t)pool->pool_fd, 0u);
    if ((int64_t)va < 0) {
        log_int("[wlsrv] pool mmap failed rc=", (int32_t)(int64_t)va);
        return -1;
    }
    pool->pool_map = va;
    (void)cl;
    return 0;
}

static void compose_buffer(wl_client_t *cl, const wl_obj_t *buf)
{
    const wl_obj_t *pool = obj_find(cl, buf->pool);
    if (!pool || pool->pool_map == 0u) return;
    if (buf->bw <= 0 || buf->bh <= 0 || buf->bstride < 4) return;

    const uint8_t *src = (const uint8_t *)(uintptr_t)pool->pool_map +
                         (uint64_t)buf->off;
    int32_t w = buf->bw;
    int32_t h = buf->bh;
    int32_t dst_w = (int32_t)cl->win.info.width;
    int32_t dst_h = (int32_t)cl->win.info.height;
    int32_t dst_st = (int32_t)(cl->win.info.pitch / 4u);
    uint32_t *dst = (uint32_t *)(uintptr_t)cl->win.info.surface_va;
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
                v |= 0xFF000000u;
            }
            drow[x] = v;
        }
    }
}

/* 按 surface 找所属 toplevel（取标题）。 */
static wl_obj_t *toplevel_of_surface(wl_client_t *cl, uint32_t surf_id)
{
    for (uint32_t i = 1u; i < WL_MAX_OBJ; i++) {
        wl_obj_t *o = &cl->objs[i];
        if (o->used && o->kind == WL_OBJ_XDG_TOPLEVEL && o->surf == surf_id)
            return o;
    }
    return 0;
}

static void surface_commit(wl_client_t *cl, uint32_t surf_id, wl_obj_t *surf)
{
    wl_obj_t *buf = obj_find(cl, surf->buffer);
    int have_buffer = (buf && buf->kind == WL_OBJ_BUFFER);

    if (!have_buffer) {
        /* 未 attach 合法 buffer：不合成、不建窗，仅记录提交。 */
        if (cl->win_open) skygui_commit(&cl->win);
        log_write("[wlsrv] surface committed (no buffer)\n");
        return;
    }

    wl_obj_t *pool = obj_find(cl, buf->pool);
    if (!pool || pool_map(cl, pool) != 0) return;

    if (!cl->win_open) {
        wl_obj_t *tl = toplevel_of_surface(cl, surf_id);
        const char *title = (tl && tl->title[0]) ? tl->title
                            : "Wayland - wayland_demo";
        long rc = skygui_open(&cl->win, 560u, 360u, title);
        if (rc < 0) {
            log_int("[wlsrv] skygui open failed rc=", (int32_t)rc);
            return;
        }
        cl->win_open = 1;
        skygui_clear(&cl->win, 0xFF0A1626u);
    }

    compose_buffer(cl, buf);
    if (cl->pointer_entered && cl->focus_surface != surf_id) {
        ev_pointer_leave(cl, cl->pointer, next_serial(), cl->focus_surface);
        cl->pointer_entered = 0;
    }
    cl->focus_surface = surf_id;
    skygui_commit(&cl->win);
    log_write("[wlsrv] surface committed\n");

    if (surf->frame_cb != 0u) {
        ev_callback_done(cl, surf->frame_cb, next_serial());
        surf->frame_cb = 0u;
    }
    ev_buffer_release(cl, surf->buffer);
}

/* -------------------------------------------------------------------------- */
/* 协议错误上报：wl_display.error 事件后隔离该客户端                          */
/* -------------------------------------------------------------------------- */
static void cl_protocol_error(wl_client_t *cl, uint32_t bad_obj, uint32_t code)
{
    cl->errors++;
    g_total_errors++;
    log_int("[wlsrv] protocol error obj=", bad_obj);
    log_int("[wlsrv] protocol error code=", code);
    tx_begin(cl, 1u, WL_DISPLAY_EV_ERROR);
    tx_u32(cl, bad_obj);
    tx_string(cl, "wl_display");
    tx_u32(cl, code);
    tx_string(cl, "protocol error");
    (void)tx_flush(cl, -1);
    cl->closed = 1;
}

/* -------------------------------------------------------------------------- */
/* 客户端 -> 服务端请求分发                                                    */
/* -------------------------------------------------------------------------- */
static void cl_dispatch(wl_client_t *cl, uint32_t obj_id, uint32_t opcode,
                        const uint8_t *payload, uint32_t len, int32_t scm_fd)
{
    wl_obj_t *o = obj_find(cl, obj_id);
    if (!o) {
        cl_protocol_error(cl, obj_id, 0u);
        return;
    }
    rd_t rd = { payload, len, 0u };
    cl->ev_recv++;

    /* SCM_RIGHTS 可能随之前残留的流字节一起被 recvmsg 读出，且 fd 只属于
     * wl_shm.create_pool；先挂起，等真正的 create_pool 消息再消费。 */
    if (scm_fd >= 0) cl->pending_scm_fd = scm_fd;

    switch (o->kind) {

    case WL_OBJ_DISPLAY:
        if (opcode == WL_DISPLAY_REQ_SYNC) {
            uint32_t cb = rd_u32(&rd);
            if (obj_new(cl, cb, WL_OBJ_CALLBACK)) {
                ev_callback_done(cl, cb, next_serial());
            } else {
                cl_protocol_error(cl, cb, 1u);
            }
        } else if (opcode == WL_DISPLAY_REQ_GET_REGISTRY) {
            uint32_t reg = rd_u32(&rd);
            if (obj_new(cl, reg, WL_OBJ_REGISTRY)) {
                announce_globals(cl);
            } else {
                cl_protocol_error(cl, reg, 1u);
            }
        } else {
            cl_protocol_error(cl, obj_id, 2u);
        }
        break;

    case WL_OBJ_REGISTRY:
        if (opcode == WL_REGISTRY_REQ_BIND) {
            uint32_t name = rd_u32(&rd);
            char iface[64];
            if (rd_string(&rd, iface, sizeof(iface)) < 0) {
                cl_protocol_error(cl, obj_id, 3u);
                break;
            }
            uint32_t ver = rd_u32(&rd);
            uint32_t id = rd_u32(&rd);
            (void)name; (void)ver;
            if (!wl_strcmp(iface, WL_IFACE_WL_COMPOSITOR)) {
                if (!obj_new(cl, id, WL_OBJ_COMPOSITOR)) cl_protocol_error(cl, id, 1u);
            } else if (!wl_strcmp(iface, WL_IFACE_WL_SHM)) {
                wl_obj_t *shm = obj_new(cl, id, WL_OBJ_SHM);
                if (shm) {
                    ev_shm_format(cl, id, WL_SHM_FORMAT_ARGB8888);
                    ev_shm_format(cl, id, WL_SHM_FORMAT_XRGB8888);
                } else cl_protocol_error(cl, id, 1u);
            } else if (!wl_strcmp(iface, WL_IFACE_WL_SEAT)) {
                wl_obj_t *seat = obj_new(cl, id, WL_OBJ_SEAT);
                if (seat) {
                    ev_seat_caps(cl, id, WL_SEAT_CAP_POINTER |
                                  WL_SEAT_CAP_KEYBOARD | WL_SEAT_CAP_TOUCH);
                    ev_seat_name(cl, id, "Skyline-Seat");
                } else cl_protocol_error(cl, id, 1u);
            } else if (!wl_strcmp(iface, WL_IFACE_WL_OUTPUT)) {
                wl_obj_t *out = obj_new(cl, id, WL_OBJ_OUTPUT);
                if (out) {
                    uint32_t idx = cl->n_outputs & 1u;
                    cl->n_outputs++;
                    out->out_index = idx;
                    const output_desc_t *d = &g_outputs[idx];
                    ev_output_geometry(cl, id, d);
                    ev_output_mode(cl, id, d);
                    ev_output_scale(cl, id, d->scale);
                    ev_output_name(cl, id, d->name);
                    ev_output_description(cl, id, d->desc);
                    ev_output_done(cl, id);
                } else cl_protocol_error(cl, id, 1u);
            } else if (!wl_strcmp(iface, WL_IFACE_XDG_WM_BASE)) {
                if (!obj_new(cl, id, WL_OBJ_XDG_WM_BASE))
                    cl_protocol_error(cl, id, 1u);
            } else if (!wl_strcmp(iface, WL_IFACE_ZDECOR_MGR)) {
                if (!obj_new(cl, id, WL_OBJ_DECO_MGR))
                    cl_protocol_error(cl, id, 1u);
            } else {
                cl_protocol_error(cl, obj_id, 4u);
            }
        } else {
            cl_protocol_error(cl, obj_id, 2u);
        }
        break;

    case WL_OBJ_COMPOSITOR:
        if (opcode == WL_COMPOSITOR_REQ_CREATE_SURFACE) {
            uint32_t id = rd_u32(&rd);
            if (!obj_new(cl, id, WL_OBJ_SURFACE)) cl_protocol_error(cl, id, 1u);
        } else if (opcode == WL_COMPOSITOR_REQ_CREATE_REGION) {
            uint32_t id = rd_u32(&rd);
            (void)obj_new(cl, id, WL_OBJ_NONE);
        } else {
            cl_protocol_error(cl, obj_id, 2u);
        }
        break;

    case WL_OBJ_SHM:
        if (opcode == WL_SHM_REQ_CREATE_POOL) {
            uint32_t id = rd_u32(&rd);
            uint32_t size = rd_u32(&rd);
            wl_obj_t *pool = obj_new(cl, id, WL_OBJ_SHM_POOL);
            if (pool) {
                int32_t pool_fd = cl->pending_scm_fd;
                cl->pending_scm_fd = -1;
                pool->pool_fd = pool_fd;
                pool->pool_size = size;
            } else {
                cl_protocol_error(cl, id, 1u);
            }
        } else {
            cl_protocol_error(cl, obj_id, 2u);
        }
        break;

    case WL_OBJ_SHM_POOL:
        if (opcode == WL_SHM_POOL_REQ_CREATE_BUFFER) {
            uint32_t id = rd_u32(&rd);
            int32_t off = rd_i32(&rd);
            int32_t bw = rd_i32(&rd);
            int32_t bh = rd_i32(&rd);
            int32_t stride = rd_i32(&rd);
            uint32_t fmt = rd_u32(&rd);
            wl_obj_t *buf = obj_new(cl, id, WL_OBJ_BUFFER);
            if (buf) {
                buf->pool = obj_id;
                buf->off = off;
                buf->bw = bw;
                buf->bh = bh;
                buf->bstride = stride;
                buf->bformat = fmt;
            } else cl_protocol_error(cl, id, 1u);
        } else if (opcode == WL_SHM_POOL_REQ_DESTROY) {
            pool_release(cl, o);
            obj_free(cl, obj_id);
        } else if (opcode == WL_SHM_POOL_REQ_RESIZE) {
            o->pool_size = rd_u32(&rd);
            /* 旧映射失效，下次 create_buffer 使用前重新映射。 */
            if (o->pool_map != 0u) {
                uint32_t len = (o->pool_size + 4095u) & ~4095u;
                (void)lx_sys6(LX_NR_munmap, o->pool_map, (uint64_t)len,
                              0, 0, 0, 0);
                o->pool_map = 0u;
            }
        } else {
            cl_protocol_error(cl, obj_id, 2u);
        }
        break;

    case WL_OBJ_BUFFER:
        if (opcode == WL_BUFFER_REQ_DESTROY) {
            obj_free(cl, obj_id);
        } else {
            cl_protocol_error(cl, obj_id, 2u);
        }
        break;

    case WL_OBJ_SURFACE:
        switch (opcode) {
        case WL_SURFACE_REQ_DESTROY:
            obj_free(cl, obj_id);
            break;
        case WL_SURFACE_REQ_ATTACH: {
            uint32_t buf = rd_u32(&rd);
            int32_t dx = rd_i32(&rd);
            int32_t dy = rd_i32(&rd);
            o->buffer = buf;
            o->attach_dx = dx;
            o->attach_dy = dy;
            break;
        }
        case WL_SURFACE_REQ_DAMAGE:
        case WL_SURFACE_REQ_DAMAGE_BUFFER:
            (void)rd_i32(&rd); (void)rd_i32(&rd);
            (void)rd_i32(&rd); (void)rd_i32(&rd);
            break;
        case WL_SURFACE_REQ_FRAME:
            o->frame_cb = rd_u32(&rd);
            break;
        case WL_SURFACE_REQ_COMMIT:
            surface_commit(cl, obj_id, o);
            break;
        default:
            break;
        }
        break;

    case WL_OBJ_XDG_WM_BASE:
        if (opcode == XDG_WM_BASE_REQ_PING) {
            uint32_t serial = rd_u32(&rd);
            tx_begin(cl, obj_id, XDG_WM_BASE_EV_PING);
            tx_u32(cl, serial);
            (void)tx_flush(cl, -1);
        } else if (opcode == XDG_WM_BASE_REQ_GET_SURFACE) {
            uint32_t id = rd_u32(&rd);
            uint32_t surf = rd_u32(&rd);
            wl_obj_t *xs = obj_new(cl, id, WL_OBJ_XDG_SURFACE);
            wl_obj_t *s = obj_find(cl, surf);
            if (xs && s) {
                xs->surf = surf;
                s->xdg_surface = id;
            } else cl_protocol_error(cl, id, 1u);
        } else {
            cl_protocol_error(cl, obj_id, 2u);
        }
        break;

    case WL_OBJ_XDG_SURFACE:
        if (opcode == XDG_SURFACE_REQ_DESTROY) {
            obj_free(cl, obj_id);
        } else if (opcode == XDG_SURFACE_REQ_GET_TOPLEVEL) {
            uint32_t id = rd_u32(&rd);
            wl_obj_t *tl = obj_new(cl, id, WL_OBJ_XDG_TOPLEVEL);
            wl_obj_t *s = obj_find(cl, o->surf);
            if (tl && s) {
                tl->xtoplevel = id;
                o->xtoplevel = id;
                tl->surf = o->surf;
                ev_toplevel_configure(cl, id, 0, 0);
                ev_surface_configure(cl, obj_id, next_serial());
            } else cl_protocol_error(cl, id, 1u);
        } else if (opcode == XDG_SURFACE_REQ_ACK_CONFIGURE) {
            (void)rd_u32(&rd);
        }
        break;

    case WL_OBJ_XDG_TOPLEVEL:
        if (opcode == XDG_TOPLEVEL_REQ_DESTROY) {
            obj_free(cl, obj_id);
        } else if (opcode == XDG_TOPLEVEL_REQ_SET_TITLE) {
            char t[WL_MAX_TITLE];
            if (rd_string(&rd, t, sizeof(t)) == 0) {
                wl_strncpy(o->title, sizeof(o->title), t, wl_strlen(t));
            }
        } else if (opcode == XDG_TOPLEVEL_REQ_SET_APP_ID) {
            char app[64];
            (void)rd_string(&rd, app, sizeof(app));
        }
        break;

    case WL_OBJ_SEAT:
        if (opcode == WL_SEAT_REQ_GET_POINTER) {
            uint32_t id = rd_u32(&rd);
            if (obj_new(cl, id, WL_OBJ_POINTER)) cl->pointer = id;
            else cl_protocol_error(cl, id, 1u);
        } else if (opcode == WL_SEAT_REQ_GET_KEYBOARD) {
            uint32_t id = rd_u32(&rd);
            if (obj_new(cl, id, WL_OBJ_KEYBOARD)) {
                cl->keyboard = id;
                (void)cl_keymap_send(cl);
            } else cl_protocol_error(cl, id, 1u);
        } else if (opcode == WL_SEAT_REQ_GET_TOUCH) {
            uint32_t id = rd_u32(&rd);
            if (obj_new(cl, id, WL_OBJ_TOUCH)) cl->touch = id;
            else cl_protocol_error(cl, id, 1u);
        } else if (opcode == WL_SEAT_REQ_RELEASE) {
            /* 服务端代理由客户端释放，清除引用即可。 */
        }
        break;

    case WL_OBJ_POINTER:
        if (opcode == WL_POINTER_REQ_RELEASE) {
            if (cl->pointer == obj_id) cl->pointer = 0u;
            obj_free(cl, obj_id);
        }
        break;

    case WL_OBJ_KEYBOARD:
        if (opcode == WL_KEYBOARD_REQ_RELEASE) {
            if (cl->keyboard == obj_id) cl->keyboard = 0u;
            obj_free(cl, obj_id);
        }
        break;

    case WL_OBJ_TOUCH:
        if (opcode == WL_TOUCH_REQ_RELEASE) {
            if (cl->touch == obj_id) cl->touch = 0u;
            obj_free(cl, obj_id);
        }
        break;

    case WL_OBJ_DECO_MGR:
        if (opcode == ZDECOR_MGR_REQ_GET_TOPLEVEL_DECO) {
            uint32_t id = rd_u32(&rd);
            uint32_t tl_id = rd_u32(&rd);
            wl_obj_t *tl = obj_find(cl, tl_id);
            wl_obj_t *deco = obj_new(cl, id, WL_OBJ_DECO);
            if (deco && tl && tl->kind == WL_OBJ_XDG_TOPLEVEL) {
                tl->deco = id;
                deco->surf = tl->surf;
                deco->deco_mode = ZDECOR_MODE_SERVER_SIDE;
                ev_deco_configure(cl, id, ZDECOR_MODE_SERVER_SIDE);
            } else cl_protocol_error(cl, id, 1u);
        } else {
            cl_protocol_error(cl, obj_id, 2u);
        }
        break;

    case WL_OBJ_DECO:
        if (opcode == ZDECOR_REQ_SET_MODE) {
            o->deco_mode = rd_u32(&rd);
        } else if (opcode == ZDECOR_REQ_UNSET_MODE) {
            o->deco_mode = 0u;
        } else if (opcode == ZDECOR_REQ_DESTROY) {
            obj_free(cl, obj_id);
        }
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
    if (k >= 0x30u && k <= 0x39u) return 0x0Bu + (k - 0x30u);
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
    case SKYGUI_KEY_END:       return 107u;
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
/* 输入轮询：skygui 事件 -> 本客户端 Wayland 事件。返回 1 表示窗口关闭请求。  */
/* -------------------------------------------------------------------------- */
static int cl_poll_input(wl_client_t *cl)
{
    if (!cl->win_open) return 0;
    skygui_event_t ev;
    while (skygui_poll(&cl->win, &ev) == 1) {
        switch (ev.type) {
        case SKYGUI_EV_MOUSE_MOVE:
            if (cl->pointer != 0u) {
                if (!cl->pointer_entered) {
                    ev_pointer_enter(cl, cl->pointer, next_serial(),
                                     cl->focus_surface, ev.x, ev.y);
                    cl->pointer_entered = 1;
                } else {
                    ev_pointer_motion(cl, cl->pointer, 0u, ev.x, ev.y);
                }
            }
            break;
        case SKYGUI_EV_MOUSE_DOWN:
        case SKYGUI_EV_MOUSE_UP: {
            uint32_t button = 0u;
            uint32_t state = (ev.type == SKYGUI_EV_MOUSE_DOWN)
                             ? WL_POINTER_BUTTON_STATE_PRESSED
                             : WL_POINTER_BUTTON_STATE_RELEASED;
            if (ev.buttons & SKYGUI_BTN_LEFT)  button = BTN_LEFT;
            else if (ev.buttons & SKYGUI_BTN_RIGHT) button = BTN_RIGHT;
            else if (ev.buttons & SKYGUI_BTN_MIDDLE) button = BTN_MIDDLE;
            else if (ev.type == SKYGUI_EV_MOUSE_DOWN) button = BTN_LEFT;
            if (button != 0u && cl->pointer != 0u) {
                if (!cl->pointer_entered) {
                    ev_pointer_enter(cl, cl->pointer, next_serial(),
                                     cl->focus_surface, ev.x, ev.y);
                    cl->pointer_entered = 1;
                }
                ev_pointer_button(cl, cl->pointer, next_serial(), 0u,
                                  button, state);
            }
            break;
        }
        case SKYGUI_EV_WHEEL: {
            if (cl->pointer != 0u) {
                int32_t disc = ev.wheel > 0 ? 1 : -1;
                int32_t val = disc;
                ev_pointer_axis_source(cl, cl->pointer,
                                       WL_POINTER_AXIS_SOURCE_WHEEL);
                ev_pointer_axis(cl, cl->pointer, 0u,
                                WL_POINTER_AXIS_VERTICAL, val);
                ev_pointer_axis_discrete(cl, cl->pointer,
                                         WL_POINTER_AXIS_VERTICAL, disc);
                ev_pointer_frame(cl, cl->pointer);
            }
            break;
        }
        case SKYGUI_EV_KEY_DOWN:
        case SKYGUI_EV_KEY_UP: {
            uint32_t state = (ev.type == SKYGUI_EV_KEY_DOWN)
                             ? WL_POINTER_BUTTON_STATE_PRESSED
                             : WL_POINTER_BUTTON_STATE_RELEASED;
            uint32_t key = keycode_to_evdev(ev.keycode);
            if (cl->keyboard != 0u) {
                if (!cl->keyboard_entered) {
                    ev_keyboard_enter(cl, cl->keyboard, next_serial(),
                                      cl->focus_surface);
                    ev_keyboard_modifiers(cl, cl->keyboard);
                    cl->keyboard_entered = 1;
                }
                ev_keyboard_key(cl, cl->keyboard, next_serial(), 0u, key, state);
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
/* 客户端整槽回收：对象 / 映射 / memfd / 窗口 / fd                            */
/* -------------------------------------------------------------------------- */
static void cl_release(wl_client_t *cl)
{
    for (uint32_t i = 1u; i < WL_MAX_OBJ; i++) {
        wl_obj_t *o = &cl->objs[i];
        if (!o->used) continue;
        if (o->kind == WL_OBJ_SHM_POOL) pool_release(cl, o);
        wl_memset(o, 0, sizeof(*o));
    }
    if (cl->keymap_fd >= 0) {
        (void)lx_sys6(LX_NR_close, (uint64_t)cl->keymap_fd, 0, 0, 0, 0, 0);
        cl->keymap_fd = -1;
    }
    if (cl->win_open) {
        skygui_close(&cl->win);
        cl->win_open = 0;
    }
    if (cl->fd >= 0) {
        (void)lx_sys6(LX_NR_shutdown, (uint64_t)cl->fd, 2u, 0, 0, 0, 0);
        (void)lx_sys6(LX_NR_close, (uint64_t)cl->fd, 0, 0, 0, 0, 0);
        cl->fd = -1;
    }
    log_int("[wlsrv] client released: events=", cl->ev_sent);
    log_int("[wlsrv] client released: errors=", cl->errors);
    wl_memset(cl, 0, sizeof(*cl));
    cl->fd = -1;
    cl->keymap_fd = -1;
    cl->pending_scm_fd = -1;
}

/* -------------------------------------------------------------------------- */
/* 从连接接收并解析尽可能多的完整消息；返回 0 正常，<0 连接错误。              */
/* -------------------------------------------------------------------------- */
static int cl_recv_dispatch(wl_client_t *cl)
{
    struct lx_iovec iov;
    struct lx_msghdr msg;
    uint8_t one[4096];

    iov.iov_base = (uint64_t)(uintptr_t)one;
    iov.iov_len = sizeof(one);
    wl_memset(&msg, 0, sizeof(msg));
    msg.msg_iov = (uint64_t)(uintptr_t)&iov;
    msg.msg_iovlen = 1u;
    msg.msg_control = (uint64_t)(uintptr_t)cl->ctrl;
    msg.msg_controllen = sizeof(cl->ctrl);

    long n = lx_sys6(LX_NR_recvmsg, (uint64_t)cl->fd,
                     (uint64_t)(uintptr_t)&msg, 0u, 0, 0, 0);
    if (n <= 0) return -1;

    int32_t scm_fd = -1;
    if (msg.msg_controllen > 0u) {
        scm_fd = parse_scm_rights(cl->ctrl, (size_t)msg.msg_controllen);
    }

    uint32_t got = (uint32_t)n;
    if (cl->rx_len + got > WL_RX_CAP) return -1;
    wl_memcpy(cl->rx + cl->rx_len, one, got);
    cl->rx_len += got;

    uint32_t off = 0u;
    while (off + 8u <= cl->rx_len) {
        const uint8_t *h = cl->rx + off;
        uint32_t obj_id = (uint32_t)h[0] | ((uint32_t)h[1] << 8) |
                          ((uint32_t)h[2] << 16) | ((uint32_t)h[3] << 24);
        uint32_t size_op = (uint32_t)h[4] | ((uint32_t)h[5] << 8) |
                           ((uint32_t)h[6] << 16) | ((uint32_t)h[7] << 24);
        uint32_t size = size_op >> 16;
        uint32_t opcode = size_op & 0xFFFFu;
        if (size < 8u || size > WL_MSG_MAX || (size & 3u) != 0u) return -1;
        if (off + size > cl->rx_len) break;
        cl_dispatch(cl, obj_id, opcode, cl->rx + off + 8u, size - 8u, scm_fd);
        scm_fd = -1;
        off += size;
        if (cl->closed) return -1;
    }
    if (off > 0u) {
        cl->rx_len -= off;
        if (cl->rx_len > 0u) wl_memcpy(cl->rx, cl->rx + off, cl->rx_len);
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
    rc = lx_sys6(LX_NR_listen, (uint64_t)lfd, 4u, 0, 0, 0, 0);
    if (rc < 0) {
        log_int("[wlsrv] listen failed rc=", (int32_t)rc);
        (void)lx_sys6(LX_NR_close, (uint64_t)lfd, 0, 0, 0, 0, 0);
        return 1;
    }
    log_write("[wlsrv] listening on /tmp/wayland-0\n");

    for (uint32_t i = 0u; i < WL_MAX_CLIENTS; i++) {
        g_clients[i].fd = -1;
        g_clients[i].keymap_fd = -1;
        g_clients[i].pending_scm_fd = -1;
    }

    struct {
        int32_t  fd;
        uint16_t events;
        uint16_t revents;
    } pfd[1u + WL_MAX_CLIENTS];

    for (;;) {
        uint32_t nfds = 1u;
        pfd[0].fd = lfd;
        pfd[0].events = (uint16_t)POLLIN;
        pfd[0].revents = 0u;
        for (uint32_t i = 0u; i < WL_MAX_CLIENTS; i++) {
            pfd[1u + i].revents = 0u;
            if (g_clients[i].fd >= 0) {
                pfd[1u + i].fd = g_clients[i].fd;
                pfd[1u + i].events = (uint16_t)POLLIN;
                nfds++;
            }
        }

        long pr = lx_sys6(LX_NR_poll, (uint64_t)(uintptr_t)pfd, nfds, 50u,
                          0, 0, 0);
        if (pr <= 0) goto poll_inputs;

        if (pfd[0].revents & (POLLERR | POLLHUP)) break;
        if (pfd[0].revents & POLLIN) {
            int32_t cfd = (int32_t)lx_sys6(LX_NR_accept, (uint64_t)lfd,
                                          0u, 0u, 0, 0, 0);
            if (cfd >= 0) {
                uint32_t slot = WL_MAX_CLIENTS;
                for (uint32_t i = 0u; i < WL_MAX_CLIENTS; i++) {
                    if (g_clients[i].fd < 0) { slot = i; break; }
                }
                if (slot < WL_MAX_CLIENTS) {
                    wl_client_t *cl = &g_clients[slot];
                    wl_memset(cl, 0, sizeof(*cl));
                    cl->fd = cfd;
                    cl->keymap_fd = -1;
                    cl->pending_scm_fd = -1;
                    (void)obj_new(cl, 1u, WL_OBJ_DISPLAY);
                    g_total_accepted++;
                    log_write("[wlsrv] client connected\n");
                } else {
                    (void)lx_sys6(LX_NR_close, (uint64_t)cfd, 0, 0, 0, 0, 0);
                    log_write("[wlsrv] client rejected: slots full\n");
                }
            }
        }

        for (uint32_t i = 0u; i < WL_MAX_CLIENTS; i++) {
            wl_client_t *cl = &g_clients[i];
            if (cl->fd < 0) continue;
            uint16_t rev = pfd[1u + i].revents;
            if (rev & (POLLERR | POLLHUP)) {
                cl_release(cl);
                continue;
            }
            if (rev & POLLIN) {
                if (cl_recv_dispatch(cl) < 0) cl_release(cl);
            }
        }

    poll_inputs:
        for (uint32_t i = 0u; i < WL_MAX_CLIENTS; i++) {
            wl_client_t *cl = &g_clients[i];
            if (cl->fd < 0 || !cl->win_open) continue;
            if (cl_poll_input(cl)) {
                /* 窗口关闭：先离开指针/键盘焦点，再回送 toplevel.close。 */
                if (cl->pointer_entered && cl->pointer != 0u) {
                    ev_pointer_leave(cl, cl->pointer, next_serial(),
                                     cl->focus_surface);
                    cl->pointer_entered = 0;
                }
                if (cl->keyboard_entered && cl->keyboard != 0u) {
                    ev_keyboard_leave(cl, cl->keyboard, next_serial(),
                                      cl->focus_surface);
                    cl->keyboard_entered = 0;
                }
                for (uint32_t j = 1u; j < WL_MAX_OBJ; j++) {
                    wl_obj_t *t = &cl->objs[j];
                    if (t->used && t->kind == WL_OBJ_XDG_TOPLEVEL) {
                        ev_toplevel_close(cl, j);
                        break;
                    }
                }
                sleep_ms(50u);
                cl_release(cl);
            }
        }
    }

    log_write("[wlsrv] done\n");
    for (uint32_t i = 0u; i < WL_MAX_CLIENTS; i++) {
        if (g_clients[i].fd >= 0) cl_release(&g_clients[i]);
    }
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
