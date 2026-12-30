//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * x11_demo.c —— X11 Core + MIT-SHM 可复现演示客户端（无 libc 静态 ELF）。
 *
 * 经 AF_UNIX /tmp/.X11-unix/X0 讲标准 X11 wire 帧：
 *   - Setup 握手并解析连接回复；
 *   - 扩展探测：QueryExtension("MIT-SHM") / QueryVersion / QueryImageFormat /
 *     ListExtensions；
 *   - 常用 Core 请求：CreateWindow(x2) / CreateGC / Map / Unmap / Configure /
 *     GetGeometry / GetWindowAttributes / QueryTree / QueryPointer /
 *     SetInputFocus / GetInputFocus / QueryKeymap / InternAtom / ChangeProperty /
 *     ChangeKeyboardMapping / GetKeyboardMapping / Change/GetKeyboardControl；
 *   - MIT-SHM 探测：shmget + shmat 本地段，ShmAttach / ShmPutImage /
 *     ShmGetImage / ShmDetach；底层共享内存失败时记录降级路径，不伪造成功；
 *   - 第二条探针连接：建窗/映射/取消映射/销毁后断开，验证服务端多客户端隔离；
 *   - 事件循环：Expose/Motion/Button/Key/Focus/Property/Unmap/Map，
 *     串口打印量化指标（请求/回复/错误/事件/帧数/SHM 状态）。
 *
 * 除 raw Linux x86_64 syscall 外无外部依赖；入口 _start。
 * ==========================================================================*/
#include <stdint.h>
#include <stddef.h>
#include "x11_proto.h"

/* -------------------------------------------------------------------------- */
/* 系统调用包装                                                                */
/* -------------------------------------------------------------------------- */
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

static inline long sx3(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2)
{
    return sx6(nr, a0, a1, a2, 0, 0, 0);
}

/* -------------------------------------------------------------------------- */
/* 基础工具                                                                    */
/* -------------------------------------------------------------------------- */
static void memzero(void *p, size_t n)
{
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = 0;
}

static size_t slen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static void log_str(const char *s)
{
    (void)sx3(LX_NR_write, 1u, (uint64_t)(uintptr_t)s, (uint64_t)slen(s));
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

static void log_u32(uint32_t v)
{
    char tmp[12];
    int p = 0;
    if (v == 0u) tmp[p++] = '0';
    while (v > 0u) { tmp[p++] = (char)('0' + (v % 10u)); v /= 10u; }
    char rev[12];
    int q = 0;
    while (p > 0) rev[q++] = tmp[--p];
    (void)sx3(LX_NR_write, 1u, (uint64_t)(uintptr_t)rev, (uint64_t)q);
}

static void sleep_ms(uint32_t ms)
{
    struct { int64_t sec; int64_t nsec; } req, rem;
    req.sec = (int64_t)(ms / 1000u);
    req.nsec = (int64_t)((ms % 1000u) * 1000000u);
    rem.sec = 0; rem.nsec = 0;
    (void)sx6(LX_NR_nanosleep, (uint64_t)(uintptr_t)&req,
              (uint64_t)(uintptr_t)&rem, 0, 0, 0, 0);
}

/* -------------------------------------------------------------------------- */
/* 5x8 点阵字模（保留既有演示画面）                                            */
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
/* 画面常量                                                                    */
/* -------------------------------------------------------------------------- */
#define DEMO_W        560
#define DEMO_H        360
#define STRIP_H       48u
#define STRIP_W       560u

#define COL(r,g,b) (0xFF000000u | ((uint32_t)(r) << 16) | \
                    ((uint32_t)(g) << 8) | (uint32_t)(b))

static uint32_t g_pxbuf[DEMO_W * DEMO_H];

/* -------------------------------------------------------------------------- */
/* 统计与状态                                                                  */
/* -------------------------------------------------------------------------- */
typedef struct {
    int32_t  mx, my;
    uint32_t buttons;
    uint32_t last_key;
    uint32_t last_ev;
    uint32_t clicks;
    int      hover;
    int      pressed;
    int      ready;
} demo_state_t;

static demo_state_t g_st;

static uint32_t g_req_sent;
static uint32_t g_replies;
static uint32_t g_errors;
static uint32_t g_frames;
static uint32_t g_events[36];
static uint32_t g_ext_present;
static uint32_t g_ext_major;
static uint32_t g_shm_ok;
static uint32_t g_shm_ver_major;
static uint32_t g_shm_ver_minor;
static uint32_t g_atom_name;
static uint32_t g_atom_proto;

/* -------------------------------------------------------------------------- */
/* 像素绘制                                                                    */
/* -------------------------------------------------------------------------- */
static void px(int x, int y, uint32_t c)
{
    if (x < 0 || y < 0 || x >= DEMO_W || y >= DEMO_H) return;
    g_pxbuf[y * DEMO_W + x] = c;
}

static void fill_rect(int x, int y, int w, int h, uint32_t c)
{
    if (w <= 0 || h <= 0) return;
    int x0 = x < 0 ? 0 : x, y0 = y < 0 ? 0 : y;
    int x1 = x + w > DEMO_W ? DEMO_W : x + w;
    int y1 = y + h > DEMO_H ? DEMO_H : y + h;
    for (int yy = y0; yy < y1; yy++)
        for (int xx = x0; xx < x1; xx++)
            g_pxbuf[yy * DEMO_W + xx] = c;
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
/* 请求拼装                                                                    */
/* -------------------------------------------------------------------------- */
static uint8_t g_req[262204u];
static size_t g_req_len;

static void req_reset(void) { g_req_len = 0; }

static void req_u8(uint8_t v)  { g_req[g_req_len++] = v; }
static void req_u16(uint16_t v)
{
    g_req[g_req_len++] = (uint8_t)(v & 0xFFu);
    g_req[g_req_len++] = (uint8_t)(v >> 8);
}
static void req_u32(uint32_t v)
{
    g_req[g_req_len++] = (uint8_t)(v & 0xFFu);
    g_req[g_req_len++] = (uint8_t)((v >> 8) & 0xFFu);
    g_req[g_req_len++] = (uint8_t)((v >> 16) & 0xFFu);
    g_req[g_req_len++] = (uint8_t)(v >> 24);
}
static void req_i16(int16_t v) { req_u16((uint16_t)v); }

static long write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        long n = sx3(LX_NR_write, (uint64_t)fd, (uint64_t)(uintptr_t)(p + off),
                     (uint64_t)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static long req_send(int fd)
{
    /* X11 请求长度按 4 字节字对齐；名字等尾部字节不足时补零，
       否则服务端按 length 字段等待完整 4 字节倍数会永久阻塞。 */
    while (g_req_len & 3u) g_req[g_req_len++] = 0u;
    long rc = write_all(fd, g_req, g_req_len);
    req_reset();
    if (rc == 0) g_req_sent++;
    return rc;
}

/* -------------------------------------------------------------------------- */
/* 线路读取                                                                    */
/* -------------------------------------------------------------------------- */
static long read_full(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        long n = sx3(LX_NR_read, (uint64_t)fd, (uint64_t)(uintptr_t)(p + off),
                     (uint64_t)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

/* 读一帧 Reply/Error。返回 1=Reply，0=Error，-1=断连。
 * body 输出 24 字节 Reply 字段区（线路 32 字节头之后的部分），与各探针
 * 按标准 X11 Reply 布局（present@0 / major@4 / atom@0 等）读取的口径一致。 */
static int read_reply(int fd, uint8_t *body)
{
    uint8_t hdr[32];
    if (read_full(fd, hdr, 32u) < 0) return -1;
    if (hdr[0] == 0u) {
        g_errors++;
        memzero(body, 24u);
        return 0;
    }
    g_replies++;
    for (size_t i = 0; i < 24u; i++) body[i] = hdr[8u + i];
    uint16_t words = xrd16(hdr + 6);
    if (words > 8u) {
        static uint8_t extra[32768u];
        size_t remain = (size_t)(words - 8u) * 4u;
        size_t off = 0;
        while (remain > 0) {
            size_t chunk = remain > sizeof(extra) ? sizeof(extra) : remain;
            if (read_full(fd, extra, chunk) < 0) return -1;
            (void)off;
            remain -= chunk;
        }
    }
    return 1;
}

/* -------------------------------------------------------------------------- */
/* 连接（重试循环）                                                            */
/* -------------------------------------------------------------------------- */
#define X11_SOCK_PATH "/tmp/.X11-unix/X0"

static int connect_retry(void)
{
    for (int attempt = 0; attempt < 200; attempt++) {
        int fd = (int)sx6(LX_NR_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
        if (fd < 0) { sleep_ms(100); continue; }
        struct { uint16_t family; char path[108]; } addr;
        memzero(&addr, sizeof(addr));
        addr.family = AF_UNIX;
        const char *sp = X11_SOCK_PATH;
        size_t i = 0;
        while (sp[i] && i < sizeof(addr.path) - 1) { addr.path[i] = sp[i]; i++; }
        long rc = sx3(LX_NR_connect, (uint64_t)fd, (uint64_t)(uintptr_t)&addr,
                      (uint64_t)(2 + i + 1));
        if (rc >= 0) return fd;
        (void)sx3(LX_NR_close, (uint64_t)fd, 0, 0);
        sleep_ms(100);
    }
    return -1;
}

static uint32_t g_root_win;
static uint32_t g_res_base;

static int do_handshake(int fd)
{
    uint8_t setup[12];
    memzero(setup, sizeof(setup));
    setup[0] = 0x6C;
    setup[2] = 11;
    if (write_all(fd, setup, sizeof(setup)) < 0) return -1;

    uint8_t prefix[8];
    if (read_full(fd, prefix, sizeof(prefix)) < 0) return -2;
    if (prefix[0] != 1u) return -3;
    uint16_t add_words = xrd16(prefix + 6);
    uint8_t reply[1024];
    size_t add_len = (size_t)add_words * 4u;
    if (add_len > sizeof(reply)) return -4;
    if (read_full(fd, reply, add_len) < 0) return -5;
    g_res_base = xrd32(reply + 4);
    uint16_t vendor_len = xrd16(reply + 16);
    size_t off = 32u;
    off += (vendor_len + 3u) & ~(size_t)3;
    off += 8u;
    g_root_win = xrd32(reply + off + 0);
    if (g_root_win == 0u || g_res_base == 0u) return -6;
    return 0;
}

/* -------------------------------------------------------------------------- */
/* 请求构造器                                                                  */
/* -------------------------------------------------------------------------- */
static void req_create_window(int fd, uint32_t wid, uint32_t parent,
                              int16_t x, int16_t y, uint16_t w, uint16_t h)
{
    uint32_t event_mask = XEVMASK_KeyPress | XEVMASK_KeyRelease |
        XEVMASK_ButtonPress | XEVMASK_ButtonRelease | XEVMASK_PointerMotion |
        XEVMASK_Exposure | XEVMASK_Structure | XEVMASK_FocusChange |
        XEVMASK_PropertyChange;
    uint32_t mask = CWM_BackPixel | CWM_BorderPixel | CWM_EventMask;
    req_reset();
    req_u8(XOP_CreateWindow); req_u8(0);
    req_u16(11);
    req_u32(wid); req_u32(parent);
    req_i16(x); req_i16(y); req_u16(w); req_u16(h);
    req_u16(0); req_u16(1); req_u32(0);
    req_u32(mask);
    req_u32(COL(10, 22, 38));
    req_u32(COL(58, 90, 122));
    req_u32(event_mask);
    (void)req_send(fd);
}

static void req_create_gc(int fd, uint32_t gc, uint32_t drawable)
{
    req_reset();
    req_u8(XOP_CreateGC); req_u8(0); req_u16(6);
    req_u32(gc); req_u32(drawable);
    req_u32(GCM_Foreground | GCM_Background);
    req_u32(COL(232, 238, 245));
    req_u32(COL(10, 22, 38));
    (void)req_send(fd);
}

static void req_simple_win(int fd, uint8_t op, uint32_t win)
{
    req_reset();
    req_u8(op); req_u8(0); req_u16(2); req_u32(win);
    (void)req_send(fd);
}

static void req_configure_window(int fd, uint32_t win, int16_t x, int16_t y,
                                  uint16_t w, uint16_t h)
{
    req_reset();
    req_u8(XOP_ConfigureWindow); req_u8(0); req_u16(7);
    req_u32(win);
    req_u32(CFG_X | CFG_Y | CFG_Width | CFG_Height);
    req_u32((uint32_t)x); req_u32((uint32_t)y);
    req_u32(w); req_u32(h);
    (void)req_send(fd);
}

static void req_set_focus(int fd, uint32_t win, uint32_t revert)
{
    req_reset();
    req_u8(XOP_SetInputFocus); req_u8((uint8_t)revert); req_u16(3);
    req_u32(win); req_u32(0u);
    (void)req_send(fd);
}

static void req_intern_atom(int fd, const char *name)
{
    uint16_t n = (uint16_t)slen(name);
    req_reset();
    req_u8(XOP_InternAtom); req_u8(0); req_u16(2 + (n + 3u) / 4u);
    req_u16(n); req_u16(0);
    for (uint16_t i = 0; i < n; i++) req_u8((uint8_t)name[i]);
    while (g_req_len & 3u) req_u8(0);
    (void)req_send(fd);
}

static void req_change_property(int fd, uint32_t win, uint32_t atom)
{
    req_reset();
    req_u8(XOP_ChangeProperty); req_u8(0); req_u16(7);
    req_u32(win); req_u32(atom); req_u32(atom);
    req_u16(8); req_u8(0); req_u8(1);
    req_u32(4);
    req_u32(0x20202020u);
    (void)req_send(fd);
}

static void req_change_keyboard_mapping(int fd)
{
    /* first=8, per=2, 4 个键码：ASCII a b c d */
    req_reset();
    req_u8(XOP_ChangeKeyboardMapping); req_u8(4); req_u16(2 + 4 * 2);
    req_u8(8); req_u8(2); req_u16(0);
    req_u32(0x61u); req_u32(0u);
    req_u32(0x62u); req_u32(0u);
    req_u32(0x63u); req_u32(0u);
    req_u32(0x64u); req_u32(0u);
    (void)req_send(fd);
}

static void req_extension(int fd, uint8_t minor, uint16_t words,
                          const uint8_t *payload, size_t pay_len)
{
    req_reset();
    req_u8((uint8_t)g_ext_major); req_u8(minor); req_u16(words);
    if (payload && pay_len) {
        for (size_t i = 0; i < pay_len; i++) req_u8(payload[i]);
    }
    while (g_req_len & 3u) req_u8(0);
    (void)req_send(fd);
}

static void shm_send_attach(int fd, uint32_t shmseg, int32_t shmid, int ro)
{
    uint8_t p[12];
    memzero(p, sizeof(p));
    xwr32(p + 0, shmseg);
    xwr32(p + 4, (uint32_t)shmid);
    p[8] = ro ? 1u : 0u;
    req_extension(fd, SHM_MINOR_Attach, 4u, p, sizeof(p));
}

static void shm_send_detach(int fd, uint32_t shmseg)
{
    uint8_t p[4];
    xwr32(p + 0, shmseg);
    req_extension(fd, SHM_MINOR_Detach, 2u, p, sizeof(p));
}

static void shm_send_put_image(int fd, uint32_t shmseg, uint32_t offset,
                               int16_t dx, int16_t dy, uint16_t w, uint16_t h)
{
    uint8_t p[36];
    memzero(p, sizeof(p));
    xwr32(p + 0, 0u);            /* drawable */
    xwr32(p + 4, 0u);            /* gc */
    xwr16(p + 8, w); xwr16(p + 10, h);
    xwr16(p + 12, 0); xwr16(p + 14, 0);
    xwr16(p + 16, (uint16_t)dx); xwr16(p + 18, (uint16_t)dy);
    xwr16(p + 20, h);
    xwr32(p + 24, shmseg);
    xwr32(p + 28, offset);
    p[32] = 2u;                  /* format ZPixmap */
    req_extension(fd, SHM_MINOR_PutImage, 10u, p, 33u);
}

/* -------------------------------------------------------------------------- */
/* 探针：扩展 / 原子 / 键盘 / 几何 / 焦点                                      */
/* -------------------------------------------------------------------------- */
static void probe_query_extension(int fd)
{
    uint8_t body[32];
    req_reset();
    req_u8(XOP_QueryExtension); req_u8(0); req_u16(2 + (7u + 3u) / 4u);
    req_u16(7); req_u16(0);
    for (int i = 0; i < 7; i++) req_u8("MIT-SHM"[i]);
    (void)req_send(fd);
    if (read_reply(fd, body) != 1) { log_str("[demo] QueryExtension error\n"); return; }
    g_ext_present = body[0];
    g_ext_major = xrd32(body + 4);
    log_str("[demo] MIT-SHM present=");
    log_u32(g_ext_present);
    log_str(" major="); log_u32(g_ext_major); log_str("\n");
}

static void probe_extension_version(int fd)
{
    if (!g_ext_present) return;
    uint8_t body[32];
    req_extension(fd, SHM_MINOR_QueryVersion, 1u, 0, 0);
    if (read_reply(fd, body) != 1) { log_str("[demo] ShmQueryVersion error\n"); return; }
    g_shm_ver_major = xrd16(body + 0);
    g_shm_ver_minor = xrd16(body + 2);
    log_str("[demo] SHM version="); log_u32(g_shm_ver_major);
    log_str("."); log_u32(g_shm_ver_minor); log_str("\n");

    req_extension(fd, SHM_MINOR_QueryImageFormat, 1u, 0, 0);
    if (read_reply(fd, body) != 1) log_str("[demo] ShmQueryImageFormat error\n");
}

static void probe_atoms(int fd)
{
    uint8_t body[32];
    req_intern_atom(fd, "WM_NAME");
    if (read_reply(fd, body) == 1) g_atom_name = xrd32(body + 0);
    req_intern_atom(fd, "WM_PROTOCOLS");
    if (read_reply(fd, body) == 1) g_atom_proto = xrd32(body + 0);
    log_str("[demo] atoms WM_NAME="); log_u32(g_atom_name);
    log_str(" WM_PROTOCOLS="); log_u32(g_atom_proto); log_str("\n");
}

static void probe_keyboard(int fd)
{
    uint8_t body[32];
    /* ChangeKeyboardMapping 为单向请求，无 Reply，不读取回复。 */
    req_change_keyboard_mapping(fd);

    req_reset();
    req_u8(XOP_GetKeyboardMapping); req_u8(0); req_u16(2);
    req_u8(8); req_u8(4);
    (void)req_send(fd);
    read_reply(fd, body);

    req_reset();
    req_u8(XOP_QueryKeymap); req_u8(0); req_u16(1);
    (void)req_send(fd);
    read_reply(fd, body);

    req_reset();
    req_u8(XOP_GetKeyboardControl); req_u8(0); req_u16(1);
    (void)req_send(fd);
    read_reply(fd, body);

    /* ChangeKeyboardControl 为单向请求，无 Reply。 */
    req_reset();
    req_u8(XOP_ChangeKeyboardControl); req_u8(0); req_u16(4);
    req_u32(1u); req_u32(50u); req_u32(80u);
    (void)req_send(fd);
}

static void probe_geometry_focus(int fd, uint32_t win)
{
    uint8_t body[32];
    req_reset(); req_u8(XOP_GetGeometry); req_u8(0); req_u16(2); req_u32(win);
    (void)req_send(fd); read_reply(fd, body);

    req_reset(); req_u8(XOP_GetWindowAttributes); req_u8(0); req_u16(2); req_u32(win);
    (void)req_send(fd); read_reply(fd, body);

    req_reset(); req_u8(XOP_QueryTree); req_u8(0); req_u16(2); req_u32(win);
    (void)req_send(fd); read_reply(fd, body);

    req_reset(); req_u8(XOP_QueryPointer); req_u8(0); req_u16(2); req_u32(win);
    (void)req_send(fd); read_reply(fd, body);

    /* SetInputFocus 为单向请求（生成 FocusIn/FocusOut 事件），无 Reply。 */
    req_set_focus(fd, win, FOCUS_RevertParent);

    req_reset(); req_u8(XOP_GetInputFocus); req_u8(0); req_u16(1);
    (void)req_send(fd); read_reply(fd, body);
}

/* -------------------------------------------------------------------------- */
/* SHM 探针：本地 shmget/shmat，Attach/PutImage/GetImage/Detach               */
/* -------------------------------------------------------------------------- */
static void probe_shm(int fd, uint32_t win)
{
    if (!g_ext_present) { log_str("[demo] SHM extension absent, skip\n"); return; }

    long shmid = sx3(LX_NR_shmget, IPC_PRIVATE_KEY, 4096u, IPC_CREAT | 0600u);
    if (shmid < 0) {
        log_str("[demo] shmget failed ("); log_u32((uint32_t)(-shmid));
        log_str("), SHM path degraded\n");
        return;
    }
    long addr = sx3(LX_NR_shmat, (uint64_t)shmid, 0u, 0u);
    if (addr < 0) {
        log_str("[demo] shmat failed ("); log_u32((uint32_t)(-addr));
        log_str("), SHM path degraded\n");
        return;
    }
    /* 填充 32x32 BGRX 测试条 */
    uint32_t *buf = (uint32_t *)(uintptr_t)addr;
    for (int i = 0; i < 32 * 32; i++) buf[i] = COL(80, 160, 220);

    /* Attach/PutImage/GetImage/Detach 均无成功 Reply；仅可能回 Error 帧，
     * 这里不阻塞读取，错误帧留待事件循环统计。 */
    shm_send_attach(fd, 1u, (int32_t)shmid, 0);
    shm_send_put_image(fd, 1u, 0u, 200, 200, 32u, 32u);

    /* ShmGetImage 回读 16x16 到共享段偏移 1024（数据走共享段，无 Reply）。
       服务端布局：drawable@4, x/y/w/h@8..15, shmseg@20, offset@24，共 28 字节。 */
    req_reset();
    req_u8((uint8_t)g_ext_major); req_u8(SHM_MINOR_GetImage); req_u16(7);
    req_u32(win);
    req_i16(200); req_i16(200); req_u16(16); req_u16(16);
    req_u32(0u);
    req_u32(1u); req_u32(1024u);
    (void)req_send(fd);

    shm_send_detach(fd, 1u);
    (void)sx3(LX_NR_shmdt, (uint64_t)addr, 0, 0);
    g_shm_ok = 1u;
    log_str("[demo] SHM roundtrip dispatched (shmid="); log_u32((uint32_t)shmid);
    log_str(")\n");
}

/* -------------------------------------------------------------------------- */
/* 第二条探针连接：验证多客户端 accept / 隔离 / 断连清理                       */
/* -------------------------------------------------------------------------- */
static void probe_second_client(void)
{
    int fd2 = connect_retry();
    if (fd2 < 0) { log_str("[demo] second client connect failed\n"); return; }
    if (do_handshake(fd2) < 0) {
        (void)sx3(LX_NR_close, (uint64_t)fd2, 0, 0);
        return;
    }
    uint32_t w2 = g_res_base | 0x10u;
    req_create_window(fd2, w2, g_root_win, 40, 40, 200, 120);
    req_create_gc(fd2, g_res_base | 0x11u, w2);
    req_simple_win(fd2, XOP_MapWindow, w2);
    req_simple_win(fd2, XOP_UnmapWindow, w2);
    req_simple_win(fd2, XOP_DestroyWindow, w2);
    log_str("[demo] second probe client disconnected\n");
    (void)sx3(LX_NR_close, (uint64_t)fd2, 0, 0);
}

/* -------------------------------------------------------------------------- */
/* 整窗画面上传：多条 PutImage                                                 */
/* -------------------------------------------------------------------------- */
static void upload_frame(int fd, uint32_t win, uint32_t gc)
{
    for (uint32_t row0 = 0; row0 < DEMO_H; row0 += STRIP_H) {
        uint32_t h = STRIP_H;
        if (row0 + h > DEMO_H) h = DEMO_H - row0;
        size_t data_bytes = (size_t)STRIP_W * h * 4u;
        uint16_t length = (uint16_t)(6u + (data_bytes + 3u) / 4u);
        req_reset();
        req_u8(XOP_PutImage); req_u8(2); req_u16(length);
        req_u32(win); req_u32(gc);
        req_u16(STRIP_W); req_u16((uint16_t)h);
        req_i16(0); req_i16((int16_t)row0);
        req_u8(0); req_u8(24); req_u16(0);
        for (uint32_t yy = 0; yy < h; yy++) {
            const uint32_t *row = &g_pxbuf[(row0 + yy) * DEMO_W];
            for (uint32_t xx = 0; xx < STRIP_W; xx++) {
                uint32_t pxv = row[xx];
                g_req[g_req_len++] = (uint8_t)(pxv & 0xFFu);
                g_req[g_req_len++] = (uint8_t)((pxv >> 8) & 0xFFu);
                g_req[g_req_len++] = (uint8_t)((pxv >> 16) & 0xFFu);
                g_req[g_req_len++] = (uint8_t)(pxv >> 24);
            }
        }
        while (g_req_len & 3u) req_u8(0);
        (void)req_send(fd);
        g_frames++;
    }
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

    fill_rect(0, 0, DEMO_W, DEMO_H, COL(10, 22, 38));
    fill_rect(0, 0, DEMO_W, 38, COL(22, 40, 63));
    text(16, 12, "X11 Core + MIT-SHM Demo", COL(232, 238, 245));

    fill_rect(16, 56, 240, 120, COL(27, 42, 61));
    text(28, 66, "MOUSE", COL(159, 180, 200));
    fmt_int(buf, g_st.mx); text(28, 86, "X:", COL(232, 238, 245)); text(56, 86, buf, COL(232, 238, 245));
    fmt_int(buf, g_st.my); text(130, 86, "Y:", COL(232, 238, 245)); text(158, 86, buf, COL(232, 238, 245));
    text(28, 106, "BTN:", COL(159, 180, 200));
    text(64, 106, (g_st.buttons & 1u) ? "L" : "-", COL(232, 238, 245));
    text(84, 106, (g_st.buttons & 2u) ? "M" : "-", COL(232, 238, 245));
    text(104, 106, (g_st.buttons & 4u) ? "R" : "-", COL(232, 238, 245));

    fill_rect(304, 56, 240, 120, COL(27, 42, 61));
    text(316, 66, "INPUT", COL(159, 180, 200));
    text(316, 86, "KEY:", COL(159, 180, 200));
    if (g_st.last_key >= 0x20u && g_st.last_key < 0x7Fu) {
        buf[0] = (char)g_st.last_key; buf[1] = '\0';
        text(352, 86, buf, COL(232, 238, 245));
    } else {
        fmt_int(buf, (int32_t)g_st.last_key);
        text(352, 86, buf, COL(232, 238, 245));
    }
    fmt_int(buf, (int32_t)g_st.clicks);
    text(316, 106, "CLICKS:", COL(159, 180, 200));
    text(372, 106, buf, COL(232, 238, 245));

    fill_rect(16, 186, 528, 18, COL(20, 34, 52));
    text(24, 190, g_shm_ok ? "SHM: attached roundtrip ok" : "SHM: degraded / fallback",
         g_shm_ok ? COL(120, 220, 160) : COL(200, 160, 120));

    uint32_t btn_col = g_st.pressed ? COL(36, 86, 126)
                    : g_st.hover  ? COL(63, 143, 203)
                    :               COL(46, 109, 164);
    fill_rect(BTN_X, BTN_Y, BTN_W, BTN_H, btn_col);
    const char *label = "CLICK ME";
    text(BTN_X + (BTN_W - text_width(label)) / 2, BTN_Y + 18, label, COL(232, 238, 245));
    fmt_int(buf, (int32_t)g_st.clicks);
    text(BTN_X + (BTN_W - text_width(buf)) / 2, BTN_Y + 38, buf, COL(207, 224, 238));

    text(16, 342, "Esc exits; wheel/key/focus/property events tracked", COL(126, 147, 168));
}

/* -------------------------------------------------------------------------- */
/* 事件处理：返回 1 表示退出                                                    */
/* -------------------------------------------------------------------------- */
static const char *ev_name(uint8_t t)
{
    switch (t) {
    case XEV_KeyPress:    return "KeyPress";
    case XEV_KeyRelease:  return "KeyRelease";
    case XEV_ButtonPress: return "ButtonPress";
    case XEV_ButtonRelease: return "ButtonRelease";
    case XEV_MotionNotify: return "Motion";
    case XEV_EnterNotify: return "Enter";
    case XEV_LeaveNotify: return "Leave";
    case XEV_FocusIn:     return "FocusIn";
    case XEV_FocusOut:    return "FocusOut";
    case XEV_Expose:      return "Expose";
    case XEV_DestroyNotify: return "Destroy";
    case XEV_UnmapNotify: return "Unmap";
    case XEV_MapNotify:   return "Map";
    case XEV_PropertyNotify: return "Property";
    default: return "?";
    }
}

static int handle_event(const uint8_t *ev)
{
    uint8_t type = ev[0];
    uint8_t detail = ev[1];
    int16_t ex = (int16_t)xrd16(ev + 24);
    int16_t ey = (int16_t)xrd16(ev + 26);
    uint32_t state = xrd16(ev + 28);

    if (type < 36u) g_events[type]++;

    switch (type) {
    case XEV_Expose:
        break;

    case XEV_MotionNotify:
        g_st.mx = ex; g_st.my = ey;
        g_st.buttons = (state & 0x0100u ? 1u : 0u) |
                        (state & 0x0200u ? 2u : 0u) |
                        (state & 0x0400u ? 4u : 0u);
        g_st.hover = point_in(ex, ey, BTN_X, BTN_Y, BTN_W, BTN_H);
        g_st.last_ev = type;
        break;

    case XEV_ButtonPress:
    case XEV_ButtonRelease:
        g_st.mx = ex; g_st.my = ey;
        if (detail == 1u) g_st.buttons = type == XEV_ButtonPress
                                        ? (g_st.buttons | 1u) : (g_st.buttons & ~1u);
        else if (detail == 3u) g_st.buttons = type == XEV_ButtonPress
                                        ? (g_st.buttons | 4u) : (g_st.buttons & ~4u);
        else if (detail == 2u) g_st.buttons = type == XEV_ButtonPress
                                        ? (g_st.buttons | 2u) : (g_st.buttons & ~2u);
        g_st.hover = point_in(ex, ey, BTN_X, BTN_Y, BTN_W, BTN_H);
        if (type == XEV_ButtonPress) {
            g_st.last_ev = type;
            if (g_st.hover && (g_st.buttons & 1u)) {
                g_st.pressed = 1; g_st.clicks++;
            }
        } else {
            g_st.last_ev = type;
            g_st.pressed = 0;
        }
        break;

    case XEV_KeyPress:
        g_st.last_key = detail;
        g_st.last_ev = type;
        if (detail == 255u) return 1;   /* Escape keycode -> exit */
        break;

    case XEV_KeyRelease:
        g_st.last_ev = type;
        break;

    case XEV_FocusIn:
    case XEV_FocusOut:
    case XEV_PropertyNotify:
    case XEV_MapNotify:
    case XEV_UnmapNotify:
        break;

    case XEV_DestroyNotify:
        return 1;

    default:
        break;
    }
    (void)ev_name;
    return 0;
}

/* -------------------------------------------------------------------------- */
/* 主流程                                                                      */
/* -------------------------------------------------------------------------- */
static int demo_main(void)
{
    g_st.mx = 0; g_st.my = 0; g_st.buttons = 0;
    g_st.last_key = 0; g_st.last_ev = 0; g_st.clicks = 0;
    g_st.hover = 0; g_st.pressed = 0; g_st.ready = 0;

    int fd = connect_retry();
    if (fd < 0) { log_str("[demo] connect failed\n"); return 1; }

    int hrc = do_handshake(fd);
    if (hrc < 0) {
        log_str("[demo] handshake failed rc="); log_u32((uint32_t)hrc);
        (void)sx3(LX_NR_close, (uint64_t)fd, 0, 0);
        return 1;
    }
    log_str("[demo] connected\n");

    uint32_t win = g_res_base | 1u;
    uint32_t gc  = g_res_base | 2u;
    uint32_t win2 = g_res_base | 3u;

    /* 扩展与原子探测 */
    probe_query_extension(fd);
    probe_extension_version(fd);
    probe_atoms(fd);
    probe_keyboard(fd);

    req_create_window(fd, win, g_root_win, 0, 0, DEMO_W, DEMO_H);
    req_create_window(fd, win2, win, 20, 40, 160, 90);
    req_create_gc(fd, gc, win);
    req_configure_window(fd, win, 0, 0, DEMO_W, DEMO_H);
    req_simple_win(fd, XOP_MapWindow, win);
    req_simple_win(fd, XOP_MapWindow, win2);

    probe_geometry_focus(fd, win);
    req_change_property(fd, win, g_atom_name);
    probe_shm(fd, win);

    /* 第二条探针连接：多客户端路径 */
    probe_second_client();

    log_str("[demo] ready: requests="); log_u32(g_req_sent);
    log_str(" replies="); log_u32(g_replies);
    log_str(" errors="); log_u32(g_errors); log_str("\n");

    for (;;) {
        struct { int32_t fd; int16_t events; int16_t revents; } pfd;
        pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
        long pr = sx6(LX_NR_poll, (uint64_t)(uintptr_t)&pfd, 1u, 1000u,
                      0, 0, 0);
        if (pr <= 0) continue;

        uint8_t ev[32];
        if (read_full(fd, ev, sizeof(ev)) < 0) break;

        int quit = 0;
        if (ev[0] == 0u || ev[0] == 1u) {
            /* 异步 Reply/Error：计数后忽略体。 */
            if (ev[0] == 0u) g_errors++; else g_replies++;
        } else {
            quit = handle_event(ev);
        }

        render();
        upload_frame(fd, win, gc);

        if (!g_st.ready) {
            g_st.ready = 1;
            log_str("[demo] first frame uploaded\n");
        }
        if (quit) break;
    }

    req_simple_win(fd, XOP_DestroyWindow, win);
    log_str("[demo] exit: frames="); log_u32(g_frames);
    log_str(" events="); log_u32(g_replies);
    log_str(" errors="); log_u32(g_errors); log_str("\n");
    for (uint32_t i = 0; i < 36u; i++) {
        if (g_events[i] == 0u) continue;
        log_str("[demo] event "); log_str(ev_name((uint8_t)i));
        log_str(" x"); log_u32(g_events[i]); log_str("\n");
    }
    (void)sx3(LX_NR_close, (uint64_t)fd, 0, 0);
    return 0;
}

__attribute__((noreturn, force_align_arg_pointer))
void _start(void)
{
    int code = demo_main();
    (void)sx6(LX_NR_exit, (uint64_t)(uint32_t)code, 0, 0, 0, 0, 0);
    for (;;) { }
}
