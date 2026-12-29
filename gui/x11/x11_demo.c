//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * x11_demo.c —— 真实 X11 Core 协议客户端演示（无 libc 静态 ELF）。
 *
 * 仅通过 AF_UNIX 流套接字讲标准 X11 Core wire 消息：
 *   连接 /tmp/.X11-unix/X0（失败重试，容忍服务端稍后启动）；
 *   12 字节 Setup 握手并解析 success 连接回复；
 *   CreateWindow 560x360（root 父窗口，CWBackPixel/CWBorderPixel/
 *   CWEventMask）、CreateGC、MapWindow；
 *   收到 Expose 后用多条 PutImage（半宽 280 x 32 行/条，数据 <=64KB，
 *   BGRX 小端）上传整窗画面；
 *   事件循环读 32 字节事件：Expose 重绘、Motion/Button/Key 更新画面；
 *   DestroyNotify 或退出键发送 DestroyWindow 后退出。
 *
 * 不调用任何 skygui 私有接口；除 raw Linux x86_64 syscall 外无外部依赖。
 * 编译口径：-nostdlib -static -no-pie -ffreestanding，入口 _start。
 * ==========================================================================*/
#include <stdint.h>
#include <stddef.h>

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

#define AF_UNIX        1u
#define SOCK_STREAM    1u
#define POLLIN         1u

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

static void log_int(const char *tag, int32_t v)
{
    char buf[80];
    size_t n = 0;
    while (tag[n] && n < 50u) { buf[n] = tag[n]; n++; }
    n += (size_t)fmt_int(buf + n, v);
    buf[n++] = '\n';
    buf[n] = '\0';
    log_str(buf);
}

static void sleep_ms(uint32_t ms)
{
    struct lx_timespec req, rem;
    req.sec = (int64_t)(ms / 1000u);
    req.nsec = (int64_t)((ms % 1000u) * 1000000u);
    rem.sec = 0;
    rem.nsec = 0;
    (void)sx6(NR_nanosleep, (uint64_t)(uintptr_t)&req,
              (uint64_t)(uintptr_t)&rem, 0, 0, 0, 0);
}

/* -------------------------------------------------------------------------- */
/* 5x8 精简点阵字模：每字形 8 行，每行 1 字节，bit0 = 最左列像素。             */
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
/* 窗口/画面常量                                                              */
/* -------------------------------------------------------------------------- */
#define DEMO_W        560
#define DEMO_H        360
#define PIX_PER_PX    4u
#define STRIP_H       96u          /* 每条 PutImage 行数（整宽 560x96 = 215040B） */
#define STRIP_W       560u         /* 整宽，减少 PutImage 次数与 skygui 提交频率 */

/* X11 opcode */
#define X11_OP_CREATE_WINDOW   1u
#define X11_OP_DESTROY_WINDOW  4u
#define X11_OP_MAP_WINDOW      8u
#define X11_OP_CREATE_GC       55u
#define X11_OP_PUT_IMAGE       72u

/* X11 事件类型 */
#define EV_KEY_PRESS      2u
#define EV_KEY_RELEASE    3u
#define EV_BUTTON_PRESS   4u
#define EV_BUTTON_RELEASE 5u
#define EV_MOTION         6u
#define EV_EXPOSE         12u
#define EV_DESTROY_NOTIFY 17u

/* CreateWindow value-mask 位 */
#define CW_BACK_PIXEL   0x00000002u
#define CW_BORDER_PIXEL 0x00000008u
#define CW_EVENT_MASK   0x00000800u

/* 事件掩码位 */
#define EVENT_KEY_PRESS    0x00000001u
#define EVENT_KEY_RELEASE  0x00000002u
#define EVENT_BUTTON_PRESS 0x00000004u
#define EVENT_BUTTON_REL   0x00000008u
#define EVENT_POINTER_MOT  0x00000040u
#define EVENT_EXPOSURE     0x00080000u
#define EVENT_STRUCTURE    0x00002000u

/* GC value-mask 位 */
#define GC_FOREGROUND 0x00000004u
#define GC_BACKGROUND 0x00000008u

/* 按键：Esc 特殊键映射 0xFE（与服务端约定一致） */
#define KEY_ESC 0xFEu

/* 颜色：LE uint32 = 0xFF RR GG B，内存字节序 B,G,R,X */
#define COL(r,g,b) (0xFF000000u | ((uint32_t)(r) << 16) | \
                    ((uint32_t)(g) << 8) | (uint32_t)(b))

static uint32_t g_pxbuf[DEMO_W * DEMO_H];

typedef struct {
    int32_t  mx, my;
    uint32_t buttons;      /* bit0 L, bit1 M, bit2 R */
    uint32_t last_key;
    uint32_t last_ev;
    uint32_t clicks;
    int      hover;
    int      pressed;
    int      ready;
} demo_state_t;

static demo_state_t g_st;

/* -------------------------------------------------------------------------- */
/* 像素缓冲绘制                                                                */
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
        for (int xx = x0; xx < x1; xx++) g_pxbuf[yy * DEMO_W + xx] = col;
    }
}

static int text_width(const char *s)
{
    return (int)slen(s) * 6;
}

static void text(int x, int y, const char *s, uint32_t fg)
{
    int cx = x;
    for (const char *p = s; *p; p++, cx += 6) {
        uint32_t code = (uint32_t)(unsigned char)*p;
        const uint8_t *g = (code >= 32u && code < 127u) ? g_font[code - 32u] : g_font[0];
        for (int row = 0; row < 8; row++) {
            uint8_t bits = g[row];
            for (int col = 0; col < 5; col++) {
                if (bits & (1u << col)) px(cx + col, y + row, fg);
            }
        }
    }
}

/* -------------------------------------------------------------------------- */
/* X11 请求拼装                                                                */
/* -------------------------------------------------------------------------- */
static uint8_t g_req[220000];
static size_t g_req_len;

static void req_reset(void) { g_req_len = 0; }

static void req_u8(uint8_t v)
{
    g_req[g_req_len++] = v;
}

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
        long n = sx6(NR_write, (uint64_t)fd, (uint64_t)(uintptr_t)(p + off),
                     (uint64_t)(len - off), 0, 0, 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static long req_send(int fd)
{
    long rc = write_all(fd, g_req, g_req_len);
    req_reset();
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
        long n = sx6(NR_read, (uint64_t)fd, (uint64_t)(uintptr_t)(p + off),
                     (uint64_t)(len - off), 0, 0, 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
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

/* -------------------------------------------------------------------------- */
/* 连接（重试循环）                                                            */
/* -------------------------------------------------------------------------- */
#define X11_SOCK_PATH "/tmp/.X11-unix/X0"

static int connect_retry(void)
{
    for (int attempt = 0; attempt < 200; attempt++) {
        int fd = (int)sx6(NR_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
        if (fd < 0) { sleep_ms(100); continue; }

        struct { uint16_t family; char path[108]; } addr;
        memzero(&addr, sizeof(addr));
        addr.family = AF_UNIX;
        const char *sp = X11_SOCK_PATH;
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
/* Setup 握手与回复解析                                                         */
/* -------------------------------------------------------------------------- */
static uint32_t g_root_win;
static uint32_t g_root_visual;
static uint8_t  g_root_depth;
static uint32_t g_res_base;

static int do_handshake(int fd)
{
    /* 12 字节 Setup 请求：order='l', pad, major=11, minor=0,
     * auth proto len=0, auth data len=0, pad。 */
    uint8_t setup[12];
    memzero(setup, sizeof(setup));
    setup[0] = 0x6C;                 /* 'l' = little-endian */
    setup[2] = 11;
    if (write_all(fd, setup, sizeof(setup)) < 0) return -1;

    uint8_t prefix[8];
    if (read_full(fd, prefix, sizeof(prefix)) < 0) return -1;
    uint8_t status = prefix[0];
    uint16_t major = rd16(prefix + 2);
    uint16_t add_words = rd16(prefix + 6);
    if (status != 1 || major != 11) return -2;
    if (add_words > 256u) return -3;

    uint8_t reply[1024];
    size_t add_len = (size_t)add_words * 4u;
    if (add_len > sizeof(reply)) return -4;
    if (read_full(fd, reply, add_len) < 0) return -5;

    g_res_base   = rd32(reply + 4);
    uint32_t mask = rd32(reply + 8);
    if (mask == 0u) return -6;

    uint16_t vendor_len = rd16(reply + 16);
    uint8_t  n_screens   = reply[20];
    uint8_t  n_formats   = reply[21];
    if (n_screens < 1u) return -7;

    /* X11 Core 布局：32 字节固定体 → vendor（4 字节对齐）→ pixmap formats
     * （每项 8B）→ SCREEN。 */
    size_t off = 32;
    off += (vendor_len + 3u) & ~(size_t)3;            /* vendor 串 4 字节对齐 */
    off += (size_t)n_formats * 8u;                    /* pixmap format 各 8B */

    /* 第一个 screen */
    if (off + 40u > add_len) return -8;
    g_root_win    = rd32(reply + off + 0);
    uint16_t sw   = rd16(reply + off + 20);
    uint16_t sh   = rd16(reply + off + 22);
    g_root_visual = rd32(reply + off + 32);
    g_root_depth  = reply[off + 38];
    if (sw != DEMO_W || sh != DEMO_H) return -9;
    if (g_root_win == 0u || g_root_visual == 0u) return -10;
    return 0;
}

/* -------------------------------------------------------------------------- */
/* X11 请求：建窗 / GC / 映射 / 销毁                                            */
/* -------------------------------------------------------------------------- */
static void req_create_window(int fd, uint32_t wid, uint32_t parent)
{
    uint32_t event_mask = EVENT_KEY_PRESS | EVENT_KEY_RELEASE |
                          EVENT_BUTTON_PRESS | EVENT_BUTTON_REL |
                          EVENT_POINTER_MOT | EVENT_EXPOSURE | EVENT_STRUCTURE;
    uint32_t mask = CW_BACK_PIXEL | CW_BORDER_PIXEL | CW_EVENT_MASK;

    req_reset();
    req_u8(X11_OP_CREATE_WINDOW);
    req_u8(0);
    req_u16(11);                       /* 8 固定字 + 3 values */
    req_u32(wid);
    req_u32(parent);
    req_i16(0); req_i16(0);
    req_u16(DEMO_W); req_u16(DEMO_H);
    req_u16(0);                        /* border width */
    req_u16(1);                        /* class = InputOutput */
    req_u32(0);                        /* visual = CopyFromParent */
    req_u32(mask);
    req_u32(COL(10, 22, 38));          /* back pixel */
    req_u32(COL(58, 90, 122));         /* border pixel */
    req_u32(event_mask);
    (void)req_send(fd);
}

static void req_create_gc(int fd, uint32_t gc, uint32_t drawable)
{
    req_reset();
    req_u8(X11_OP_CREATE_GC);
    req_u8(0);
    req_u16(6);                        /* 4 固定字 + 2 values */
    req_u32(gc);
    req_u32(drawable);
    req_u32(GC_FOREGROUND | GC_BACKGROUND);
    req_u32(COL(232, 238, 245));       /* foreground */
    req_u32(COL(10, 22, 38));          /* background */
    (void)req_send(fd);
}

static void req_map_window(int fd, uint32_t win)
{
    req_reset();
    req_u8(X11_OP_MAP_WINDOW);
    req_u8(0);
    req_u16(2);
    req_u32(win);
    (void)req_send(fd);
}

static void req_destroy_window(int fd, uint32_t win)
{
    req_reset();
    req_u8(X11_OP_DESTROY_WINDOW);
    req_u8(0);
    req_u16(2);
    req_u32(win);
    (void)req_send(fd);
}

/* -------------------------------------------------------------------------- */
/* 整窗画面上传：多条 PutImage（半宽 x STRIP_H 行）                            */
/* -------------------------------------------------------------------------- */
static void upload_frame(int fd, uint32_t win, uint32_t gc)
{
    for (uint32_t row0 = 0; row0 < DEMO_H; row0 += STRIP_H) {
        uint32_t h = STRIP_H;
        if (row0 + h > DEMO_H) h = DEMO_H - row0;
        for (uint32_t col0 = 0; col0 < DEMO_W; col0 += STRIP_W) {
            uint32_t w = STRIP_W;
            if (col0 + w > DEMO_W) w = DEMO_W - col0;

            size_t data_bytes = (size_t)w * h * PIX_PER_PX;
            size_t data_words = (data_bytes + 3u) / 4u;
            uint16_t length = (uint16_t)(6u + data_words);

            req_reset();
            req_u8(X11_OP_PUT_IMAGE);
            req_u8(2);                 /* format = ZPixmap */
            req_u16(length);
            req_u32(win);
            req_u32(gc);
            req_u16((uint16_t)w);
            req_u16((uint16_t)h);
            req_i16((int16_t)col0);
            req_i16((int16_t)row0);
            req_u8(0);                 /* left pad */
            req_u8(24);                /* depth */
            req_u16(0);                /* pad */

            for (uint32_t yy = 0; yy < h; yy++) {
                const uint32_t *row = &g_pxbuf[(row0 + yy) * DEMO_W + col0];
                for (uint32_t xx = 0; xx < w; xx++) {
                    uint32_t pxv = row[xx];
                    g_req[g_req_len++] = (uint8_t)(pxv & 0xFFu);
                    g_req[g_req_len++] = (uint8_t)((pxv >> 8) & 0xFFu);
                    g_req[g_req_len++] = (uint8_t)((pxv >> 16) & 0xFFu);
                    g_req[g_req_len++] = (uint8_t)(pxv >> 24);
                }
            }
            /* 数据 4 字节对齐填充 */
            while (g_req_len & 3u) g_req[g_req_len++] = 0;
            (void)req_send(fd);
        }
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

    vgrad(0, 0, DEMO_W, DEMO_H, COL(16, 36, 62), COL(10, 22, 38));

    /* 标题栏 */
    vgrad(0, 0, DEMO_W, 38, COL(30, 58, 95), COL(22, 40, 63));
    text(16, 12, "X11 Core Protocol Demo", COL(232, 238, 245));

    /* 左面板：鼠标 */
    fill_rect(16, 56, 240, 120, COL(27, 42, 61));
    fill_rect(16, 56, 1, 120, COL(58, 90, 122));
    fill_rect(16, 56, 240, 1, COL(58, 90, 122));
    fill_rect(255, 56, 1, 120, COL(58, 90, 122));
    fill_rect(16, 175, 240, 1, COL(58, 90, 122));
    text(28, 66, "MOUSE", COL(159, 180, 200));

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
        case EV_MOTION:         ev = "MOVE";  break;
        case EV_BUTTON_PRESS:   ev = "DOWN";  break;
        case EV_BUTTON_RELEASE: ev = "UP";    break;
        case EV_KEY_PRESS:      ev = "KEY";   break;
        default: break;
    }
    text(28, 126, "EVENT:", COL(159, 180, 200));
    text(80, 126, ev, COL(232, 238, 245));

    /* 右面板：键盘 */
    fill_rect(304, 56, 240, 120, COL(27, 42, 61));
    fill_rect(304, 56, 1, 120, COL(58, 90, 122));
    fill_rect(304, 56, 240, 1, COL(58, 90, 122));
    fill_rect(543, 56, 1, 120, COL(58, 90, 122));
    fill_rect(304, 175, 240, 1, COL(58, 90, 122));
    text(316, 66, "INPUT", COL(159, 180, 200));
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

    /* 按钮 */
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

/* -------------------------------------------------------------------------- */
/* 事件处理：返回 1 表示请求退出                                                */
/* -------------------------------------------------------------------------- */
static int handle_event(const uint8_t *ev)
{
    uint8_t type = ev[0];
    uint8_t detail = ev[1];
    int16_t ex = (int16_t)rd16(ev + 24);
    int16_t ey = (int16_t)rd16(ev + 26);
    uint32_t state = rd32(ev + 28);

    switch (type) {
        case EV_EXPOSE:
            log_str("[x11demo] expose\n");
            return 0;

        case EV_MOTION:
            g_st.mx = ex; g_st.my = ey;
            g_st.buttons = (state & 0x100u ? 1u : 0u) |
                            (state & 0x200u ? 2u : 0u) |
                            (state & 0x400u ? 4u : 0u);
            g_st.hover = point_in(ex, ey, BTN_X, BTN_Y, BTN_W, BTN_H);
            g_st.last_ev = EV_MOTION;
            break;

        case EV_BUTTON_PRESS:
        case EV_BUTTON_RELEASE:
            g_st.mx = ex; g_st.my = ey;
            if (detail == 1u) g_st.buttons = type == EV_BUTTON_PRESS
                                            ? (g_st.buttons | 1u)
                                            : (g_st.buttons & ~1u);
            else if (detail == 3u) g_st.buttons = type == EV_BUTTON_PRESS
                                            ? (g_st.buttons | 4u)
                                            : (g_st.buttons & ~4u);
            else if (detail == 2u) g_st.buttons = type == EV_BUTTON_PRESS
                                            ? (g_st.buttons | 2u)
                                            : (g_st.buttons & ~2u);
            g_st.hover = point_in(ex, ey, BTN_X, BTN_Y, BTN_W, BTN_H);
            if (type == EV_BUTTON_PRESS) {
                g_st.last_ev = EV_BUTTON_PRESS;
                if (g_st.hover && (g_st.buttons & 1u)) {
                    g_st.pressed = 1;
                    g_st.clicks++;
                }
            } else {
                g_st.last_ev = EV_BUTTON_RELEASE;
                g_st.pressed = 0;
            }
            break;

        case EV_KEY_PRESS:
            g_st.last_key = detail;
            g_st.last_ev = EV_KEY_PRESS;
            if (detail == KEY_ESC) return 1;
            break;

        case EV_KEY_RELEASE:
            g_st.last_ev = EV_KEY_RELEASE;
            break;

        case EV_DESTROY_NOTIFY:
            return 1;

        default:
            break;
    }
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
    if (fd < 0) {
        log_str("[x11demo] connect failed\n");
        return 1;
    }

    int hrc = do_handshake(fd);
    if (hrc < 0) {
        log_int("[x11demo] handshake failed rc=", hrc);
        (void)sx6(NR_close, (uint64_t)fd, 0, 0, 0, 0, 0);
        return 1;
    }
    log_str("[x11demo] connected\n");

    uint32_t win = g_res_base | 1u;
    uint32_t gc  = g_res_base | 2u;

    req_create_window(fd, win, g_root_win);
    req_create_gc(fd, gc, win);
    req_map_window(fd, win);
    log_str("[x11demo] mapped\n");

    for (;;) {
        struct { int32_t fd; int16_t events; int16_t revents; } pfd;
        pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
        long pr = sx6(NR_poll, (uint64_t)(uintptr_t)&pfd, 1u, 1000u,
                      0, 0, 0);
        if (pr <= 0) continue;

        uint8_t ev[32];
        if (read_full(fd, ev, sizeof(ev)) < 0) break;

        int quit = handle_event(ev);

        /* 任何状态变化都重绘整窗并上传 */
        render();
        upload_frame(fd, win, gc);

        if (!g_st.ready) {
            g_st.ready = 1;
            log_str("[x11demo] ready\n");
        }
        if (quit) break;
    }

    req_destroy_window(fd, win);
    log_str("[x11demo] exit\n");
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
