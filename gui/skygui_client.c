//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * skygui_client.c —— 客户端 SDK 实现：表面访问、脏带跟踪、绘制原语、点阵字模。
 * 纯 C、无 libc；ABI 结构定义见 graphic/skygui_abi.h（只读引用）。
 * ==========================================================================*/
#include "skygui_client.h"

/* -------------------------------------------------------------------------- */
/* 8x8 精简点阵字模：每字形 8 行，每行 1 字节，bit0 = 最左列像素。
 * 字形宽 5、高 8，单元宽 8（列 5..7 留空作字间距）。未收录字符为空字模。 */
/* -------------------------------------------------------------------------- */
static const uint8_t g_font[128][8] = {
    /* 0x20 space */ {0,0,0,0,0,0,0,0},
    /* ! */ {0x02,0x02,0x02,0x02,0x02,0x00,0x02,0x00},
    /* " */ {0x05,0x05,0x00,0x00,0x00,0x00,0x00,0x00},
    /* # */ {0x0A,0x1F,0x0A,0x0A,0x1F,0x0A,0x00,0x00},
    /* $ */ {0x04,0x0F,0x14,0x0E,0x05,0x1E,0x04,0x00},
    /* % */ {0x11,0x12,0x04,0x08,0x11,0x00,0x00,0x00},
    /* & */ {0x06,0x09,0x0A,0x04,0x09,0x11,0x0E,0x09},
    /* ' */ {0x02,0x02,0x00,0x00,0x00,0x00,0x00,0x00},
    /* ( */ {0x02,0x04,0x04,0x08,0x08,0x04,0x04,0x02},
    /* ) */ {0x04,0x02,0x02,0x01,0x01,0x02,0x02,0x04},
    /* * */ {0x00,0x0A,0x1F,0x0A,0x00,0x00,0x00,0x00},
    /* + */ {0x00,0x00,0x04,0x1F,0x04,0x00,0x00,0x00},
    /* , */ {0x00,0x00,0x00,0x00,0x02,0x02,0x04,0x00},
    /* - */ {0x00,0x00,0x00,0x1F,0x00,0x00,0x00,0x00},
    /* . */ {0x00,0x00,0x00,0x00,0x00,0x02,0x02,0x00},
    /* / */ {0x00,0x10,0x08,0x04,0x02,0x01,0x00,0x00},
    /* 0 */ {0x0E,0x11,0x11,0x11,0x11,0x11,0x11,0x0E},
    /* 1 */ {0x02,0x03,0x02,0x02,0x02,0x02,0x02,0x07},
    /* 2 */ {0x0E,0x11,0x10,0x08,0x04,0x02,0x01,0x1F},
    /* 3 */ {0x0E,0x11,0x10,0x06,0x10,0x10,0x11,0x0E},
    /* 4 */ {0x04,0x06,0x05,0x03,0x1F,0x04,0x04,0x04},
    /* 5 */ {0x1F,0x01,0x01,0x0E,0x10,0x10,0x11,0x0E},
    /* 6 */ {0x06,0x02,0x01,0x0F,0x11,0x11,0x11,0x0E},
    /* 7 */ {0x1F,0x10,0x08,0x04,0x04,0x02,0x02,0x02},
    /* 8 */ {0x0E,0x11,0x11,0x0E,0x11,0x11,0x11,0x0E},
    /* 9 */ {0x0E,0x11,0x11,0x11,0x17,0x10,0x08,0x06},
    /* : */ {0x00,0x02,0x02,0x00,0x00,0x02,0x02,0x00},
    /* ; */ {0x00,0x02,0x02,0x00,0x02,0x02,0x04,0x00},
    /* < */ {0x01,0x02,0x04,0x08,0x04,0x02,0x01,0x00},
    /* = */ {0x00,0x00,0x1F,0x00,0x1F,0x00,0x00,0x00},
    /* > */ {0x08,0x04,0x02,0x01,0x02,0x04,0x08,0x00},
    /* ? */ {0x0E,0x11,0x10,0x04,0x02,0x00,0x02,0x00},
    /* @ */ {0x0E,0x11,0x17,0x15,0x15,0x10,0x0E,0x00},
    /* A */ {0x0E,0x11,0x11,0x1F,0x11,0x11,0x11,0x11},
    /* B */ {0x0F,0x11,0x11,0x0F,0x11,0x11,0x11,0x0F},
    /* C */ {0x1E,0x01,0x01,0x01,0x01,0x01,0x01,0x1E},
    /* D */ {0x0F,0x11,0x11,0x11,0x11,0x11,0x11,0x0F},
    /* E */ {0x1F,0x01,0x01,0x0F,0x01,0x01,0x01,0x1F},
    /* F */ {0x1F,0x01,0x01,0x0F,0x01,0x01,0x01,0x01},
    /* G */ {0x1E,0x01,0x01,0x13,0x11,0x11,0x11,0x1E},
    /* H */ {0x11,0x11,0x11,0x1F,0x11,0x11,0x11,0x11},
    /* I */ {0x07,0x02,0x02,0x02,0x02,0x02,0x02,0x07},
    /* J */ {0x0E,0x04,0x04,0x04,0x04,0x09,0x09,0x06},
    /* K */ {0x11,0x09,0x05,0x03,0x05,0x09,0x11,0x11},
    /* L */ {0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x1F},
    /* M */ {0x11,0x1B,0x15,0x15,0x11,0x11,0x11,0x11},
    /* N */ {0x11,0x13,0x13,0x15,0x19,0x19,0x11,0x11},
    /* O */ {0x0E,0x11,0x11,0x11,0x11,0x11,0x11,0x0E},
    /* P */ {0x0F,0x11,0x11,0x0F,0x01,0x01,0x01,0x01},
    /* Q */ {0x0E,0x11,0x11,0x11,0x15,0x09,0x06,0x0A},
    /* R */ {0x0F,0x11,0x11,0x0F,0x05,0x09,0x11,0x11},
    /* S */ {0x1E,0x01,0x01,0x0E,0x10,0x10,0x11,0x0E},
    /* T */ {0x1F,0x05,0x02,0x02,0x02,0x02,0x02,0x02},
    /* U */ {0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x0E},
    /* V */ {0x11,0x11,0x11,0x11,0x11,0x11,0x05,0x02},
    /* W */ {0x11,0x11,0x11,0x15,0x15,0x15,0x1B,0x11},
    /* X */ {0x11,0x11,0x05,0x02,0x02,0x05,0x11,0x11},
    /* Y */ {0x11,0x11,0x05,0x02,0x02,0x02,0x02,0x02},
    /* Z */ {0x1F,0x10,0x08,0x04,0x02,0x01,0x01,0x1F},
    /* [ */ {0x07,0x01,0x01,0x01,0x01,0x01,0x01,0x07},
    /* \ */ {0x01,0x02,0x04,0x08,0x10,0x00,0x00,0x00},
    /* ] */ {0x0E,0x08,0x08,0x08,0x08,0x08,0x08,0x0E},
    /* ^ */ {0x04,0x0A,0x11,0x00,0x00,0x00,0x00,0x00},
    /* _ */ {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1F},
    /* ` */ {0x04,0x02,0x00,0x00,0x00,0x00,0x00,0x00},
    /* a */ {0x00,0x00,0x0E,0x10,0x17,0x11,0x11,0x1E},
    /* b */ {0x01,0x01,0x0F,0x11,0x11,0x11,0x11,0x0E},
    /* c */ {0x00,0x00,0x1E,0x01,0x01,0x01,0x01,0x1E},
    /* d */ {0x04,0x04,0x0F,0x11,0x11,0x11,0x11,0x1E},
    /* e */ {0x00,0x00,0x0E,0x11,0x1F,0x01,0x01,0x1E},
    /* f */ {0x06,0x02,0x01,0x0F,0x02,0x02,0x02,0x02},
    /* g */ {0x00,0x00,0x1E,0x11,0x11,0x1E,0x10,0x0E},
    /* h */ {0x01,0x01,0x0F,0x11,0x11,0x11,0x11,0x11},
    /* i */ {0x02,0x00,0x06,0x02,0x02,0x02,0x02,0x02},
    /* j */ {0x04,0x00,0x04,0x04,0x04,0x04,0x09,0x06},
    /* k */ {0x01,0x01,0x09,0x05,0x03,0x05,0x09,0x11},
    /* l */ {0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02},
    /* m */ {0x00,0x00,0x1B,0x15,0x11,0x11,0x11,0x11},
    /* n */ {0x00,0x00,0x0F,0x11,0x11,0x11,0x11,0x11},
    /* o */ {0x00,0x00,0x0E,0x11,0x11,0x11,0x11,0x0E},
    /* p */ {0x00,0x00,0x0F,0x11,0x11,0x0F,0x01,0x01},
    /* q */ {0x00,0x00,0x1E,0x11,0x11,0x1E,0x10,0x10},
    /* r */ {0x00,0x00,0x05,0x03,0x01,0x01,0x01,0x01},
    /* s */ {0x00,0x00,0x1E,0x01,0x0E,0x10,0x11,0x0E},
    /* t */ {0x02,0x02,0x0F,0x02,0x02,0x02,0x02,0x04},
    /* u */ {0x00,0x00,0x11,0x11,0x11,0x11,0x11,0x1E},
    /* v */ {0x00,0x00,0x11,0x11,0x11,0x11,0x05,0x02},
    /* w */ {0x00,0x00,0x11,0x11,0x15,0x15,0x1B,0x00},
    /* x */ {0x00,0x00,0x11,0x05,0x02,0x05,0x11,0x00},
    /* y */ {0x00,0x00,0x11,0x11,0x17,0x10,0x08,0x06},
    /* z */ {0x00,0x00,0x1F,0x10,0x08,0x04,0x01,0x1F},
    /* { */ {0x06,0x04,0x04,0x02,0x04,0x04,0x06,0x00},
    /* | */ {0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02},
    /* } */ {0x0C,0x02,0x02,0x04,0x02,0x02,0x0C,0x00},
    /* ~ */ {0x00,0x02,0x05,0x08,0x05,0x02,0x00,0x00},
};

/* -------------------------------------------------------------------------- */
/* 内部工具                                                                   */
/* -------------------------------------------------------------------------- */
static uint32_t *surf_base(skygui_win_t *win)
{
    return (uint32_t *)(uintptr_t)win->info.surface_va;
}

static int32_t surf_width(skygui_win_t *win)  { return (int32_t)win->info.width; }
static int32_t surf_height(skygui_win_t *win) { return (int32_t)win->info.height; }
static int32_t surf_stride(skygui_win_t *win)
{
    return (int32_t)(win->info.pitch / 4u);
}

static void mark_dirty(skygui_win_t *win, int32_t y0, int32_t y1)
{
    int32_t h = surf_height(win);
    if (y0 < 0) y0 = 0;
    if (y1 > h) y1 = h;
    if (y0 >= y1) return;
    if (win->dirty_full) return;
    if (win->dirty_y1 == 0u && win->dirty_y0 == 0u) {
        win->dirty_y0 = (uint32_t)y0;
        win->dirty_y1 = (uint32_t)y1;
    } else {
        if ((uint32_t)y0 < win->dirty_y0) win->dirty_y0 = (uint32_t)y0;
        if ((uint32_t)y1 > win->dirty_y1) win->dirty_y1 = (uint32_t)y1;
    }
}

static void put_px(skygui_win_t *win, int32_t x, int32_t y, uint32_t argb)
{
    if (x < 0 || y < 0 || x >= surf_width(win) || y >= surf_height(win)) return;
    surf_base(win)[(size_t)y * (size_t)surf_stride(win) + (size_t)x] = argb;
}

static int32_t clampi(int32_t v, int32_t lo, int32_t hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

/* 颜色分量抽取 */
static uint32_t col_a(uint32_t c) { return (c >> 24) & 0xFFu; }
static uint32_t col_r(uint32_t c) { return (c >> 16) & 0xFFu; }
static uint32_t col_g(uint32_t c) { return (c >> 8)  & 0xFFu; }
static uint32_t col_b(uint32_t c) { return c & 0xFFu; }

/* 按 t (0..65535) 线性混合两色，alpha 取 c1。通道按有符号差值插值并夹紧。 */
static uint32_t blend(uint32_t c0, uint32_t c1, uint32_t t)
{
    int32_t r0 = (int32_t)col_r(c0), r1 = (int32_t)col_r(c1);
    int32_t g0 = (int32_t)col_g(c0), g1 = (int32_t)col_g(c1);
    int32_t b0 = (int32_t)col_b(c0), b1 = (int32_t)col_b(c1);
    int32_t r = r0 + ((r1 - r0) * (int32_t)t >> 16);
    int32_t g = g0 + ((g1 - g0) * (int32_t)t >> 16);
    int32_t b = b0 + ((b1 - b0) * (int32_t)t >> 16);
    if (r < 0) r = 0;
    if (r > 255) r = 255;
    if (g < 0) g = 0;
    if (g > 255) g = 255;
    if (b < 0) b = 0;
    if (b > 255) b = 255;
    return (col_a(c1) << 24) | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

/* -------------------------------------------------------------------------- */
/* 生命周期                                                                   */
/* -------------------------------------------------------------------------- */
long skygui_open(skygui_win_t *win, uint32_t w, uint32_t h, const char *title)
{
    long rc;
    if (!win) return -22;
    win->info.surface_va = 0;
    win->info.width = w;
    win->info.height = h;
    win->info.pitch = w * 4u;
    win->info.win_id = 0;
    win->info.abi_version = SKYGUI_ABI_VERSION;
    win->info.reserved = 0;
    win->dirty_y0 = 0;
    win->dirty_y1 = 0;
    win->dirty_full = 1;
    win->open = 0;

    rc = skygui_ctl(SKYGUI_OP_CREATE, w, h, (uint64_t)(uintptr_t)&win->info,
                    (uint64_t)(uintptr_t)title, 0);
    if (rc < 0) return rc;
    if (win->info.win_id == 0u || win->info.surface_va == 0u) return -22;
    win->open = 1;
    return 0;
}

void skygui_commit(skygui_win_t *win)
{
    if (!win || !win->open) return;
    if (win->dirty_full) {
        (void)skygui_ctl(SKYGUI_OP_COMMIT, win->info.win_id, 0, 0, 0, 0);
    } else {
        (void)skygui_ctl(SKYGUI_OP_COMMIT, win->info.win_id,
                         win->dirty_y0, win->dirty_y1, 0, 0);
    }
    win->dirty_y0 = 0;
    win->dirty_y1 = 0;
    win->dirty_full = 0;
}

long skygui_poll(skygui_win_t *win, skygui_event_t *ev)
{
    if (!win || !win->open || !ev) return -22;
    return skygui_ctl(SKYGUI_OP_POLL, win->info.win_id,
                     (uint64_t)(uintptr_t)ev, 0, 0, 0);
}

void skygui_close(skygui_win_t *win)
{
    if (!win || !win->open) return;
    (void)skygui_ctl(SKYGUI_OP_DESTROY, win->info.win_id, 0, 0, 0, 0);
    win->open = 0;
}

/* -------------------------------------------------------------------------- */
/* 绘制原语                                                                   */
/* -------------------------------------------------------------------------- */
void skygui_clear(skygui_win_t *win, uint32_t argb)
{
    if (!win || !win->open) return;
    int32_t w = surf_width(win), h = surf_height(win), st = surf_stride(win);
    uint32_t *base = surf_base(win);
    for (int32_t y = 0; y < h; y++) {
        uint32_t *row = base + (size_t)y * (size_t)st;
        for (int32_t x = 0; x < w; x++) row[x] = argb;
    }
    win->dirty_full = 1;
    win->dirty_y0 = 0;
    win->dirty_y1 = 0;
}

void skygui_fill_rect(skygui_win_t *win, int32_t x, int32_t y,
                      int32_t w, int32_t h, uint32_t argb)
{
    if (!win || !win->open || w <= 0 || h <= 0) return;
    int32_t x0 = clampi(x, 0, surf_width(win));
    int32_t y0 = clampi(y, 0, surf_height(win));
    int32_t x1 = clampi(x + w, 0, surf_width(win));
    int32_t y1 = clampi(y + h, 0, surf_height(win));
    if (x0 >= x1 || y0 >= y1) return;
    int32_t st = surf_stride(win);
    uint32_t *base = surf_base(win);
    for (int32_t yy = y0; yy < y1; yy++) {
        uint32_t *row = base + (size_t)yy * (size_t)st;
        for (int32_t xx = x0; xx < x1; xx++) row[xx] = argb;
    }
    mark_dirty(win, y0, y1);
}

void skygui_rect_outline(skygui_win_t *win, int32_t x, int32_t y,
                         int32_t w, int32_t h, int32_t th, uint32_t argb)
{
    if (!win || !win->open || th <= 0 || w <= 0 || h <= 0) return;
    skygui_fill_rect(win, x, y, w, th, argb);
    skygui_fill_rect(win, x, y + h - th, w, th, argb);
    skygui_fill_rect(win, x, y + th, th, h - 2 * th, argb);
    skygui_fill_rect(win, x + w - th, y + th, th, h - 2 * th, argb);
}

void skygui_hgrad(skygui_win_t *win, int32_t x, int32_t y,
                  int32_t w, int32_t h, uint32_t c0, uint32_t c1)
{
    if (!win || !win->open || w <= 0 || h <= 0) return;
    int32_t x0 = clampi(x, 0, surf_width(win));
    int32_t y0 = clampi(y, 0, surf_height(win));
    int32_t x1 = clampi(x + w, 0, surf_width(win));
    int32_t y1 = clampi(y + h, 0, surf_height(win));
    if (x0 >= x1 || y0 >= y1) return;
    int32_t st = surf_stride(win);
    uint32_t *base = surf_base(win);
    int32_t span = x1 - x0;
    for (int32_t yy = y0; yy < y1; yy++) {
        uint32_t *row = base + (size_t)yy * (size_t)st;
        for (int32_t xx = x0; xx < x1; xx++) {
            uint32_t t = span <= 1 ? 0u : (uint32_t)((xx - x0) * 65535u / (span - 1));
            row[xx] = blend(c0, c1, t);
        }
    }
    mark_dirty(win, y0, y1);
}

void skygui_vgrad(skygui_win_t *win, int32_t x, int32_t y,
                  int32_t w, int32_t h, uint32_t c0, uint32_t c1)
{
    if (!win || !win->open || w <= 0 || h <= 0) return;
    int32_t x0 = clampi(x, 0, surf_width(win));
    int32_t y0 = clampi(y, 0, surf_height(win));
    int32_t x1 = clampi(x + w, 0, surf_width(win));
    int32_t y1 = clampi(y + h, 0, surf_height(win));
    if (x0 >= x1 || y0 >= y1) return;
    int32_t st = surf_stride(win);
    uint32_t *base = surf_base(win);
    int32_t span = y1 - y0;
    for (int32_t yy = y0; yy < y1; yy++) {
        uint32_t t = span <= 1 ? 0u : (uint32_t)((yy - y0) * 65535u / (span - 1));
        uint32_t col = blend(c0, c1, t);
        uint32_t *row = base + (size_t)yy * (size_t)st;
        for (int32_t xx = x0; xx < x1; xx++) row[xx] = col;
    }
    mark_dirty(win, y0, y1);
}

void skygui_round_fill(skygui_win_t *win, int32_t x, int32_t y,
                       int32_t w, int32_t h, int32_t r, uint32_t argb)
{
    if (!win || !win->open || w <= 0 || h <= 0) return;
    if (r < 0) r = 0;
    if (r > w / 2) r = w / 2;
    if (r > h / 2) r = h / 2;
    int32_t x0 = clampi(x, 0, surf_width(win));
    int32_t y0 = clampi(y, 0, surf_height(win));
    int32_t x1 = clampi(x + w, 0, surf_width(win));
    int32_t y1 = clampi(y + h, 0, surf_height(win));
    if (x0 >= x1 || y0 >= y1) return;
    int32_t st = surf_stride(win);
    uint32_t *base = surf_base(win);
    int32_t rr = r * r;
    for (int32_t yy = y0; yy < y1; yy++) {
        uint32_t *row = base + (size_t)yy * (size_t)st;
        for (int32_t xx = x0; xx < x1; xx++) {
            int32_t cx = 0, cy = 0;
            if (r > 0) {
                if (xx < x + r)      cx = (x + r) - xx;
                else if (xx >= x + w - r) cx = xx - (x + w - r - 1);
                if (yy < y + r)      cy = (y + r) - yy;
                else if (yy >= y + h - r) cy = yy - (y + h - r - 1);
            }
            if (cx * cx + cy * cy > rr) continue;
            row[xx] = argb;
        }
    }
    mark_dirty(win, y0, y1);
}

void skygui_line(skygui_win_t *win, int32_t x0, int32_t y0,
                 int32_t x1, int32_t y1, uint32_t argb)
{
    if (!win || !win->open) return;
    int32_t dx = x1 - x0, dy = y1 - y0;
    int32_t sx = dx < 0 ? -1 : 1, sy = dy < 0 ? -1 : 1;
    dx = dx < 0 ? -dx : dx;
    dy = dy < 0 ? -dy : dy;
    int32_t err = dx - dy;
    int32_t x = x0, y = y0;
    for (;;) {
        put_px(win, x, y, argb);
        mark_dirty(win, y, y + 1);
        if (x == x1 && y == y1) break;
        int32_t e2 = 2 * err;
        if (e2 > -dy) { err -= dy; x += sx; }
        if (e2 < dx)  { err += dx; y += sy; }
    }
}

int skygui_text_width(const char *s, int scale)
{
    if (!s) return 0;
    int n = 0;
    for (const char *p = s; *p; p++) n++;
    return n * 6 * scale;
}

void skygui_text(skygui_win_t *win, int32_t x, int32_t y,
                 const char *s, uint32_t fg, uint32_t bg, int scale)
{
    if (!win || !win->open || !s || scale < 1) return;
    int32_t w = surf_width(win), h = surf_height(win);
    int32_t st = surf_stride(win);
    uint32_t *base = surf_base(win);
    int32_t cx = x;
    for (const char *p = s; *p; p++, cx += 6 * scale) {
        uint32_t code = (uint32_t)(unsigned char)*p;
        const uint8_t *g = (code < 128u) ? g_font[code] : g_font[0];
        for (int32_t row = 0; row < 8; row++) {
            uint8_t bits = g[row];
            for (int32_t col = 0; col < 5; col++) {
                if (!(bits & (1u << col))) continue;
                for (int32_t sy = 0; sy < scale; sy++) {
                    for (int32_t sx = 0; sx < scale; sx++) {
                        int32_t px = cx + col * scale + sx;
                        int32_t py = y + row * scale + sy;
                        if (px < 0 || py < 0 || px >= w || py >= h) continue;
                        base[(size_t)py * (size_t)st + (size_t)px] = fg;
                    }
                }
            }
        }
        if (bg != 0u) {
            /* 透明背景时只写字模；背景由调用方先用矩形铺好。 */
            (void)bg;
        }
    }
    mark_dirty(win, y, y + 8 * scale);
}
