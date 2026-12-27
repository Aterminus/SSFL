// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL Linux GUI（skygui）桥接：eco=1 客户端调用号 335（CREATE/COMMIT/POLL/
 * DESTROY）与原生桌面桥槽 403（ENUM/INPUT/CLOSE/RELEASE/FOCUS/PING）。
 * 窗口表面为 ARGB8888 连续物理页，同批物理页分别映射进属主 Linux 进程与
 * 受信 desktop 进程的地址空间；事件环满则丢弃最旧事件。
 * 本模块不感知 desktop 自身的窗口装饰/合成，只负责表面共享与双向事件。 */
#include "ssfl_internal.h"
#include <mem/pmm.h>
#include <graphic/skygui_abi.h>

namespace {

constexpr uint32_t kGuiPhysMax = 768u; /* 1024*768*4/4096 */

struct ssfl_gui_win {
    int32_t used;
    int32_t owner_pid;
    bool alive;
    uint32_t width;
    uint32_t height;
    uint32_t pitch;
    uint32_t pages;
    uint64_t phys[kGuiPhysMax];
    uint64_t client_va;
    uint64_t desktop_va;
    bool client_mapped;
    bool desktop_mapped;
    uint32_t commit_seq;
    uint32_t dirty_y0;
    uint32_t dirty_y1;
    char title[SKYGUI_MAX_TITLE];
    uint32_t ring_head;
    uint32_t ring_tail;
    uint32_t ring_count;
    skygui_event_t ring[SKYGUI_EVENT_RING];
};

ssfl_gui_win g_gui_wins[SKYGUI_MAX_WINDOWS];

static inline uint64_t gui_err(int32_t rc)
{
    return (uint64_t)(int64_t)rc;
}

static bool gui_ring_push(ssfl_gui_win *w, const skygui_event_t *ev)
{
    if (w->ring_count >= SKYGUI_EVENT_RING) {
        w->ring_tail = (w->ring_tail + 1u) & (SKYGUI_EVENT_RING - 1u);
        w->ring_count--;
    }
    w->ring[w->ring_head] = *ev;
    w->ring_head = (w->ring_head + 1u) & (SKYGUI_EVENT_RING - 1u);
    w->ring_count++;
    return true;
}

static bool gui_ring_pop(ssfl_gui_win *w, skygui_event_t *out)
{
    if (w->ring_count == 0u) return false;
    *out = w->ring[w->ring_tail];
    w->ring_tail = (w->ring_tail + 1u) & (SKYGUI_EVENT_RING - 1u);
    w->ring_count--;
    return true;
}

/* 在指定 pagemap 内为 phys 数组分配并映射连续用户区间；失败返回 false。 */
static bool gui_map_pages(pagemap_t *pm, const uint64_t *phys, uint32_t pages,
                          uint64_t *out_va)
{
    if (!pm || pages == 0u || pages > kGuiPhysMax) return false;
    uint64_t vflags = MM_READ | MM_WRITE | MM_USER;
    spinlock_lock(&pm->vma_lock);
    uint64_t base = VMM::VMA::InternalAlloc(pm, pages, vflags, 0);
    if (!base) { spinlock_unlock(&pm->vma_lock); return false; }
    spinlock_lock(&pm->pt_lock);
    for (uint32_t i = 0; i < pages; i++)
        VMM::Map4K(pm, base + (uint64_t)i * 4096u, phys[i], vflags);
    VMM::NewMapping(pm, base, pages, vflags);
    spinlock_unlock(&pm->pt_lock);
    spinlock_unlock(&pm->vma_lock);
    *out_va = base;
    return true;
}

static void gui_unmap_range(pagemap_t *pm, uint64_t va, uint32_t pages)
{
    if (!pm || va == 0u) return;
    for (uint32_t i = 0; i < pages; i++)
        VMM::Unmap(pm, va + (uint64_t)i * 4096u);
    spinlock_lock(&pm->vma_lock);
    vma_region_t *r = VMM::VMA::FindRegion(pm, va);
    if (r) VMM::VMA::RemoveRegion(pm, r);
    spinlock_unlock(&pm->vma_lock);
}

static void gui_free_phys(ssfl_gui_win *w)
{
    for (uint32_t i = 0; i < w->pages; i++) {
        if (w->phys[i] != 0u) PMM::Free((void *)w->phys[i]);
        w->phys[i] = 0u;
    }
}

/* 调用方持有 g_gui 表锁；按 win_id（1..8）取窗口。 */
static ssfl_gui_win *gui_find_locked(uint32_t win_id)
{
    if (win_id < 1u || win_id > SKYGUI_MAX_WINDOWS) return nullptr;
    ssfl_gui_win *w = &g_gui_wins[win_id - 1u];
    return w->used ? w : nullptr;
}

static proc_t *gui_proc_by_pid(int32_t pid)
{
    if (pid < 0) return nullptr;
    uint64_t key = (uint64_t)(uint32_t)pid;
    uint64_t fl = spin_lock_irqsave(&PID2PROC_TREE_LOCK);
    proc_t *p = (proc_t *)art_search(pid2proc_tree, (const uint8_t *)&key, 8);
    if (p) proc_get(p);
    spin_unlock_irqrestore(&PID2PROC_TREE_LOCK, fl);
    return p;
}

/* 释放窗口全部物理页与两侧映射记录；调用方持有表锁。 */
static void gui_destroy_entry(ssfl_gui_win *w)
{
    if (w->client_mapped) {
        proc_t *cp = gui_proc_by_pid(w->owner_pid);
        if (cp && cp->pagemap) gui_unmap_range(cp->pagemap, w->client_va, w->pages);
        if (cp) proc_put(cp);
        w->client_mapped = false;
    }
    if (w->desktop_mapped) {
        /* desktop 映射的 VA 位于当前或历史 desktop pagemap；当前调用方即
         * desktop 时由调用方上下文解映射，其余场景随 desktop 进程回收。 */
        pagemap_t *pm = ssfl_pagemap();
        if (pm && w->desktop_va != 0u) gui_unmap_range(pm, w->desktop_va, w->pages);
        w->desktop_mapped = false;
    }
    gui_free_phys(w);
    ssfl_memset(w, 0, sizeof(*w));
}

} // namespace

/* 进程退出/回收路径按属主 pid 释放其窗口；不持表锁调用。 */
void ssfl_gui_release_pid(int32_t pid)
{
    if (pid < 0) return;
    uint64_t fl = ssfl_lock();
    for (uint32_t i = 0; i < SKYGUI_MAX_WINDOWS; i++) {
        ssfl_gui_win *w = &g_gui_wins[i];
        if (!w->used || w->owner_pid != pid) continue;
        if (w->client_mapped) {
            pagemap_t *pm = ssfl_pagemap();
            if (pm) gui_unmap_range(pm, w->client_va, w->pages);
            w->client_mapped = false;
        }
        if (!w->desktop_mapped) {
            gui_free_phys(w);
            ssfl_memset(w, 0, sizeof(*w));
        } else {
            w->alive = false; /* 保留给 desktop 桥 RELEASE 兜底回收 */
        }
    }
    ssfl_unlock(fl);
}

/* ---- Linux 客户端：调用号 335 -------------------------------------------- */
extern "C" uint64_t ssfl_gui_client_entry(uint64_t a0, uint64_t a1, uint64_t a2,
                                          uint64_t a3, uint64_t a4, uint64_t a5,
                                          void *frame)
{
    (void)a5; (void)frame;
#ifdef __KERNEL_TEST_HOST__
    return gui_err(-ENOSYS);
#else
    if (!ssfl_ready()) return gui_err(-ENOSYS);

    uint32_t op = (uint32_t)a0;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return gui_err(-ESRCH);

    switch (op) {
    case SKYGUI_OP_CREATE: {
        uint32_t width = (uint32_t)a1;
        uint32_t height = (uint32_t)a2;
        uint64_t u_info = a3;
        uint64_t u_title = a4;
        if (width < SKYGUI_MIN_W || width > SKYGUI_MAX_W ||
            height < SKYGUI_MIN_H || height > SKYGUI_MAX_H)
            return gui_err(-EINVAL);
        if (u_info == 0u) return gui_err(-EFAULT);
        uint64_t fl = ssfl_lock();
        ssfl_gui_win *w = nullptr;
        for (uint32_t i = 0; i < SKYGUI_MAX_WINDOWS; i++) {
            if (!g_gui_wins[i].used) { w = &g_gui_wins[i]; break; }
        }
        if (!w) { ssfl_unlock(fl); return gui_err(-ENOMEM); }

        char title[SKYGUI_MAX_TITLE];
        ssfl_memset(title, 0, sizeof(title));
        if (u_title != 0u) {
            int32_t tr = ssfl_user_cstr(title, sizeof(title), u_title);
            if (tr < 0) {
                ssfl_unlock(fl);
                return gui_err(tr == -ENAMETOOLONG ? -EINVAL : -EFAULT);
            }
        }

        uint32_t pitch = width * 4u;
        uint64_t bytes = (uint64_t)pitch * (uint64_t)height;
        uint32_t pages = (uint32_t)((bytes + 4095u) / 4096u);
        if (pages == 0u || pages > kGuiPhysMax) {
            ssfl_unlock(fl); return gui_err(-EINVAL);
        }

        ssfl_memset(w, 0, sizeof(*w));
        w->used = 1;
        w->owner_pid = pid;
        w->alive = true;
        w->width = width;
        w->height = height;
        w->pitch = pitch;
        w->pages = pages;
        ssfl_memcpy(w->title, title, sizeof(title));

        bool ok = true;
        for (uint32_t i = 0; i < pages; i++) {
            void *pg = PMM::Request();
            if (!pg) { ok = false; break; }
            w->phys[i] = (uint64_t)pg;
            ssfl_memset((void *)(w->phys[i] + hhdm_offset), 0, 4096u);
        }
        if (!ok) {
            gui_free_phys(w);
            ssfl_memset(w, 0, sizeof(*w));
            ssfl_unlock(fl);
            return gui_err(-ENOMEM);
        }

        pagemap_t *pm = ssfl_pagemap();
        if (!pm || !gui_map_pages(pm, w->phys, pages, &w->client_va)) {
            gui_free_phys(w);
            ssfl_memset(w, 0, sizeof(*w));
            ssfl_unlock(fl);
            return gui_err(-ENOMEM);
        }
        w->client_mapped = true;
        uint32_t win_id = (uint32_t)(w - g_gui_wins) + 1u;
        ssfl_unlock(fl);

        skygui_win_info_t info;
        ssfl_memset(&info, 0, sizeof(info));
        info.surface_va = w->client_va;
        info.width = width;
        info.height = height;
        info.pitch = pitch;
        info.win_id = win_id;
        info.abi_version = SKYGUI_ABI_VERSION;
        info.reserved = 0u;
        if (!ssfl_copy_to_user(u_info, &info, sizeof(info)))
            return gui_err(-EFAULT);
        return 0;
    }

    case SKYGUI_OP_COMMIT: {
        uint32_t win_id = (uint32_t)a1;
        uint32_t y0 = (uint32_t)a2;
        uint32_t y1 = (uint32_t)a3;
        uint64_t fl = ssfl_lock();
        ssfl_gui_win *w = gui_find_locked(win_id);
        if (!w || w->owner_pid != pid) {
            ssfl_unlock(fl);
            return gui_err(w ? -EPERM : -EINVAL);
        }
        if (y0 > w->height || y1 > w->height) {
            ssfl_unlock(fl); return gui_err(-EINVAL);
        }
        w->commit_seq++;
        w->dirty_y0 = y0;
        w->dirty_y1 = y1;
        ssfl_unlock(fl);
        return 0;
    }

    case SKYGUI_OP_POLL: {
        uint32_t win_id = (uint32_t)a1;
        uint64_t u_ev = a2;
        if (u_ev == 0u) return gui_err(-EFAULT);
        uint64_t fl = ssfl_lock();
        ssfl_gui_win *w = gui_find_locked(win_id);
        if (!w || w->owner_pid != pid) {
            ssfl_unlock(fl);
            return gui_err(w ? -EPERM : -EINVAL);
        }
        skygui_event_t ev;
        bool got = gui_ring_pop(w, &ev);
        ssfl_unlock(fl);
        if (!got) return 0;
        if (!ssfl_copy_to_user(u_ev, &ev, sizeof(ev))) return gui_err(-EFAULT);
        return 1;
    }

    case SKYGUI_OP_DESTROY: {
        uint32_t win_id = (uint32_t)a1;
        uint64_t fl = ssfl_lock();
        ssfl_gui_win *w = gui_find_locked(win_id);
        if (!w || w->owner_pid != pid) {
            ssfl_unlock(fl);
            return gui_err(w ? -EPERM : -EINVAL);
        }
        if (w->client_mapped) {
            pagemap_t *pm = ssfl_pagemap();
            if (pm) gui_unmap_range(pm, w->client_va, w->pages);
            w->client_mapped = false;
        }
        if (!w->desktop_mapped) {
            gui_free_phys(w);
            ssfl_memset(w, 0, sizeof(*w));
        } else {
            w->alive = false; /* 等待 desktop 桥 RELEASE 兜底回收 */
        }
        ssfl_unlock(fl);
        return 0;
    }

    default:
        return gui_err(-EINVAL);
    }
#endif
}

/* ---- 原生桌面桥：槽 403 ---------------------------------------------------- */
extern "C" uint64_t ssfl_gui_bridge_entry(uint64_t a0, uint64_t a1, uint64_t a2,
                                         uint64_t a3, uint64_t a4, uint64_t a5,
                                         void *frame)
{
    (void)a3; (void)a4; (void)a5; (void)frame;
#ifdef __KERNEL_TEST_HOST__
    return gui_err(-ENOSYS);
#else
    if (!ssfl_ready()) return gui_err(-ENOSYS);
    proc_t *caller = Schedule::this_proc();
    if (!caller || !caller->IsTrusted) return gui_err(-EPERM);

    uint32_t op = (uint32_t)a0;

    switch (op) {
    case SKYGUI_BRIDGE_PING: {
        uint64_t u_val = a1;
        if (u_val == 0u) return gui_err(-EFAULT);
        uint32_t magic = 0x53474C31u;
        if (!ssfl_copy_to_user(u_val, &magic, sizeof(magic)))
            return gui_err(-EFAULT);
        return 0;
    }

    case SKYGUI_BRIDGE_ENUM: {
        uint64_t u_descs = a1;
        uint32_t cap = (uint32_t)a2;
        if (cap == 0u) return 0;
        if (u_descs == 0u) return gui_err(-EFAULT);
        uint32_t written = 0u;
        pagemap_t *pm = ssfl_pagemap();
        uint64_t fl = ssfl_lock();
        for (uint32_t i = 0; i < SKYGUI_MAX_WINDOWS && written < cap; i++) {
            ssfl_gui_win *w = &g_gui_wins[i];
            if (!w->used || !w->alive) continue;
            skygui_bridge_desc_t desc;
            ssfl_memset(&desc, 0, sizeof(desc));
            desc.win_id = (uint32_t)i + 1u;
            desc.pid = (uint32_t)w->owner_pid;
            desc.width = w->width;
            desc.height = w->height;
            desc.pitch = w->pitch;
            desc.commit_seq = w->commit_seq;
            desc.dirty_y0 = w->dirty_y0;
            desc.dirty_y1 = w->dirty_y1;
            ssfl_memcpy(desc.title, w->title, sizeof(desc.title));
            if (!w->desktop_mapped && pm) {
                if (gui_map_pages(pm, w->phys, w->pages, &w->desktop_va)) {
                    w->desktop_mapped = true;
                } else {
                    w->desktop_va = 0u;
                }
            }
            desc.surface_va = w->desktop_mapped ? w->desktop_va : 0u;
            ssfl_unlock(fl);
            bool ok = ssfl_copy_to_user(u_descs + (uint64_t)written * sizeof(desc),
                                        &desc, sizeof(desc));
            fl = ssfl_lock();
            if (!ok) { ssfl_unlock(fl); return gui_err(-EFAULT); }
            written++;
        }
        ssfl_unlock(fl);
        return (uint64_t)written;
    }

    case SKYGUI_BRIDGE_INPUT: {
        uint32_t win_id = (uint32_t)a1;
        uint64_t u_ev = a2;
        if (u_ev == 0u) return gui_err(-EFAULT);
        skygui_event_t ev;
        if (!ssfl_copy_from_user(&ev, u_ev, sizeof(ev))) return gui_err(-EFAULT);
        uint64_t fl = ssfl_lock();
        ssfl_gui_win *w = gui_find_locked(win_id);
        if (!w) { ssfl_unlock(fl); return gui_err(-EINVAL); }
        gui_ring_push(w, &ev);
        ssfl_unlock(fl);
        return 0;
    }

    case SKYGUI_BRIDGE_CLOSE: {
        uint32_t win_id = (uint32_t)a1;
        uint64_t fl = ssfl_lock();
        ssfl_gui_win *w = gui_find_locked(win_id);
        if (!w) { ssfl_unlock(fl); return gui_err(-EINVAL); }
        skygui_event_t ev;
        ssfl_memset(&ev, 0, sizeof(ev));
        ev.type = SKYGUI_EV_CLOSE;
        gui_ring_push(w, &ev);
        ssfl_unlock(fl);
        return 0;
    }

    case SKYGUI_BRIDGE_RELEASE: {
        uint32_t win_id = (uint32_t)a1;
        uint64_t fl = ssfl_lock();
        ssfl_gui_win *w = gui_find_locked(win_id);
        if (!w) { ssfl_unlock(fl); return 0; }
        gui_destroy_entry(w);
        ssfl_unlock(fl);
        return 0;
    }

    case SKYGUI_BRIDGE_FOCUS: {
        uint32_t win_id = (uint32_t)a1;
        uint32_t in = (uint32_t)a2;
        uint64_t fl = ssfl_lock();
        ssfl_gui_win *w = gui_find_locked(win_id);
        if (!w) { ssfl_unlock(fl); return gui_err(-EINVAL); }
        skygui_event_t ev;
        ssfl_memset(&ev, 0, sizeof(ev));
        ev.type = in ? SKYGUI_EV_FOCUS_IN : SKYGUI_EV_FOCUS_OUT;
        gui_ring_push(w, &ev);
        ssfl_unlock(fl);
        return 0;
    }

    default:
        return gui_err(-EINVAL);
    }
#endif
}
