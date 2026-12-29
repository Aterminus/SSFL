// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 扩展文件/IO 系统调用分发：冲刷回写、预读、建议、锁页记账、IO 优先级，
 * 以及 fallocate / copy_file_range 的复用入口。
 *
 * 本编译单元由 Organizer 接线到 eco=1 二维系统调用表：入口为
 *   extern "C" uint64_t ssfl_ext_io_dispatch(uint32_t nr, uint64_t a0,
 *       uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);
 * switch(nr) 内按编号分发；具体实现尽量复用 ssfl_internal.h 暴露的现有 helper。
 *
 * 能力边界（诚实口径，不把占位包装成完整）：
 *   - 内核写路径为 write-through，file_cache 以读缓存为主、脏条目稀少；
 *     真实可落地的回写只有 file_cache 脏条目回写（经 kernel.vfs.v2 契约）。
 *   - 内核无 swap/换页子系统，mlock 族只能做本地可观测记账，无法真正防换出。
 *   - IO 优先级保存到进程状态，但当前调度器/IO 路径不读取该值。
 *   - 读缓存只在读发生时喂入，无独立异步预取后端；readahead 做范围校验。
 */
#include "ssfl_internal.h"

/* kernel.vfs.v2 可选导入：旧内核未导出该契约时槽保持 NULL，退回本地校验。 */
KMOD_IMPORT_OPTIONAL(ssfl_vfs2_i, const kmod_vfs_ops_v2_t *, "kernel.fs.vfs",
                    KMOD_CONTRACT_VFS_V2, KMOD_CONTRACT_VFS_V2);

namespace {

/* ---- Linux x86_64 调用号（与 unistd_64.h 对齐） ---- */
constexpr uint32_t kNrMsync         = 26u;
constexpr uint32_t kNrMadvise       = 28u;
constexpr uint32_t kNrFsync         = 74u;
constexpr uint32_t kNrFdatasync     = 75u;
constexpr uint32_t kNrMlock         = 149u;
constexpr uint32_t kNrMunlock       = 150u;
constexpr uint32_t kNrMlockall      = 151u;
constexpr uint32_t kNrMunlockall    = 152u;
constexpr uint32_t kNrSync          = 162u;
constexpr uint32_t kNrReadahead     = 187u;
constexpr uint32_t kNrIoprioSet     = 251u;
constexpr uint32_t kNrIoprioGet     = 252u;
constexpr uint32_t kNrSyncFileRange = 277u;
constexpr uint32_t kNrSyncfs         = 306u;
constexpr uint32_t kNrFallocate     = 285u;
constexpr uint32_t kNrMlock2         = 325u;
constexpr uint32_t kNrCopyFileRange = 326u;

/* msync flags */
constexpr uint32_t kMsAsync     = 1u;
constexpr uint32_t kMsInvalidate = 2u;
constexpr uint32_t kMsSync      = 4u;
constexpr uint32_t kMsKnownMask = kMsAsync | kMsInvalidate | kMsSync;

/* mlockall flags */
constexpr uint32_t kMclCurrent = 1u;
constexpr uint32_t kMclFuture  = 2u;
constexpr uint32_t kMclKnownMask = kMclCurrent | kMclFuture;

/* mlock2 flag */
constexpr uint32_t kMlockOnfault = 1u;

/* ioprio class / who */
constexpr uint32_t kIoprioWhoProcess = 1u;
constexpr uint32_t kIoprioWhoThread  = 2u;
constexpr uint32_t kIoprioWhoPgrp    = 3u;

constexpr int32_t kLockRangeMax = 64;

struct lock_range {
    int32_t pid;
    uint64_t start;
    uint64_t end;
    int32_t used;
};

lock_range g_lock_ranges[kLockRangeMax];
uint32_t g_mlockall[kMaxProc];

static inline const kmod_vfs_ops_v2_t *vfs2(void)
{
    return ssfl_vfs2_i;
}

/* 冲刷族 fd 分类：0 = 可回写（真实文件 / memfd），负 = 拒绝 errno。 */
static int32_t flush_classify(const ssfl_fd_meta *m)
{
    if (m->is_dir) return -EISDIR;
    switch (m->kind) {
    case SSFL_VK_REAL:
    case SSFL_VK_MEMFD:
        return 0;
    case SSFL_VK_PIPE:
        return -ESPIPE;
    case SSFL_VK_DEV_NULL:
    case SSFL_VK_DEV_ZERO:
    case SSFL_VK_DEV_URANDOM:
    case SSFL_VK_DEV_FULL:
        return -EINVAL;
    default:
        return -EINVAL;
    }
}

/* 取当前进程 fd 元数据；失败返回负 errno。 */
static int32_t snapshot_cur(int32_t lfd, ssfl_fd_meta *m)
{
    if (lfd < 0 || lfd >= kMaxFd) return -EBADF;
    return ssfl_fd_snapshot(lfd, m);
}

/* ---- fsync / fdatasync ---- */
static uint64_t do_fsync(uint64_t fd_raw, uint32_t how)
{
    ssfl_fd_meta m;
    int32_t rc = snapshot_cur((int32_t)fd_raw, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = flush_classify(&m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind == SSFL_VK_REAL && m.sky_fd >= 0) {
        const kmod_vfs_ops_v2_t *v = vfs2();
        if (v && v->fsync) {
            int32_t e = v->fsync(m.sky_fd, how);
            if (e < 0) return (uint64_t)(int64_t)e;
        }
    }
    /* write-through 后端无延迟脏数据；memfd 为内存对象，均无可落盘内容。 */
    return 0;
}

/* ---- sync_file_range ---- */
static uint64_t do_sync_file_range(uint64_t fd_raw, uint64_t off, uint64_t len,
                                   uint64_t flags)
{
    if (flags & ~7ull) return (uint64_t)(int64_t)-EINVAL;
    if (off + len < off) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = snapshot_cur((int32_t)fd_raw, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = flush_classify(&m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind == SSFL_VK_REAL && m.sky_fd >= 0) {
        const kmod_vfs_ops_v2_t *v = vfs2();
        if (v && v->fsync) {
            int32_t e = v->fsync(m.sky_fd, KMOD_VFS_FSYNC_META);
            if (e < 0) return (uint64_t)(int64_t)e;
        }
    }
    return 0;
}

/* ---- syncfs ---- */
static uint64_t do_syncfs(uint64_t fd_raw)
{
    ssfl_fd_meta m;
    int32_t rc = snapshot_cur((int32_t)fd_raw, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = flush_classify(&m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind == SSFL_VK_REAL && m.sky_fd >= 0) {
        const kmod_vfs_ops_v2_t *v = vfs2();
        if (v && v->sync_filesystem) {
            int32_t e = v->sync_filesystem(m.sky_fd);
            if (e < 0) return (uint64_t)(int64_t)e;
        }
    }
    return 0;
}

/* ---- sync（全系统） ---- */
static uint64_t do_sync(void)
{
    const kmod_vfs_ops_v2_t *v = vfs2();
    if (v && v->sync_all) {
        int32_t e = v->sync_all();
        if (e < 0) return (uint64_t)(int64_t)e;
    }
    return 0;
}

/* ---- readahead ---- */
static uint64_t do_readahead(uint64_t fd_raw, uint64_t off, uint64_t count)
{
    ssfl_fd_meta m;
    int32_t rc = snapshot_cur((int32_t)fd_raw, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EISDIR;
    if (m.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-EINVAL;
    if (off + count < off) return (uint64_t)(int64_t)-EINVAL;
    if (count == 0) return 0;
    uint64_t sz = 0;
    if (m.sky_fd >= 0 && ssfl_vfs && ssfl_vfs->file_size) {
        int32_t e = ssfl_vfs->file_size(m.sky_fd, &sz);
        if (e < 0) return (uint64_t)(int64_t)e;
        if (off > sz) return (uint64_t)(int64_t)-EINVAL;
    }
    const kmod_vfs_ops_v2_t *v = vfs2();
    if (v && v->readahead && m.sky_fd >= 0) {
        int32_t e = v->readahead(m.sky_fd, off, count);
        if (e < 0) return (uint64_t)(int64_t)e;
    }
    return 0;
}

/* ---- mlock 族：本地记账（内核无换页子系统，见文件头口径） ---- */
static void lock_clear_for_pid(int32_t pid)
{
    for (int32_t i = 0; i < kLockRangeMax; i++)
        if (g_lock_ranges[i].used && g_lock_ranges[i].pid == pid)
            g_lock_ranges[i].used = 0;
    for (int32_t i = 0; i < kMaxProc; i++)
        if (g_procs[i].used && g_procs[i].pid == pid)
            g_mlockall[i] = 0u;
}

static uint64_t do_mlock(uint64_t addr, uint64_t len, uint64_t flags)
{
    if (len == 0) return 0;
    if (addr & 4095ull) return (uint64_t)(int64_t)-EINVAL;
    if (addr + len < addr) return (uint64_t)(int64_t)-EINVAL;
    if (flags & ~kMlockOnfault) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t end = addr + len;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    int32_t slot = -1;
    for (int32_t i = 0; i < kLockRangeMax; i++) {
        if (g_lock_ranges[i].used && g_lock_ranges[i].pid == pid &&
            g_lock_ranges[i].start == addr && g_lock_ranges[i].end == end) {
            slot = i; break; /* 已存在同一区间，重复记账不叠加 */
        }
        if (!g_lock_ranges[i].used && slot < 0) slot = i;
    }
    if (slot < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOMEM; }
    g_lock_ranges[slot].pid = pid;
    g_lock_ranges[slot].start = addr;
    g_lock_ranges[slot].end = end;
    g_lock_ranges[slot].used = 1;
    ssfl_unlock(fl);
    return 0;
}

static uint64_t do_munlock(uint64_t addr, uint64_t len)
{
    if (len == 0) return 0;
    if (addr & 4095ull) return (uint64_t)(int64_t)-EINVAL;
    if (addr + len < addr) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t end = addr + len;
    uint64_t fl = ssfl_lock();
    for (int32_t i = 0; i < kLockRangeMax; i++)
        if (g_lock_ranges[i].used && g_lock_ranges[i].pid == pid &&
            g_lock_ranges[i].start == addr && g_lock_ranges[i].end == end)
            g_lock_ranges[i].used = 0;
    ssfl_unlock(fl);
    return 0;
}

static uint64_t do_mlockall(uint64_t flags)
{
    if (flags & ~kMclKnownMask) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    for (int32_t i = 0; i < kMaxProc; i++)
        if (g_procs[i].used && g_procs[i].pid == pid)
            g_mlockall[i] = (uint32_t)(flags & kMclKnownMask);
    ssfl_unlock(fl);
    return 0;
}

static uint64_t do_munlockall(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    lock_clear_for_pid(pid);
    ssfl_unlock(fl);
    return 0;
}

/* ---- msync ---- */
static uint64_t do_msync(uint64_t addr, uint64_t len, uint64_t flags)
{
    if (addr & 4095ull) return (uint64_t)(int64_t)-EINVAL;
    if (flags & ~kMsKnownMask) return (uint64_t)(int64_t)-EINVAL;
    if (addr + len < addr) return (uint64_t)(int64_t)-EINVAL;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;
    if (len != 0) {
        spinlock_lock(&pm->vma_lock);
        vma_region_t *r = VMM::VMA::FindRegion(pm, addr);
        spinlock_unlock(&pm->vma_lock);
        if (!r) return (uint64_t)(int64_t)-ENOMEM;
    }
    /* 无文件映射脏页跟踪通道：匿名/文件映射均无可回写的脏页记录。 */
    return 0;
}

/* ---- madvise ---- */
static uint64_t do_madvise(uint64_t addr, uint64_t len, uint64_t advice)
{
    if (addr & 4095ull) return (uint64_t)(int64_t)-EINVAL;
    if (advice > 25u) return (uint64_t)(int64_t)-EINVAL;
    if (addr + len < addr) return (uint64_t)(int64_t)-EINVAL;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;
    if (len != 0) {
        spinlock_lock(&pm->vma_lock);
        vma_region_t *r = VMM::VMA::FindRegion(pm, addr);
        spinlock_unlock(&pm->vma_lock);
        if (!r) return (uint64_t)(int64_t)-ENOMEM;
    }
    /* 无独立页回收/预取后端：DONTNEED/FREE/PAGEOUT 等建议在此落地为记账空槽。 */
    return 0;
}

/* ---- ioprio ---- */
static uint64_t do_ioprio_set(uint64_t which, uint64_t who, uint64_t prio)
{
    (void)who;
    if (which < kIoprioWhoProcess || which > kIoprioWhoPgrp)
        return (uint64_t)(int64_t)-EINVAL;
    uint64_t cls = (prio >> 13) & 7u;
    uint64_t data = prio & 0x1fffu;
    if (cls == 0u) {
        if (data != 0u) return (uint64_t)(int64_t)-EINVAL;
    } else if (cls <= 2u) {
        if (data > 7u) return (uint64_t)(int64_t)-EINVAL;
    } else {
        return (uint64_t)(int64_t)-EINVAL;
    }
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (p) p->ioprio = (uint32_t)prio;
    ssfl_unlock(fl);
    return p ? 0 : (uint64_t)(int64_t)-ENFILE;
}

static uint64_t do_ioprio_get(uint64_t which, uint64_t who)
{
    (void)who;
    if (which < kIoprioWhoProcess || which > kIoprioWhoPgrp)
        return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    uint32_t prio = p ? p->ioprio : ((2u << 13) | 4u);
    ssfl_unlock(fl);
    return prio;
}

} // namespace

/* 统一入口：由 Organizer 接入 eco=1 二维系统调用表。 */
extern "C" uint64_t ssfl_ext_io_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                          uint64_t a2, uint64_t a3, uint64_t a4,
                                          uint64_t a5)
{
    (void)a4; (void)a5;
    switch (nr) {
    case kNrMsync:
        return do_msync(a0, a1, a2);
    case kNrMadvise:
        return do_madvise(a0, a1, a2);
    case kNrFsync:
        return do_fsync(a0, KMOD_VFS_FSYNC_META);
    case kNrFdatasync:
        return do_fsync(a0, 0u);
    case kNrMlock:
        return do_mlock(a0, a1, 0u);
    case kNrMunlock:
        return do_munlock(a0, a1);
    case kNrMlockall:
        return do_mlockall(a0);
    case kNrMunlockall:
        return do_munlockall();
    case kNrSync:
        return do_sync();
    case kNrReadahead:
        return do_readahead(a0, a1, a2);
    case kNrIoprioSet:
        return do_ioprio_set(a0, a1, a2);
    case kNrIoprioGet:
        return do_ioprio_get(a0, a1);
    case kNrSyncFileRange:
        return do_sync_file_range(a0, a1, a2, a3);
    case kNrSyncfs:
        return do_syncfs(a0);
    case kNrFallocate:
        return ssfl_fallocate_common(a0, a1, a2, a3);
    case kNrMlock2:
        return do_mlock(a0, a1, a2);
    case kNrCopyFileRange:
        return ssfl_copy_file_range_common(a0, a1, a2, a3, a4, a5);
    default:
        return (uint64_t)(int64_t)-ENOSYS;
    }
}
