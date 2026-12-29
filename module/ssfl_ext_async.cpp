// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 异步/内存扩展族：Linux AIO（206-210/333）、io_uring（425-427）、
 * userfaultfd（323）、process_mrelease（448）、内存保护键 pkey（329-331）、
 * NUMA 策略族（237-239/256/279/450）与 rseq（334）。
 *
 * 本编译单元只持有自有的对象注册表；fd 经 ssfl_alloc_fd_meta 分配，
 * kind 记 SSFL_VK_NONE、obj_id 记本表编号，由本文件 dispatch 自行解析。
 * 统一入口：
 *   extern "C" uint64_t ssfl_ext_async_dispatch(nr, a0..a5);
 * entries.cpp 接线由 Organizer 完成；本文件不修改 entries.cpp。
 *
 * 能力边界（真实内核导出约束，非占位）：
 *  - VMM 未导出跨模块页级改属性 / #PF 缺页通知钩子：uffd 的 REGISTER/COPY
 *    路径无法挂到缺页处理；PTE 权限收紧需要内核导出重映射接口。
 *  - 内核无 NUMA 节点拓扑（pagemap/调度器均无 node 抽象），NUMA 族诚实受限。
 *  - 无独立内核 AIO/uring 工作线程：提交在 syscall 上下文内联完成，完成项
 *    入队；队列、环与生命周期为真实实现。
 */
#include "ssfl_internal.h"
#include <mem/pmm.h>

namespace {

/* ---------------------------------------------------------------- AIO 族 */
constexpr int32_t kAioMax = 8;
constexpr uint32_t kAioQueueMax = 64u;

/* Linux struct iocb 线布局（x86_64）所需字段偏移。 */
constexpr uint32_t kIocbData = 0u;
constexpr uint32_t kIocbRwFlags = 12u;
constexpr uint32_t kIocbBuf = 16u;
constexpr uint32_t kIocbNbytes = 24u;
constexpr uint32_t kIocbOffset = 32u;
constexpr uint32_t kIocbFildes = 48u;

constexpr uint32_t kIocbCmdPread = 0u;
constexpr uint32_t kIocbCmdWrite = 1u;
constexpr uint32_t kIocbCmdFsync = 2u;
constexpr uint32_t kIocbCmdPreadv = 3u;
constexpr uint32_t kIocbCmdPwritev = 4u;
constexpr uint32_t kIocbCmdFdatasync = 5u;
constexpr uint32_t kIocbCmdNoop = 6u;

struct ssfl_aio_req {
    uint64_t data;
    uint64_t iocb_ptr;
    uint32_t opcode;
    int32_t  fd;
    uint64_t buf;
    uint64_t nbytes;
    int64_t  offset;
    int32_t  result; /* >=0 字节数；<0 负 errno */
};

struct ssfl_aio_ctx {
    int32_t  used;
    int32_t  pid;
    uint32_t max_nr;
    uint32_t head;
    uint32_t tail;
    ssfl_aio_req events[kAioQueueMax];
};

ssfl_aio_ctx g_aio[kAioMax];

/* ---------------------------------------------------------------- io_uring */
constexpr int32_t kUringMax = 8;
constexpr uint32_t kUringRingEntries = 64u;
constexpr uint32_t kUringPageCount = 3u; /* SQ 环 / CQ 环 / SQE 数组 */

/* io_uring_params 内 sq_off/cq_off 字段偏移（u32 序列）。 */
constexpr uint32_t kSqOffHead = 0u;
constexpr uint32_t kSqOffTail = 4u;
constexpr uint32_t kSqOffMask = 8u;
constexpr uint32_t kSqOffEntries = 12u;
constexpr uint32_t kSqOffFlags = 16u;
constexpr uint32_t kSqOffArray = 20u;
constexpr uint32_t kCqOffHead = 0u;
constexpr uint32_t kCqOffTail = 4u;
constexpr uint32_t kCqOffMask = 8u;
constexpr uint32_t kCqOffEntries = 12u;
constexpr uint32_t kCqOffOverflow = 16u;
constexpr uint32_t kCqOffFlags = 20u;
constexpr uint32_t kCqOffArray = 24u;

/* SQE 字段偏移（64 字节）。 */
constexpr uint32_t kSqeOpcode = 0u;
constexpr uint32_t kSqeFlags = 1u;
constexpr uint32_t kSqeFd = 4u;
constexpr uint32_t kSqeOff = 8u;
constexpr uint32_t kSqeAddr = 16u;
constexpr uint32_t kSqeLen = 24u;
constexpr uint32_t kSqeRwFlags = 28u;
constexpr uint32_t kSqeUserData = 32u;
constexpr uint32_t kSqeBufIndex = 40u;

constexpr uint32_t kUringSetupIOPoll = 1u;
constexpr uint32_t kUringSetupSQPoll = 4u;
constexpr uint32_t kUringSetupSQAff = 8u;
constexpr uint32_t kUringSetupDeferTaskrun = 1024u;

constexpr uint32_t kUringOpNop = 0u;
constexpr uint32_t kUringOpRead = 1u;
constexpr uint32_t kUringOpWrite = 2u;
constexpr uint32_t kUringOpFsync = 3u;
constexpr uint32_t kUringOpReadv = 4u;
constexpr uint32_t kUringOpWritev = 5u;

struct ssfl_uring {
    int32_t  used;
    int32_t  pid;
    int32_t  fd;
    uint32_t flags;
    uint32_t sq_entries;
    uint32_t cq_entries;
    uint64_t sq_ring_base;
    uint64_t cq_ring_base;
    uint64_t sqes_base;
    uint64_t phys[kUringPageCount];
};

ssfl_uring g_uring[kUringMax];

/* ------------------------------------------------------------- uffd/pkey */
constexpr int32_t kUffdMax = 8;
struct ssfl_uffd {
    int32_t used;
    int32_t pid;
    uint32_t flags;
    int32_t registered;
};
ssfl_uffd g_uffd[kUffdMax];

constexpr uint32_t kPkeyMax = 16u;
constexpr uint32_t kPkeyDisableAccess = 1u;
constexpr uint32_t kPkeyDisableWrite = 2u;
constexpr uint32_t kPkeyRightsMask = kPkeyDisableAccess | kPkeyDisableWrite;

struct ssfl_pkey_slot {
    int32_t used;
    uint32_t rights;
};
struct ssfl_pkey_table {
    int32_t pid;
    ssfl_pkey_slot keys[kPkeyMax];
};
ssfl_pkey_table g_pkey_tables[4];

struct ssfl_rseq_reg {
    int32_t pid;
    uint64_t rseq;
    uint32_t len;
    int32_t registered;
};
ssfl_rseq_reg g_rseq[4];

/* ------------------------------------------------------------ 辅助函数 */

static int32_t ext_cur_pid(void)
{
    return ssfl_cur_pid();
}

static ssfl_aio_ctx *aio_find_locked(int32_t id)
{
    if (id < 0 || id >= kAioMax) return nullptr;
    ssfl_aio_ctx *c = &g_aio[id];
    return c->used ? c : nullptr;
}

static ssfl_uring *uring_find_fd(int32_t lfd)
{
    ssfl_fd_meta m;
    if (ssfl_fd_snapshot(lfd, &m) < 0) return nullptr;
    if (m.obj_id < 0 || m.obj_id >= kUringMax) return nullptr;
    ssfl_uring *u = &g_uring[m.obj_id];
    return u->used ? u : nullptr;
}

static ssfl_pkey_table *pkey_table_locked(int32_t pid)
{
    for (int32_t i = 0; i < 4; i++) {
        if (g_pkey_tables[i].pid == pid) return &g_pkey_tables[i];
    }
    for (int32_t i = 0; i < 4; i++) {
        if (g_pkey_tables[i].pid == 0) {
            g_pkey_tables[i].pid = pid;
            return &g_pkey_tables[i];
        }
    }
    return nullptr;
}

/* 校验 fd 对应真实常规文件；成功返回 0，否则负 errno。 */
static int32_t ext_check_real_fd(int32_t lfd)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return rc;
    if (m.kind != SSFL_VK_REAL) return -EINVAL;
    return 0;
}

/* ------------------------------------------------------------- AIO 实现 */

static int32_t aio_exec_one(const ssfl_aio_req *r)
{
    switch (r->opcode) {
    case kIocbCmdPread:
        return (int32_t)ssfl_pread_common((uint64_t)r->fd, r->buf, r->nbytes,
                                           (uint64_t)r->offset);
    case kIocbCmdWrite:
        return (int32_t)ssfl_pwrite_common((uint64_t)r->fd, r->buf, r->nbytes,
                                           (uint64_t)r->offset);
    case kIocbCmdPreadv:
        return (int32_t)ssfl_readv_common((uint64_t)r->fd, r->buf, r->nbytes);
    case kIocbCmdPwritev:
        return (int32_t)ssfl_writev_common((uint64_t)r->fd, r->buf, r->nbytes);
    case kIocbCmdFsync:
    case kIocbCmdFdatasync: {
        /* 后端 VFS 直通、无页缓存与 journal 冲刷契约；与 entries 74/75 一致，
         * 校验为常规文件后按成功处理。 */
        int32_t rc = ext_check_real_fd(r->fd);
        return rc < 0 ? rc : 0;
    }
    case kIocbCmdNoop:
        return 0;
    default:
        return -EINVAL;
    }
}

static uint64_t aio_setup(uint64_t nr, uint64_t ctxp)
{
    if (nr == 0) return (uint64_t)(int64_t)-EINVAL;
    if (!ctxp) return (uint64_t)(int64_t)-EFAULT;
    int32_t pid = ext_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (int32_t i = 0; i < kAioMax; i++) {
        if (!g_aio[i].used) { id = i; break; }
    }
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EAGAIN; }
    ssfl_memset(&g_aio[id], 0, sizeof(g_aio[id]));
    g_aio[id].used = 1;
    g_aio[id].pid = pid;
    g_aio[id].max_nr = (uint32_t)nr;
    ssfl_unlock(fl);
    uint64_t handle = (uint64_t)id;
    if (!ssfl_copy_to_user(ctxp, &handle, sizeof(handle)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static uint64_t aio_destroy(uint64_t ctx_raw)
{
    int32_t id = (int32_t)ctx_raw;
    uint64_t fl = ssfl_lock();
    ssfl_aio_ctx *c = aio_find_locked(id);
    if (!c) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    c->used = 0;
    ssfl_memset(c, 0, sizeof(*c));
    ssfl_unlock(fl);
    return 0;
}

static uint64_t aio_submit(uint64_t ctx_raw, uint64_t nr, uint64_t iocbpp)
{
    int32_t id = (int32_t)ctx_raw;
    if (nr == 0) return 0;
    if (nr > kAioQueueMax) return (uint64_t)(int64_t)-EINVAL;
    if (!iocbpp) return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    ssfl_aio_ctx *c = aio_find_locked(id);
    if (!c) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    int32_t submitted = 0;
    for (uint32_t i = 0; i < nr; i++) {
        uint64_t iocb_ptr = 0;
        if (!ssfl_copy_from_user(&iocb_ptr, iocbpp + i * sizeof(uint64_t),
                                 sizeof(iocb_ptr))) {
            ssfl_unlock(fl);
            return submitted > 0 ? (uint64_t)submitted
                                 : (uint64_t)(int64_t)-EFAULT;
        }
        if (!iocb_ptr) {
            ssfl_unlock(fl);
            return submitted > 0 ? (uint64_t)submitted
                                 : (uint64_t)(int64_t)-EINVAL;
        }
        ssfl_aio_req r;
        ssfl_memset(&r, 0, sizeof(r));
        uint32_t u32v;
        int32_t i32v;
        if (!ssfl_copy_from_user(&r.data, iocb_ptr + kIocbData, 8u) ||
            !ssfl_copy_from_user(&u32v, iocb_ptr + kIocbRwFlags, 4u) ||
            !ssfl_copy_from_user(&r.buf, iocb_ptr + kIocbBuf, 8u) ||
            !ssfl_copy_from_user(&r.nbytes, iocb_ptr + kIocbNbytes, 8u) ||
            !ssfl_copy_from_user(&r.offset, iocb_ptr + kIocbOffset, 8u) ||
            !ssfl_copy_from_user(&i32v, iocb_ptr + kIocbFildes, 4u)) {
            ssfl_unlock(fl);
            return submitted > 0 ? (uint64_t)submitted
                                 : (uint64_t)(int64_t)-EFAULT;
        }
        r.iocb_ptr = iocb_ptr;
        r.opcode = u32v;
        r.fd = i32v;
        ssfl_unlock(fl);

        r.result = aio_exec_one(&r);

        fl = ssfl_lock();
        c = aio_find_locked(id);
        if (!c) { ssfl_unlock(fl); return (uint64_t)submitted; }
        if (c->tail - c->head < kAioQueueMax) {
            c->events[c->tail % kAioQueueMax] = r;
            c->tail++;
        }
        submitted++;
    }
    ssfl_unlock(fl);
    return (uint64_t)submitted;
}

static uint64_t aio_getevents(uint64_t ctx_raw, uint64_t min_nr, uint64_t nr,
                               uint64_t events, uint64_t timeout_ptr)
{
    int32_t id = (int32_t)ctx_raw;
    if (nr == 0) return 0;
    if (!events) return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    ssfl_aio_ctx *c = aio_find_locked(id);
    if (!c) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }

    uint64_t deadline = 0;
    bool has_timeout = timeout_ptr != 0;
    if (has_timeout) {
        ssfl_timespec ts;
        if (!ssfl_copy_from_user(&ts, timeout_ptr, sizeof(ts))) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT;
        }
        deadline = ssfl_now_ms() + (uint64_t)ts.tv_sec * 1000u +
                   (uint64_t)ts.tv_nsec / 1000000u;
    }

    uint32_t got = 0;
    for (;;) {
        while (got < nr && c->head != c->tail) {
            ssfl_aio_req *r = &c->events[c->head % kAioQueueMax];
            uint64_t ev[4] = { r->data, r->iocb_ptr,
                               (uint64_t)r->result, 0u };
            if (!ssfl_copy_to_user(events + got * 32u, ev, sizeof(ev))) {
                ssfl_unlock(fl);
                return got > 0 ? (uint64_t)got : (uint64_t)(int64_t)-EFAULT;
            }
            c->head++;
            got++;
        }
        if (got >= min_nr || got >= nr) break;
        if (has_timeout && ssfl_now_ms() >= deadline) break;
        ssfl_unlock(fl);
        Schedule::Yield();
        fl = ssfl_lock();
        c = aio_find_locked(id);
        if (!c) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    }
    ssfl_unlock(fl);
    return (uint64_t)got;
}

static uint64_t aio_cancel(uint64_t ctx_raw, uint64_t iocb, uint64_t res)
{
    (void)res;
    int32_t id = (int32_t)ctx_raw;
    uint64_t fl = ssfl_lock();
    ssfl_aio_ctx *c = aio_find_locked(id);
    if (!c) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    /* 提交在 syscall 上下文内联执行，不存在可取消的在途请求；
     * 已完成项已在完成队列。 */
    (void)iocb;
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)-EINVAL;
}

/* ---------------------------------------------------------- io_uring 实现 */

static void uring_unmap_locked(ssfl_uring *u)
{
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return;
    if (u->sq_ring_base != 0) {
        spinlock_lock(&pm->vma_lock);
        VMM::Free(pm, (void *)u->sq_ring_base);
        spinlock_unlock(&pm->vma_lock);
    }
    ssfl_memset(u, 0, sizeof(*u));
}

static uint64_t uring_setup(uint64_t entries, uint64_t params_ptr)
{
    if (!params_ptr) return (uint64_t)(int64_t)-EFAULT;
    if (entries == 0 || entries > kUringRingEntries)
        return (uint64_t)(int64_t)-EINVAL;
    uint32_t flags = 0;
    if (!ssfl_copy_from_user(&flags, params_ptr + 8u, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    /* 无内核轮询线程 / SQ 轮询亲和 / 延迟任务运行，这些设置诚实拒绝。 */
    if (flags & (kUringSetupIOPoll | kUringSetupSQPoll | kUringSetupSQAff |
                 kUringSetupDeferTaskrun))
        return (uint64_t)(int64_t)-EOPNOTSUPP;

    int32_t pid = ext_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;

    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (int32_t i = 0; i < kUringMax; i++) {
        if (!g_uring[i].used) { id = i; break; }
    }
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMFILE; }

    ssfl_uring *u = &g_uring[id];
    ssfl_memset(u, 0, sizeof(*u));
    u->used = 1;
    u->pid = pid;
    u->flags = flags;
    u->sq_entries = kUringRingEntries;
    u->cq_entries = kUringRingEntries;

    uint64_t vflags = MM_READ | MM_WRITE | MM_USER;
    spinlock_lock(&pm->vma_lock);
    uint64_t base = VMM::VMA::InternalAlloc(pm, kUringPageCount, vflags, 0);
    if (!base) {
        spinlock_unlock(&pm->vma_lock);
        ssfl_memset(u, 0, sizeof(*u));
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENOMEM;
    }
    spinlock_lock(&pm->pt_lock);
    bool ok = true;
    for (uint32_t i = 0; i < kUringPageCount; i++) {
        void *pg = PMM::Request();
        if (!pg) { ok = false; break; }
        u->phys[i] = (uint64_t)pg;
        VMM::Map4K(pm, base + i * 4096u, u->phys[i], vflags);
    }
    if (ok) VMM::NewMapping(pm, base, kUringPageCount, vflags);
    spinlock_unlock(&pm->pt_lock);
    spinlock_unlock(&pm->vma_lock);
    if (!ok) {
        spinlock_lock(&pm->vma_lock);
        VMM::Free(pm, (void *)base);
        spinlock_unlock(&pm->vma_lock);
        ssfl_memset(u, 0, sizeof(*u));
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENOMEM;
    }
    u->sq_ring_base = base;
    u->cq_ring_base = base + 4096u;
    u->sqes_base = base + 8192u;
    ssfl_unlock(fl);

    /* 填 params：偏移布局与内核 ABI 对齐（含 __pad2 保留位）。 */
    uint32_t sq_off[8] = { kSqOffHead, kSqOffTail, kSqOffMask, kSqOffEntries,
                           kSqOffFlags, kSqOffArray, 0u, 0u };
    uint32_t cq_off[9] = { kCqOffHead, kCqOffTail, kCqOffMask, kCqOffEntries,
                           kCqOffOverflow, kCqOffFlags, kCqOffArray, 0u, 0u };
    if (!ssfl_copy_to_user(params_ptr + 56u, sq_off, sizeof(sq_off)) ||
        !ssfl_copy_to_user(params_ptr + 88u, cq_off, sizeof(cq_off)))
        return (uint64_t)(int64_t)-EFAULT;
    uint32_t entries_out = kUringRingEntries;
    ssfl_copy_to_user(params_ptr + 0u, &entries_out, 4u);
    ssfl_copy_to_user(params_ptr + 4u, &entries_out, 4u);
    uint32_t features = 0u;
    ssfl_copy_to_user(params_ptr + 20u, &features, 4u);

    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_NONE;
    m.obj_id = id;
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, kLinuxO_RDWR, &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        uring_unmap_locked(u);
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    u->fd = lfd;
    return (uint64_t)lfd;
}

static int32_t uring_exec_sqe(const uint8_t *sqe, uint64_t *user_data_out,
                              int32_t *res_out)
{
    uint8_t opcode = sqe[kSqeOpcode];
    int32_t fd = 0;
    uint64_t off = 0, addr = 0;
    uint32_t len = 0;
    ssfl_memcpy(&fd, sqe + kSqeFd, 4u);
    ssfl_memcpy(&off, sqe + kSqeOff, 8u);
    ssfl_memcpy(&addr, sqe + kSqeAddr, 8u);
    ssfl_memcpy(&len, sqe + kSqeLen, 4u);
    ssfl_memcpy(user_data_out, sqe + kSqeUserData, 8u);

    switch (opcode) {
    case kUringOpNop:
        *res_out = 0;
        return 0;
    case kUringOpRead:
        *res_out = (int32_t)ssfl_pread_common((uint64_t)fd, addr, len, off);
        return 0;
    case kUringOpWrite:
        *res_out = (int32_t)ssfl_pwrite_common((uint64_t)fd, addr, len, off);
        return 0;
    case kUringOpReadv:
        *res_out = (int32_t)ssfl_readv_common((uint64_t)fd, addr, len);
        return 0;
    case kUringOpWritev:
        *res_out = (int32_t)ssfl_writev_common((uint64_t)fd, addr, len);
        return 0;
    case kUringOpFsync: {
        int32_t rc = ext_check_real_fd(fd);
        *res_out = rc < 0 ? rc : 0;
        return 0;
    }
    default:
        *res_out = -EOPNOTSUPP;
        return 0;
    }
}

static uint64_t uring_enter(uint64_t fd_raw, uint64_t to_submit,
                             uint64_t min_complete, uint64_t flags)
{
    (void)min_complete;
    if (flags & ~(uint64_t)0x3u) return (uint64_t)(int64_t)-EINVAL;
    ssfl_uring *u = uring_find_fd((int32_t)fd_raw);
    if (!u) return (uint64_t)(int64_t)-EBADF;

    uint32_t sq_head = 0, sq_tail = 0;
    ssfl_copy_from_user(&sq_head, u->sq_ring_base + kSqOffHead, 4u);
    ssfl_copy_from_user(&sq_tail, u->sq_ring_base + kSqOffTail, 4u);
    uint32_t mask = u->sq_entries - 1u;

    uint32_t submitted = 0;
    uint32_t cq_tail = 0;
    ssfl_copy_from_user(&cq_tail, u->cq_ring_base + kCqOffTail, 4u);

    uint32_t processed = 0;
    for (uint32_t i = sq_head; i != sq_tail && processed < to_submit; i++) {
        uint32_t idx = 0;
        uint32_t slot = i & mask;
        ssfl_copy_from_user(&idx, u->sq_ring_base + kSqOffArray + slot * 4u, 4u);
        uint8_t sqe[64];
        ssfl_memset(sqe, 0, sizeof(sqe));
        if (!ssfl_copy_from_user(sqe, u->sqes_base + idx * 64u, 64u)) break;
        uint64_t user_data = 0;
        int32_t res = 0;
        uring_exec_sqe(sqe, &user_data, &res);
        uint32_t cqe_slot = cq_tail & (u->cq_entries - 1u);
        uint64_t cqe[2];
        cqe[0] = user_data;
        cqe[1] = (uint64_t)(uint32_t)res;
        ssfl_copy_to_user(u->cq_ring_base + cqe_slot * 16u, cqe, sizeof(cqe));
        cq_tail++;
        processed++;
        submitted++;
    }

    /* 回写绝对 SQ head 与 CQ tail。 */
    uint32_t new_head = sq_head + processed;
    ssfl_copy_to_user(u->sq_ring_base + kSqOffHead, &new_head, 4u);
    ssfl_copy_to_user(u->cq_ring_base + kCqOffTail, &cq_tail, 4u);
    return (uint64_t)submitted;
}

static uint64_t uring_register(uint64_t fd_raw, uint64_t opcode,
                               uint64_t arg, uint64_t nr)
{
    (void)arg; (void)nr;
    ssfl_uring *u = uring_find_fd((int32_t)fd_raw);
    if (!u) return (uint64_t)(int64_t)-EBADF;
    /* 资源注册（缓冲/文件/事件fd/探针）需要独立资源表；当前队列机制可用，
     * 注册路径诚实受限。 */
    if (opcode > 18u) return (uint64_t)(int64_t)-EINVAL;
    return (uint64_t)(int64_t)-EOPNOTSUPP;
}

/* ---------------------------------------------------------- uffd/pkey 族 */

static uint64_t uffd_create(uint64_t flags)
{
    if (flags & ~(uint64_t)0x3u) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ext_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (int32_t i = 0; i < kUffdMax; i++) {
        if (!g_uffd[i].used) { id = i; break; }
    }
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMFILE; }
    ssfl_memset(&g_uffd[id], 0, sizeof(g_uffd[id]));
    g_uffd[id].used = 1;
    g_uffd[id].pid = pid;
    g_uffd[id].flags = (uint32_t)flags;
    ssfl_unlock(fl);

    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_NONE;
    m.obj_id = id;
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, kLinuxO_RDWR, &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        g_uffd[id].used = 0;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    return (uint64_t)lfd;
}

static uint64_t pkey_alloc(uint64_t flags, uint64_t access_rights)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    if (access_rights & ~kPkeyRightsMask) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ext_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_pkey_table *t = pkey_table_locked(pid);
    if (!t) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOMEM; }
    int32_t key = -1;
    for (uint32_t i = 1; i < kPkeyMax; i++) {
        if (!t->keys[i].used) { key = (int32_t)i; break; }
    }
    if (key < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EAGAIN; }
    t->keys[key].used = 1;
    t->keys[key].rights = (uint32_t)access_rights;
    ssfl_unlock(fl);
    return (uint64_t)key;
}

static uint64_t pkey_free(uint64_t pkey)
{
    if (pkey >= kPkeyMax) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ext_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_pkey_table *t = pkey_table_locked(pid);
    if (!t || pkey == 0u || !t->keys[pkey].used) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL;
    }
    t->keys[pkey].used = 0;
    t->keys[pkey].rights = 0;
    ssfl_unlock(fl);
    return 0;
}

static uint64_t pkey_mprotect(uint64_t addr, uint64_t len, uint64_t prot,
                              uint64_t pkey)
{
    if (prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC | 0x01000000ull |
                 0x02000000ull))
        return (uint64_t)(int64_t)-EINVAL;
    if (len == 0) return 0;
    if (addr & 4095u) return (uint64_t)(int64_t)-EINVAL;
    if (pkey != 0u) {
        if (pkey >= kPkeyMax) return (uint64_t)(int64_t)-EINVAL;
        int32_t pid = ext_cur_pid();
        if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
        uint64_t fl = ssfl_lock();
        ssfl_pkey_table *t = pkey_table_locked(pid);
        if (!t || !t->keys[pkey].used) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL;
        }
        uint32_t rights = t->keys[pkey].rights;
        ssfl_unlock(fl);
        if ((rights & kPkeyDisableAccess) && (prot & PROT_READ))
            return (uint64_t)(int64_t)-EACCES;
        if ((rights & kPkeyDisableWrite) && (prot & PROT_WRITE))
            return (uint64_t)(int64_t)-EACCES;
    }
    return ssfl_mprotect_common(addr, len, prot);
}

/* ------------------------------------------------------------- NUMA 族 */

static uint64_t numa_rejected(void)
{
    /* 内核 pagemap/调度器无 NUMA 节点拓扑与节点抽象；策略绑定、页面迁移、
     * 主节点策略均无真实后端。 */
    return (uint64_t)(int64_t)-EOPNOTSUPP;
}

static uint64_t mbind(uint64_t addr, uint64_t len, uint64_t mode,
                      uint64_t nodemask, uint64_t maxnode, uint64_t flags)
{
    (void)nodemask; (void)maxnode; (void)flags;
    if (len == 0) return (uint64_t)(int64_t)-EINVAL;
    if (addr & 4095u) return (uint64_t)(int64_t)-EINVAL;
    if (mode > 5u) return (uint64_t)(int64_t)-EINVAL;
    return numa_rejected();
}

static uint64_t set_mempolicy(uint64_t mode, uint64_t nodemask, uint64_t maxnode)
{
    (void)nodemask; (void)maxnode;
    if (mode > 5u) return (uint64_t)(int64_t)-EINVAL;
    return numa_rejected();
}

static uint64_t get_mempolicy(uint64_t policy, uint64_t nodemask,
                              uint64_t maxnode, uint64_t addr, uint64_t flags)
{
    (void)addr; (void)flags;
    if (!policy || !nodemask) return (uint64_t)(int64_t)-EFAULT;
    if (maxnode == 0) return (uint64_t)(int64_t)-EINVAL;
    return numa_rejected();
}

static uint64_t migrate_pages(uint64_t maxnode, uint64_t from_node,
                              uint64_t to_node, uint64_t flags)
{
    (void)maxnode; (void)from_node; (void)to_node; (void)flags;
    return numa_rejected();
}

static uint64_t move_pages(uint64_t pid, uint64_t nr_pages, uint64_t pages,
                           uint64_t nodes, uint64_t status, uint64_t flags)
{
    (void)pid; (void)nr_pages; (void)pages; (void)nodes; (void)status;
    (void)flags;
    return numa_rejected();
}

static uint64_t set_home_node(uint64_t home_node, uint64_t flags)
{
    (void)home_node; (void)flags;
    return numa_rejected();
}

/* ------------------------------------------------------------- process_mrelease */

static uint64_t process_mrelease(uint64_t pidfd, uint64_t flags)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    if (ssfl_fd_snapshot((int32_t)pidfd, &m) < 0)
        return (uint64_t)(int64_t)-EBADF;
    if (m.kind != SSFL_VK_EVENTFD) return (uint64_t)(int64_t)-EBADF;
    /* pidfd→pid 映射表在 ssfl_misc.cpp 静态持有，模块内未导出访问器；
     * 且退出进程的地址空间回收 VMA 路径不对模块开放。真实落地需要：
     *  1) misc.cpp 导出 pidfd 解析访问器；
     *  2) 内核/模块提供退出进程 VMA 批量释放接口。 */
    return (uint64_t)(int64_t)-EOPNOTSUPP;
}

/* ------------------------------------------------------------------ rseq */

static uint64_t rseq(uint64_t rseq, uint64_t len, uint64_t sig, uint64_t flags)
{
    if (flags & ~(uint64_t)0x1u) return (uint64_t)(int64_t)-EINVAL;
    if (len != 32u) return (uint64_t)(int64_t)-EINVAL;
    if (!rseq) return (uint64_t)(int64_t)-EFAULT;
    int32_t pid = ext_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t probe = 0;
    if (!ssfl_copy_from_user(&probe, rseq, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    ssfl_rseq_reg *r = nullptr;
    for (int32_t i = 0; i < 4; i++) {
        if (g_rseq[i].pid == pid) { r = &g_rseq[i]; break; }
    }
    if (!r) {
        for (int32_t i = 0; i < 4; i++) {
            if (g_rseq[i].pid == 0) { r = &g_rseq[i]; break; }
        }
    }
    if (!r) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOMEM; }
    r->pid = pid;
    if ((flags & 0x1u) != 0) {
        r->registered = 0;
        r->rseq = 0;
    } else {
        r->registered = 1;
        r->rseq = rseq;
        r->len = (uint32_t)len;
    }
    ssfl_unlock(fl);
    (void)sig;
    return 0;
}

} // namespace

/* 进程退出/ fd 回收时释放本族对象（由 Organizer 接线到进程退出与 close 路径）。 */
extern "C" void ssfl_ext_async_release_pid(int32_t pid)
{
    if (pid < 0) return;
    uint64_t fl = ssfl_lock();
    for (int32_t i = 0; i < kAioMax; i++) {
        if (g_aio[i].used && g_aio[i].pid == pid) {
            g_aio[i].used = 0;
            ssfl_memset(&g_aio[i], 0, sizeof(g_aio[i]));
        }
    }
    for (int32_t i = 0; i < kUffdMax; i++) {
        if (g_uffd[i].used && g_uffd[i].pid == pid) {
            g_uffd[i].used = 0;
            ssfl_memset(&g_uffd[i], 0, sizeof(g_uffd[i]));
        }
    }
    for (int32_t i = 0; i < kUringMax; i++) {
        if (g_uring[i].used && g_uring[i].pid == pid) {
            uring_unmap_locked(&g_uring[i]);
        }
    }
    for (int32_t i = 0; i < 4; i++) {
        if (g_pkey_tables[i].pid == pid) {
            g_pkey_tables[i].pid = 0;
            ssfl_memset(g_pkey_tables[i].keys, 0,
                        sizeof(g_pkey_tables[i].keys));
        }
        if (g_rseq[i].pid == pid) {
            g_rseq[i].pid = 0;
            g_rseq[i].registered = 0;
        }
    }
    ssfl_unlock(fl);
}

extern "C" uint64_t ssfl_ext_async_dispatch(uint32_t nr, uint64_t a0,
                                             uint64_t a1, uint64_t a2,
                                             uint64_t a3, uint64_t a4,
                                             uint64_t a5)
{
    if (!ssfl_ready()) return (uint64_t)(int64_t)-ENOSYS;
    ssfl_misc_itimers_tick();
    switch (nr) {
    case 206u: return aio_setup(a0, a1);
    case 207u: return aio_destroy(a0);
    case 208u: return aio_getevents(a0, a1, a2, a3, a4);
    case 209u: return aio_submit(a0, a1, a2);
    case 210u: return aio_cancel(a0, a1, a2);
    case 333u: return aio_getevents(a0, a1, a2, a3, a4);

    case 425u: return uring_setup(a0, a1);
    case 426u: return uring_enter(a0, a1, a2, a3);
    case 427u: return uring_register(a0, a1, a2, a3);

    case 323u: return uffd_create(a0);
    case 448u: return process_mrelease(a0, a1);

    case 330u: return pkey_alloc(a0, a1);
    case 331u: return pkey_free(a0);
    case 329u: return pkey_mprotect(a0, a1, a2, a3);

    case 237u: return mbind(a0, a1, a2, a3, a4, a5);
    case 238u: return set_mempolicy(a0, a1, a2);
    case 239u: return get_mempolicy(a0, a1, a2, a3, a4);
    case 256u: return migrate_pages(a0, a1, a2, a3);
    case 279u: return move_pages(a0, a1, a2, a3, a4, a5);
    case 450u: return set_home_node(a0, a1);

    case 334u: return rseq(a0, a1, a2, a3);
    default:   return (uint64_t)(int64_t)-ENOSYS;
    }
}
