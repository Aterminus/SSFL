// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 扩展 IPC 分发：承载未能由既有 module 直接接管的系统调用编号。
 * 当前仅实现 449 futex_waitv；其余编号默认返回 ENOSYS。 */
#include "ssfl_internal.h"

namespace {

constexpr uint32_t kExtFutexWaitvMax = 128u;
constexpr uint32_t kFutexPrivateFlag = 128u;
constexpr int32_t kClockRealtime = 0;
constexpr int32_t kClockMonotonic = 1;

struct ext_futex_waitv {
    uint64_t val;
    uint64_t addr;
    uint64_t mask;
    uint32_t flags;
    uint32_t pad;
};

/* 存在未阻塞的待决信号时返回 true，等待循环据此退出并回 EINTR。 */
static bool ext_wait_pending(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return false;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    bool intr = p && (p->sig_pending & ~p->sig_blocked & ~kSigUnblockable) != 0;
    ssfl_unlock(fl);
    return intr;
}

static uint64_t ext_futex_waitv_impl(uint64_t waitv, uint64_t nr,
                                     uint64_t flags, uint64_t timeout,
                                     uint64_t clockid)
{
    if (nr < 1u || nr > kExtFutexWaitvMax) return (uint64_t)(int64_t)-EINVAL;
    if (flags & ~kFutexPrivateFlag) return (uint64_t)(int64_t)-EINVAL;
    if (clockid != (uint64_t)kClockRealtime && clockid != (uint64_t)kClockMonotonic)
        return (uint64_t)(int64_t)-EINVAL;

    uint64_t start = ssfl_now_ms();
    uint64_t timeout_ms = 0;
    bool has_timeout = false;
    if (timeout != 0) {
        ssfl_timespec ts;
        if (!ssfl_copy_from_user(&ts, timeout, sizeof(ts)))
            return (uint64_t)(int64_t)-EFAULT;
        if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000ll)
            return (uint64_t)(int64_t)-EINVAL;
        timeout_ms = (uint64_t)ts.tv_sec * 1000u +
                     (uint64_t)ts.tv_nsec / 1000000u;
        has_timeout = true;
        start = ssfl_now_ms();
    }

    ext_futex_waitv entries[kExtFutexWaitvMax];
    for (uint64_t i = 0; i < nr; i++) {
        if (!ssfl_copy_from_user(&entries[i], waitv + i * sizeof(ext_futex_waitv),
                                 sizeof(ext_futex_waitv)))
            return (uint64_t)(int64_t)-EFAULT;
        if (entries[i].addr == 0) return (uint64_t)(int64_t)-EFAULT;
    }

    /* 先做一轮即时比对：任一 Futex 字已与期望值不符即立即返回 0。 */
    for (uint64_t i = 0; i < nr; i++) {
        uint32_t cur = 0;
        if (!ssfl_copy_from_user(&cur, entries[i].addr, sizeof(cur)))
            return (uint64_t)(int64_t)-EFAULT;
        if (cur != (uint32_t)entries[i].val) return 0;
    }

    /* 与既有 futex 模型一致：轮询用户内存字；等待期受信号掩码与超时约束。 */
    for (;;) {
        Schedule::Yield();
        for (uint64_t i = 0; i < nr; i++) {
            uint32_t cur = 0;
            if (!ssfl_copy_from_user(&cur, entries[i].addr, sizeof(cur)))
                return (uint64_t)(int64_t)-EFAULT;
            if (cur != (uint32_t)entries[i].val) return 0;
        }
        if (has_timeout && ssfl_now_ms() - start >= timeout_ms)
            return (uint64_t)(int64_t)-ETIMEDOUT;
        if (ext_wait_pending()) return (uint64_t)(int64_t)-EINTR;
    }
}

} /* namespace */

extern "C" uint64_t ssfl_ext_ipc_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                          uint64_t a2, uint64_t a3, uint64_t a4,
                                          uint64_t a5)
{
    (void)a5;
    switch (nr) {
    case 449: /* futex_waitv */
        return ext_futex_waitv_impl(a0, a1, a2, a3, a4);
    default:
        return (uint64_t)(int64_t)-ENOSYS;
    }
}
