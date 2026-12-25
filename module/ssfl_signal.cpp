// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 信号子系统：处置表、阻塞集、待决信号、用户态信号栈帧与 signalfd。
 * 信号在每次 eco=1 系统调用返回前投递：默认动作直接退出，自定义处置把
 * 现场压到用户栈并跳到处理函数，处理函数经 restorer 发 rt_sigreturn 还原。 */
#include "ssfl_internal.h"
#include <mem/pmm.h>

namespace {

constexpr uint64_t kSigFrameMagic = 0x5353464c53494721ull;
constexpr int32_t kMaxSigfd = 8;

struct ssfl_sigframe {
    uint64_t magic;
    uint64_t old_blocked;
    uint64_t info[16];
    syscall_frame_t frame;
};

struct ssfl_signalfd_obj {
    int32_t used;
    int32_t refs;
    uint64_t mask;
};

ssfl_signalfd_obj g_sigfds[kMaxSigfd];

bool sig_default_ignored(int32_t sig)
{
    switch (sig) {
    case 17: /* SIGCHLD */
    case 18: /* SIGCONT */
    case 20: /* SIGTSTP */
    case 21: /* SIGTTIN */
    case 22: /* SIGTTOU */
    case 23: /* SIGURG */
    case 28: /* SIGWINCH */
        return true;
    default:
        return false;
    }
}

void sig_fill_kill_info(uint64_t *info, int32_t sig, int32_t code, uint64_t addr)
{
    ssfl_memset(info, 0, 128u);
    ssfl_wr32((uint8_t *)info + 0, (uint32_t)sig);
    ssfl_wr32((uint8_t *)info + 4, 0u);
    ssfl_wr32((uint8_t *)info + 8, (uint32_t)code);
    ssfl_wr32((uint8_t *)info + 16, (uint32_t)ssfl_cur_pid());
    ssfl_wr32((uint8_t *)info + 20, 0u);
    ssfl_wr64((uint8_t *)info + 24, addr);
}

uint64_t sig_alloc_tramp()
{
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return 0;
    uint64_t page = (uint64_t)VMM::Alloc(pm, 1, true);
    if (!page) return 0;
    spinlock_lock(&pm->vma_lock);
    if (!VMM::VMA::FindRegion(pm, page))
        VMM::VMA::AddRegion(pm, page, 1, MM_READ | MM_WRITE | MM_USER);
    spinlock_unlock(&pm->vma_lock);
    uint8_t code[16];
    ssfl_memset(code, 0x90, sizeof(code));
    code[0] = 0x48; code[1] = 0xc7; code[2] = 0xc0;
    code[3] = 0x0f; code[4] = 0x00; code[5] = 0x00; code[6] = 0x00;
    code[7] = 0x0f; code[8] = 0x05;
    if (!ssfl_copy_to_user(page, code, sizeof(code))) {
        VMM::Free(pm, (void *)page);
        return 0;
    }
    return page;
}

bool sig_state_has_pending(ssfl_proc_state *p, uint64_t mask)
{
    return p && (p->sig_pending & mask & ~p->sig_blocked & ~kSigUnblockable) != 0;
}

int32_t sig_pick(ssfl_proc_state *p)
{
    for (int32_t sig = 1; sig <= (int32_t)kSigMax; sig++) {
        uint64_t bit = 1ull << (uint32_t)(sig - 1);
        if ((p->sig_pending & bit) && !(p->sig_blocked & bit)) return sig;
    }
    return 0;
}

void sig_queue_locked(ssfl_proc_state *p, int32_t sig, const uint64_t *info,
                      int32_t code, uint64_t addr)
{
    uint64_t bit = 1ull << (uint32_t)(sig - 1);
    p->sig_pending |= bit;
    if (info) {
        ssfl_memcpy(p->sig_info[sig], info, 128u);
    } else {
        sig_fill_kill_info(p->sig_info[sig], sig, code, addr);
    }
}

} // namespace

uint64_t ssfl_signal_post(uint64_t ret, void *frame_raw)
{
    if (!g_ready || !frame_raw) return ret;
    int32_t me = ssfl_cur_pid();
    if (me < 0) return ret;
    syscall_frame_t *frame = (syscall_frame_t *)frame_raw;

    for (int32_t round = 0; round < (int32_t)kSigMax; round++) {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(me, false);
        if (!p) { ssfl_unlock(fl); return ret; }
        int32_t sig = sig_pick(p);
        if (!sig) { ssfl_unlock(fl); return ret; }
        uint64_t bit = 1ull << (uint32_t)(sig - 1);
        ssfl_sigaction_k act = p->sig_act[sig];
        uint64_t info[16];
        ssfl_memcpy(info, p->sig_info[sig], 128u);
        if (sig == 9 || sig == 19) act.handler = 0;
        if (act.handler == 1 || (act.handler == 0 && sig_default_ignored(sig))) {
            p->sig_pending &= ~bit;
            ssfl_unlock(fl);
            continue;
        }
        if (act.handler == 0) {
            p->sig_pending &= ~bit;
            ssfl_unlock(fl);
            Schedule::Exit((int32_t)(128 + sig));
            return 0;
        }
        uint64_t old_blocked = p->sig_blocked;
        uint64_t handler = act.handler;
        uint64_t flags = act.flags;
        uint64_t restorer = act.restorer;
        uint64_t action_mask = act.mask;
        uint64_t tramp = p->sig_tramp;
        ssfl_unlock(fl);

        if (restorer == 0) {
            if (tramp == 0) {
                uint64_t nt = sig_alloc_tramp();
                if (nt == 0) {
                    fl = ssfl_lock();
                    p = ssfl_proc_find_locked(me, false);
                    if (p) p->sig_pending &= ~bit;
                    ssfl_unlock(fl);
                    continue;
                }
                fl = ssfl_lock();
                p = ssfl_proc_find_locked(me, false);
                if (p) {
                    if (p->sig_tramp == 0) p->sig_tramp = nt;
                    tramp = p->sig_tramp;
                }
                ssfl_unlock(fl);
                if (tramp == 0) tramp = nt;
            }
            restorer = tramp;
        }

        /* 用户栈：base+8 放 restorer 返回地址，base+16 起是 sigframe，
         * 再向上是 siginfo。处理函数入口 rsp=base+8（%16==8），返回时
         * ret 弹出 restorer 后 rsp=base+16，正好指向 rt_sigreturn 读取的
         * sigframe。 */
        uint64_t old_rsp = frame->rsp;
        uint64_t base = (old_rsp - 1024u) & ~15ull;
        uint64_t retslot = base + 8u;
        uint64_t sf_addr = base + 16u;
        uint64_t info_addr = (sf_addr + sizeof(ssfl_sigframe) + 15u) & ~15ull;
        if (base < 0x10000u || info_addr + 128u >= old_rsp) {
            fl = ssfl_lock();
            p = ssfl_proc_find_locked(me, false);
            if (p) p->sig_pending &= ~bit;
            ssfl_unlock(fl);
            continue;
        }
        ssfl_sigframe sf;
        ssfl_memset(&sf, 0, sizeof(sf));
        sf.magic = kSigFrameMagic;
        sf.old_blocked = old_blocked;
        ssfl_memcpy(sf.info, info, 128u);
        sf.frame = *frame;
        sf.frame.rax = ret;
        if (!ssfl_copy_to_user(retslot, &restorer, sizeof(restorer)) ||
            !ssfl_copy_to_user(info_addr, info, 128u) ||
            !ssfl_copy_to_user(sf_addr, &sf, sizeof(sf))) {
            fl = ssfl_lock();
            p = ssfl_proc_find_locked(me, false);
            if (p) p->sig_pending &= ~bit;
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EFAULT;
        }
        fl = ssfl_lock();
        p = ssfl_proc_find_locked(me, false);
        if (p) {
            p->sig_pending &= ~bit;
            p->sig_blocked |= bit | action_mask | kSigUnblockable;
        }
        ssfl_unlock(fl);
        (void)flags;
        frame->rip = handler;
        frame->rsp = retslot;
        frame->rdi = (uint64_t)sig;
        frame->rsi = info_addr;
        frame->rdx = 0;
        frame->rax = 0;
        return 0;
    }
    return ret;
}

int32_t ssfl_signal_send_pid(int32_t pid, int32_t sig, int32_t code, uint64_t uaddr)
{
    if (sig < 0 || sig > (int32_t)kSigMax) return -EINVAL;
    if (sig == 0 && pid == 0) return 0;
    int32_t me = ssfl_cur_pid();
    if (me < 0) return -ESRCH;
    uint64_t fl = ssfl_lock();
    bool found = false;
    int32_t rc = 0;
    auto deliver = [&](ssfl_proc_state *p) {
        found = true;
        if (sig == 0) return;
        if (p->pid == me) {
            uint64_t info[16];
            sig_fill_kill_info(info, sig, code ? code : 0, uaddr);
            sig_queue_locked(p, sig, info, 0, 0);
            return;
        }
        /* 跨进程：只把待决位置起来；若目标是默认终止动作，则直接删进程。 */
        uint64_t bit = 1ull << (uint32_t)(sig - 1);
        p->sig_pending |= bit;
        sig_fill_kill_info(p->sig_info[sig], sig, code ? code : 0, uaddr);
        ssfl_sigaction_k act = p->sig_act[sig];
        if (act.handler == 0 && !sig_default_ignored(sig)) {
            p->sig_pending &= ~bit;
            /* 跨进程默认终止交给调度器退出进程。 */
            int32_t tpid = p->pid;
            ssfl_unlock(fl);
            proc_t *pr = nullptr;
            spinlock_lock(&PID2PROC_TREE_LOCK);
            pr = (proc_t *)art_search(pid2proc_tree, (const unsigned char *)&tpid,
                                      sizeof(tpid));
            if (pr) {
                proc_get(pr);
                Schedule::DeleteProc(pr);
                proc_put(pr);
            }
            spinlock_unlock(&PID2PROC_TREE_LOCK);
            fl = ssfl_lock();
            found = true;
        }
    };
    if (pid > 0) {
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, pid == me);
        if (p) deliver(p);
        else rc = -ESRCH;
    } else {
        int32_t pgid = (pid == 0) ? 0 : -pid;
        int32_t self_pgid = 0;
        ssfl_proc_state *self = ssfl_proc_find_locked(me, pid == 0);
        if (self) self_pgid = self->pgid ? self->pgid : me;
        int32_t want = pgid == 0 ? self_pgid : pgid;
        if (pid == -1) want = -1; /* 所有可见进程 */
        for (int32_t i = 0; i < kMaxProc; i++) {
            ssfl_proc_state *p = &g_procs[i];
            if (!p->used) continue;
            if (want == -1 || (p->pgid ? p->pgid : p->pid) == want ||
                (pid == 0 && p->pid == me)) {
                deliver(p);
            }
        }
        if (!found) rc = -ESRCH;
    }
    ssfl_unlock(fl);
    return rc;
}

int32_t ssfl_signal_queue_info(int32_t pid, int32_t sig, const uint8_t *info)
{
    if (sig < 1 || sig > (int32_t)kSigMax) return -EINVAL;
    int32_t me = ssfl_cur_pid();
    if (me < 0) return -ESRCH;
    if (pid <= 0) return -EINVAL;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, pid == me);
    if (!p) { ssfl_unlock(fl); return -ESRCH; }
    uint64_t raw[16];
    ssfl_memcpy(raw, info, 128u);
    sig_queue_locked(p, sig, raw, 0, 0);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_rt_sigaction_common(uint64_t sig, uint64_t act, uint64_t oldact,
                                  uint64_t sigsetsize)
{
    if (sigsetsize != 8u) return (uint64_t)(int64_t)-EINVAL;
    if (sig < 1u || sig > kSigMax) return (uint64_t)(int64_t)-EINVAL;
    if (sig == 9u || sig == 19u) {
        if (act != 0) return (uint64_t)(int64_t)-EINVAL;
    }
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    ssfl_sigaction_k na;
    if (act) {
        if (!ssfl_copy_from_user(&na, act, sizeof(na)))
            return (uint64_t)(int64_t)-EFAULT;
        if ((na.flags & 0x40000000u) != 0) /* SA_RESTORER */
            ; /* restorer 字段有效 */
        else
            na.restorer = 0;
    }
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(me, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOMEM; }
    if (oldact) {
        ssfl_sigaction_k oa = p->sig_act[sig];
        if (!ssfl_copy_to_user(oldact, &oa, sizeof(oa))) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EFAULT;
        }
    }
    if (act) p->sig_act[sig] = na;
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_rt_sigprocmask_common(uint64_t how, uint64_t set, uint64_t oldset,
                                    uint64_t sigsetsize)
{
    if (sigsetsize != 8u) return (uint64_t)(int64_t)-EINVAL;
    if (how > 2u) return (uint64_t)(int64_t)-EINVAL;
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t nset = 0;
    if (set && !ssfl_copy_from_user(&nset, set, sizeof(nset)))
        return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(me, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOMEM; }
    uint64_t old = p->sig_blocked;
    if (oldset && !ssfl_copy_to_user(oldset, &old, sizeof(old))) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EFAULT;
    }
    if (set) {
        nset &= ~kSigUnblockable;
        if (how == 0u) p->sig_blocked |= nset;
        else if (how == 1u) p->sig_blocked &= ~nset;
        else p->sig_blocked = nset;
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_rt_sigreturn_common(void *frame_raw)
{
    if (!frame_raw) return (uint64_t)(int64_t)-EFAULT;
    syscall_frame_t *frame = (syscall_frame_t *)frame_raw;
    ssfl_sigframe sf;
    if (!ssfl_copy_from_user(&sf, frame->rsp, sizeof(sf)) ||
        sf.magic != kSigFrameMagic)
        return (uint64_t)(int64_t)-EFAULT;
    int32_t me = ssfl_cur_pid();
    if (me >= 0) {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(me, false);
        if (p) p->sig_blocked = sf.old_blocked & ~kSigUnblockable;
        ssfl_unlock(fl);
    }
    uint64_t ret = sf.frame.rax;
    uint64_t kstack = frame->kernel_stack;
    *frame = sf.frame;
    frame->kernel_stack = kstack;
    return ret;
}

uint64_t ssfl_rt_sigpending_common(uint64_t set, uint64_t sigsetsize)
{
    if (sigsetsize != 8u) return (uint64_t)(int64_t)-EINVAL;
    if (!set) return (uint64_t)(int64_t)-EFAULT;
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(me, false);
    uint64_t pend = p ? (p->sig_pending & p->sig_blocked) : 0;
    ssfl_unlock(fl);
    if (!ssfl_copy_to_user(set, &pend, sizeof(pend)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_rt_sigtimedwait_common(uint64_t set, uint64_t info,
                                     uint64_t timeout, uint64_t sigsetsize)
{
    if (sigsetsize != 8u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t mask = 0;
    if (!ssfl_copy_from_user(&mask, set, sizeof(mask)))
        return (uint64_t)(int64_t)-EFAULT;
    int64_t sec = 0, nsec = 0;
    bool has_timeout = timeout != 0;
    if (has_timeout) {
        ssfl_timespec ts;
        if (!ssfl_copy_from_user(&ts, timeout, sizeof(ts)))
            return (uint64_t)(int64_t)-EFAULT;
        if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000ll)
            return (uint64_t)(int64_t)-EINVAL;
        sec = ts.tv_sec;
        nsec = ts.tv_nsec;
    }
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t start = ssfl_now_ms();
    uint64_t timeout_ms = (uint64_t)sec * 1000u + (uint64_t)nsec / 1000000u;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(me, false);
        if (p) {
            for (int32_t sig = 1; sig <= (int32_t)kSigMax; sig++) {
                uint64_t bit = 1ull << (uint32_t)(sig - 1);
                if ((mask & bit) && (p->sig_pending & bit)) {
                    p->sig_pending &= ~bit;
                    uint64_t in[16];
                    ssfl_memcpy(in, p->sig_info[sig], 128u);
                    ssfl_unlock(fl);
                    if (info && !ssfl_copy_to_user(info, in, 128u))
                        return (uint64_t)(int64_t)-EFAULT;
                    return (uint64_t)sig;
                }
            }
        }
        ssfl_unlock(fl);
        if (has_timeout && (timeout_ms == 0 || ssfl_now_ms() - start >= timeout_ms))
            return (uint64_t)(int64_t)-EAGAIN;
        Schedule::Yield();
    }
}

uint64_t ssfl_rt_sigqueueinfo_common(uint64_t pid, uint64_t sig, uint64_t info)
{
    if (pid == 0 || pid > 0x7fffffffULL) return (uint64_t)(int64_t)-EINVAL;
    uint8_t buf[128];
    if (!ssfl_copy_from_user(buf, info, sizeof(buf)))
        return (uint64_t)(int64_t)-EFAULT;
    int32_t signo = 0;
    int32_t code = 0;
    ssfl_memcpy(&signo, buf, 4u);
    ssfl_memcpy(&code, buf + 8, 4u);
    if (signo != (int32_t)sig || code > 0) return (uint64_t)(int64_t)-EPERM;
    int32_t rc = ssfl_signal_queue_info((int32_t)pid, (int32_t)sig, buf);
    return rc < 0 ? (uint64_t)(int64_t)rc : 0;
}

uint64_t ssfl_rt_tgsigqueueinfo_common(uint64_t tgid, uint64_t tid,
                                       uint64_t sig, uint64_t info)
{
    if (tgid != tid) return (uint64_t)(int64_t)-ESRCH;
    return ssfl_rt_sigqueueinfo_common(tgid, sig, info);
}

uint64_t ssfl_rt_sigsuspend_common(uint64_t set, uint64_t sigsetsize)
{
    if (sigsetsize != 8u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t nmask = 0;
    if (!ssfl_copy_from_user(&nmask, set, sizeof(nmask)))
        return (uint64_t)(int64_t)-EFAULT;
    nmask &= ~kSigUnblockable;
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(me, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOMEM; }
    uint64_t old = p->sig_blocked;
    p->sig_blocked = nmask;
    ssfl_unlock(fl);
    for (;;) {
        fl = ssfl_lock();
        p = ssfl_proc_find_locked(me, false);
        bool hit = sig_state_has_pending(p, ~0ull);
        ssfl_unlock(fl);
        if (hit) break;
        Schedule::Yield();
    }
    fl = ssfl_lock();
    p = ssfl_proc_find_locked(me, false);
    if (p) p->sig_blocked = old;
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)-EINTR;
}

uint64_t ssfl_sigaltstack_common2(uint64_t ss, uint64_t oldss)
{
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    if (ss == 0 && oldss == 0) return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(me, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOMEM; }
    if (oldss) {
        uint64_t old[3] = { p->sig_alt_sp,
                            (uint64_t)(p->sig_alt_size ? p->sig_alt_flags : 2),
                            (uint64_t)p->sig_alt_size };
        if (!ssfl_copy_to_user(oldss, old, sizeof(old))) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EFAULT;
        }
    }
    if (ss) {
        uint64_t ns[3];
        if (!ssfl_copy_from_user(ns, ss, sizeof(ns))) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EFAULT;
        }
        if (ns[2] < 4096u && ns[1] != 2u) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-ENOMEM;
        }
        p->sig_alt_sp = ns[0];
        p->sig_alt_flags = (int32_t)ns[1];
        p->sig_alt_size = (uint32_t)ns[2];
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_pause_common(void)
{
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(me, false);
        bool hit = sig_state_has_pending(p, ~0ull);
        ssfl_unlock(fl);
        if (hit) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint64_t ssfl_tgkill_common(uint64_t tgid, uint64_t tid, uint64_t sig)
{
    if (sig > kSigMax) return (uint64_t)(int64_t)-EINVAL;
    if (tgid == 0 || tid == 0) return (uint64_t)(int64_t)-EINVAL;
    /* 兼容层每个进程只有一个线程，tgid 必须等于 tid 且等于目标 pid。 */
    if (tgid != tid) return (uint64_t)(int64_t)-ESRCH;
    int32_t rc = ssfl_signal_send_pid((int32_t)tgid, (int32_t)sig, 0, 0);
    return rc < 0 ? (uint64_t)(int64_t)rc : 0;
}

uint64_t ssfl_tkill_common(uint64_t tid, uint64_t sig)
{
    if (sig > kSigMax) return (uint64_t)(int64_t)-EINVAL;
    int32_t rc = ssfl_signal_send_pid((int32_t)tid, (int32_t)sig, 0, 0);
    return rc < 0 ? (uint64_t)(int64_t)rc : 0;
}

/* ---- signalfd ---- */
uint64_t ssfl_signalfd_common(uint64_t fd, uint64_t mask_ptr, uint64_t siz,
                              uint64_t flags, bool is4)
{
    if (siz != 8u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t mask = 0;
    if (!ssfl_copy_from_user(&mask, mask_ptr, sizeof(mask)))
        return (uint64_t)(int64_t)-EFAULT;
    mask &= ~kSigUnblockable;
    if (!is4) {
        if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    } else if (flags & ~(kLinuxO_NONBLOCK | kLinuxO_CLOEXEC)) {
        return (uint64_t)(int64_t)-EINVAL;
    }
    if (fd != (uint64_t)-1) {
        ssfl_fd_meta m;
        int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (m.kind != SSFL_VK_SIGNALFD) return (uint64_t)(int64_t)-EINVAL;
        uint64_t fl = ssfl_lock();
        if (m.obj_id >= 0 && m.obj_id < kMaxSigfd && g_sigfds[m.obj_id].used)
            g_sigfds[m.obj_id].mask = mask;
        ssfl_unlock(fl);
        return fd;
    }
    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (int32_t i = 0; i < kMaxSigfd; i++) {
        if (!g_sigfds[i].used) { id = i; break; }
    }
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMFILE; }
    g_sigfds[id].used = 1;
    g_sigfds[id].refs = 1;
    g_sigfds[id].mask = mask;
    ssfl_unlock(fl);
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_SIGNALFD;
    m.obj_id = id;
    m.flags = (uint32_t)flags | kLinuxO_RDWR;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "anon_inode:[signalfd]");
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, (uint32_t)flags, &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        g_sigfds[id].used = 0;
        g_sigfds[id].refs = 0;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    return (uint64_t)lfd;
}

bool ssfl_signalfd_read(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                        uint64_t *out)
{
    if (!m || m->obj_id < 0 || m->obj_id >= kMaxSigfd) {
        *out = (uint64_t)(int64_t)-EBADF;
        return true;
    }
    if (count < 128u) {
        *out = (uint64_t)(int64_t)-EINVAL;
        return true;
    }
    int32_t me = ssfl_cur_pid();
    if (me < 0) { *out = (uint64_t)(int64_t)-ESRCH; return true; }
    uint64_t fl = ssfl_lock();
    if (!g_sigfds[m->obj_id].used) {
        ssfl_unlock(fl);
        *out = (uint64_t)(int64_t)-EBADF;
        return true;
    }
    uint64_t mask = g_sigfds[m->obj_id].mask;
    ssfl_proc_state *p = ssfl_proc_find_locked(me, false);
    int32_t sig = 0;
    uint64_t info[16];
    if (p) {
        for (int32_t s = 1; s <= (int32_t)kSigMax; s++) {
            uint64_t bit = 1ull << (uint32_t)(s - 1);
            if ((mask & bit) && (p->sig_pending & bit)) {
                sig = s;
                p->sig_pending &= ~bit;
                ssfl_memcpy(info, p->sig_info[s], 128u);
                break;
            }
        }
    }
    ssfl_unlock(fl);
    if (!sig) {
        if (m->flags & kLinuxO_NONBLOCK) {
            *out = (uint64_t)(int64_t)-EAGAIN;
            return true;
        }
        for (;;) {
            Schedule::Yield();
            fl = ssfl_lock();
            p = ssfl_proc_find_locked(me, false);
            if (p) {
                for (int32_t s = 1; s <= (int32_t)kSigMax; s++) {
                    uint64_t bit = 1ull << (uint32_t)(s - 1);
                    if ((mask & bit) && (p->sig_pending & bit)) {
                        sig = s;
                        p->sig_pending &= ~bit;
                        ssfl_memcpy(info, p->sig_info[s], 128u);
                        break;
                    }
                }
            }
            ssfl_unlock(fl);
            if (sig) break;
        }
    }
    if (!ssfl_copy_to_user(ubuf, info, 128u)) {
        *out = (uint64_t)(int64_t)-EFAULT;
        return true;
    }
    *out = 128u;
    return true;
}

void ssfl_signalfd_close(int32_t id)
{
    /* 调用方持有 g_ssfl_lock。 */
    if (id < 0 || id >= kMaxSigfd) return;
    if (g_sigfds[id].used && --g_sigfds[id].refs <= 0) {
        g_sigfds[id].used = 0;
        g_sigfds[id].refs = 0;
    }
}

void ssfl_signalfd_ref(int32_t id, int32_t delta)
{
    /* 调用方持有 g_ssfl_lock。 */
    if (id < 0 || id >= kMaxSigfd) return;
    if (g_sigfds[id].used) g_sigfds[id].refs += delta;
}

uint32_t ssfl_signalfd_poll(const ssfl_fd_meta *m, uint32_t events)
{
    uint32_t rev = 0;
    if (m->obj_id < 0 || m->obj_id >= kMaxSigfd) return kPollNval;
    int32_t me = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    uint64_t mask = g_sigfds[m->obj_id].used ? g_sigfds[m->obj_id].mask : 0;
    ssfl_proc_state *p = me >= 0 ? ssfl_proc_find_locked(me, false) : nullptr;
    if (p && (p->sig_pending & mask)) rev |= kPollIn;
    ssfl_unlock(fl);
    if ((events & kPollIn) && (rev & kPollIn)) return rev;
    return rev;
}

void ssfl_signalfd_take_mask(int32_t id, uint64_t *out)
{
    if (out) *out = 0;
    if (id < 0 || id >= kMaxSigfd) return;
    uint64_t fl = ssfl_lock();
    if (g_sigfds[id].used && out) *out = g_sigfds[id].mask;
    ssfl_unlock(fl);
}