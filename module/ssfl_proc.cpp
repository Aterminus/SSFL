// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 进程、时间、调度、信号与随机数系统调用。 */
#include "ssfl_internal.h"

/* 扩展状态辅助（ssfl_ext_proc.cpp）：rlimit、等待事件暂存、退出/继承钩子。 */
extern "C" void ssfl_ext_proc_on_exit(int32_t pid, int32_t code);
extern "C" void ssfl_ext_proc_on_fork(int32_t child, int32_t parent);
extern "C" int32_t ssfl_ext_proc_get_rlimit(int32_t pid, uint32_t res,
                                            ssfl_rlimit *out);
extern "C" int32_t ssfl_ext_proc_set_rlimit(int32_t pid, uint32_t res,
                                            const ssfl_rlimit *in);
extern "C" int32_t ssfl_ext_wait_collect(void);
extern "C" bool ssfl_ext_wait_match(int32_t want, int32_t self,
                                    int32_t *cpid, int32_t *code);

uint64_t ssfl_arch_prctl_common(uint64_t code, uint64_t addr)
{
    thread_t *t = Schedule::this_thread();
    if (!t) return (uint64_t)(int64_t)-ESRCH;
    constexpr uint64_t kArchSetFs = 0x1002u;
    constexpr uint64_t kArchGetFs = 0x1003u;
    if (code == kArchSetFs) {
        if (addr >= 0x0000800000000000ULL) return (uint64_t)(int64_t)-EPERM;
        t->fs = addr;
        wrmsr(FS_BASE, addr);
        return 0;
    }
    if (code == kArchGetFs) {
        uint64_t base = t->fs ? t->fs : rdmsr(FS_BASE);
        if (!ssfl_copy_to_user(addr, &base, sizeof(base)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    return (uint64_t)(int64_t)-EINVAL;
}

uint64_t ssfl_uname_common(uint64_t ubuf)
{
    ssfl_utsname u;
    ssfl_memset(&u, 0, sizeof(u));
    ssfl_strcpy_cap(u.sysname, sizeof(u.sysname), "Skyline");
    ssfl_strcpy_cap(u.nodename, sizeof(u.nodename), "skyline");
    ssfl_strcpy_cap(u.release, sizeof(u.release), "0.1.0");
    ssfl_strcpy_cap(u.version, sizeof(u.version), "ssfl-linux");
    ssfl_strcpy_cap(u.machine, sizeof(u.machine), "x86_64");
    if (!ssfl_copy_to_user(ubuf, &u, sizeof(u)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_sysinfo_common(uint64_t ubuf)
{
    if (ubuf == 0) return (uint64_t)(int64_t)-EFAULT;
    uint8_t buf[112];
    ssfl_memset(buf, 0, sizeof(buf));
    uint64_t ms = ssfl_now_ms();
    ssfl_wr64(buf + 0, ms / 1000u);                 /* uptime 秒 */
    ssfl_wr64(buf + 8, 0); ssfl_wr64(buf + 16, 0); ssfl_wr64(buf + 24, 0);
    const uint64_t total = 2ull * 1024ull * 1024ull * 1024ull;
    ssfl_wr64(buf + 32, total);                     /* totalram */
    ssfl_wr64(buf + 40, total / 2u);                /* freeram */
    ssfl_wr64(buf + 48, 0);                         /* sharedram */
    ssfl_wr64(buf + 56, 0);                         /* bufferram */
    ssfl_wr64(buf + 64, 0);                         /* totalswap */
    ssfl_wr64(buf + 72, 0);                         /* freeswap */
    ssfl_wr16(buf + 80, 4);                         /* procs */
    ssfl_wr16(buf + 82, 0);
    ssfl_wr64(buf + 88, 0);                         /* totalhigh */
    ssfl_wr64(buf + 96, 0);                         /* freehigh */
    ssfl_wr32(buf + 104, 1);                        /* mem_unit */
    if (!ssfl_copy_to_user(ubuf, buf, sizeof(buf)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_gettimeofday_common(uint64_t tv_ptr, uint64_t tz_ptr)
{
    (void)tz_ptr;
    uint64_t ms = ssfl_now_ms();
    ssfl_timeval tv;
    tv.tv_sec = (int64_t)ssfl_rtc_unix();
    tv.tv_usec = (int64_t)(ms % 1000u) * 1000ll;
    if (tv_ptr != 0 && !ssfl_copy_to_user(tv_ptr, &tv, sizeof(tv)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_clock_gettime_common(uint64_t clkid, uint64_t tp)
{
    if (tp == 0) return (uint64_t)(int64_t)-EFAULT;
    ssfl_timespec ts;
    ssfl_memset(&ts, 0, sizeof(ts));
    if (clkid == 0u || clkid == 4u || clkid == 8u) {
        uint64_t ms = ssfl_now_ms();
        ts.tv_sec = (int64_t)ssfl_rtc_unix();
        ts.tv_nsec = (int64_t)(ms % 1000u) * 1000000ll;
    } else if (clkid == 1u || clkid == 5u || clkid == 6u || clkid == 7u ||
               clkid == 9u) {
        uint64_t ms = ssfl_now_ms();
        ts.tv_sec = (int64_t)(ms / 1000u);
        ts.tv_nsec = (int64_t)(ms % 1000u) * 1000000ll;
    } else {
        return (uint64_t)(int64_t)-EINVAL;
    }
    if (!ssfl_copy_to_user(tp, &ts, sizeof(ts)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_clock_getres_common(uint64_t clkid, uint64_t tp)
{
    if (tp == 0) return (uint64_t)(int64_t)-EFAULT;
    ssfl_timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 1000000;
    if (clkid > 11u && clkid != 0xffffffffu) return (uint64_t)(int64_t)-EINVAL;
    if (!ssfl_copy_to_user(tp, &ts, sizeof(ts)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_nanosleep_common(uint64_t req_ptr, uint64_t rem_ptr)
{
    (void)rem_ptr;
    if (req_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    ssfl_timespec ts;
    if (!ssfl_copy_from_user(&ts, req_ptr, sizeof(ts)))
        return (uint64_t)(int64_t)-EFAULT;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000ll)
        return (uint64_t)(int64_t)-EINVAL;
    uint64_t ms = (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
    if (ts.tv_nsec % 1000000ll) ms++;
    if (ms > 0) Schedule::Sleep(ms);
    else Schedule::Yield();
    return 0;
}

uint64_t ssfl_getrlimit_common(uint64_t res, uint64_t ubuf)
{
    if (ubuf == 0) return (uint64_t)(int64_t)-EFAULT;
    if (res > 15u) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    ssfl_rlimit rl;
    int32_t rc = ssfl_ext_proc_get_rlimit(pid, (uint32_t)res, &rl);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!ssfl_copy_to_user(ubuf, &rl, sizeof(rl)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_prlimit64_common(uint64_t pid, uint64_t res,
                                      uint64_t new_rlim, uint64_t old_rlim)
{
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    int32_t target = pid == 0 ? me : (int32_t)pid;
    if (target != me) return (uint64_t)(int64_t)-EPERM;
    if (res > 15u) return (uint64_t)(int64_t)-EINVAL;
    if (new_rlim != 0) {
        ssfl_rlimit nr;
        if (!ssfl_copy_from_user(&nr, new_rlim, sizeof(nr)))
            return (uint64_t)(int64_t)-EFAULT;
        int32_t rc = ssfl_ext_proc_set_rlimit(me, (uint32_t)res, &nr);
        if (rc < 0) return (uint64_t)(int64_t)rc;
    }
    if (old_rlim != 0) return ssfl_getrlimit_common(res, old_rlim);
    return 0;
}

uint64_t ssfl_umask_common(uint64_t mask)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENFILE;
    }
    uint32_t old = p->umask;
    p->umask = (uint32_t)mask & 0777u;
    ssfl_unlock(fl);
    return old;
}

uint64_t ssfl_prctl_common(uint64_t opt, uint64_t a1, uint64_t a2,
                                  uint64_t a3, uint64_t a4)
{
    (void)a2; (void)a3; (void)a4;
    if (opt == 15u) { /* PR_SET_NAME：写入模块本地线程名（最多 15 字节） */
        if (a1 == 0) return (uint64_t)(int64_t)-EFAULT;
        char name[16];
        ssfl_memset(name, 0, sizeof(name));
        if (!ssfl_copy_from_user(name, a1, sizeof(name) - 1u))
            return (uint64_t)(int64_t)-EFAULT;
        name[15] = '\0';
        int32_t pid = ssfl_cur_pid();
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
        if (p) ssfl_strcpy_cap(p->comm, sizeof(p->comm), name);
        ssfl_unlock(fl);
        return 0;
    }
    if (opt == 16u) { /* PR_GET_NAME：回读模块本地线程名 */
        if (a1 == 0) return (uint64_t)(int64_t)-EFAULT;
        char name[16];
        ssfl_memset(name, 0, sizeof(name));
        int32_t pid = ssfl_cur_pid();
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
        if (p) ssfl_strcpy_cap(name, sizeof(name), p->comm);
        ssfl_unlock(fl);
        if (!ssfl_copy_to_user(a1, name, sizeof(name)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    if (opt == 1u || opt == 4u || opt == 38u) return 0;
    if (opt == 3u) return 1u;
    if (opt == 39u) return 0;
    if (opt == 2u) {
        int32_t zero = 0;
        if (a1 && !ssfl_copy_to_user(a1, &zero, sizeof(zero)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    return (uint64_t)(int64_t)-EINVAL;
}

uint64_t ssfl_futex_common(uint64_t uaddr, uint64_t op, uint64_t val,
                                  uint64_t timeout, uint64_t uaddr2, uint64_t val3)
{
    (void)uaddr2; (void)val3;
    uint32_t cmd = (uint32_t)op & 0x7fu;
    if (cmd == 0u || cmd == 9u) {             /* FUTEX_WAIT / WAIT_BITSET */
        uint32_t cur = 0;
        if (!ssfl_copy_from_user(&cur, uaddr, sizeof(cur)))
            return (uint64_t)(int64_t)-EFAULT;
        if (cur != (uint32_t)val) return (uint64_t)(int64_t)-EAGAIN;
        uint64_t start = ssfl_now_ms();
        uint64_t timeout_ms = 0;
        bool has_timeout = false;
        if (timeout != 0) {
            ssfl_timespec ts;
            if (!ssfl_copy_from_user(&ts, timeout, sizeof(ts)))
                return (uint64_t)(int64_t)-EFAULT;
            if (ts.tv_sec < 0 || ts.tv_nsec < 0) return (uint64_t)(int64_t)-EINVAL;
            timeout_ms = (uint64_t)ts.tv_sec * 1000u +
                         (uint64_t)ts.tv_nsec / 1000000u;
            has_timeout = true;
        }
        for (;;) {
            Schedule::Yield();
            if (!ssfl_copy_from_user(&cur, uaddr, sizeof(cur)))
                return (uint64_t)(int64_t)-EFAULT;
            if (cur != (uint32_t)val) return 0;
            if (has_timeout && ssfl_now_ms() - start >= timeout_ms)
                return (uint64_t)(int64_t)-ETIMEDOUT;
        }
    }
    if (cmd == 1u) { /* FUTEX_WAKE */
        return 0;
    }
    if (cmd == 3u || cmd == 4u) return 0;
    return (uint64_t)(int64_t)-ENOSYS;
}

uint64_t ssfl_wait4_common(uint64_t pid, uint64_t status_ptr,
                                  uint64_t options, uint64_t rusage_ptr)
{
    (void)rusage_ptr;
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    int32_t want = (int32_t)pid;
    int32_t cpid = 0, code = 0;
    bool got = false;
    for (;;) {
        /* 内核退出事件环只能整体弹出，先收进暂存环再按 pid/进程组过滤。 */
        (void)ssfl_ext_wait_collect();
        got = ssfl_ext_wait_match(want, me, &cpid, &code);
        if (got) break;
        if (options & 1u) { /* WNOHANG */
            if (status_ptr) {
                int32_t zero = 0;
                if (!ssfl_copy_to_user(status_ptr, &zero, sizeof(zero)))
                    return (uint64_t)(int64_t)-EFAULT;
            }
            return 0;
        }
        Schedule::Yield();
    }
    if (status_ptr) {
        int32_t w = (code & 0xff) << 8;
        if (!ssfl_copy_to_user(status_ptr, &w, sizeof(w)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    return (uint64_t)(int64_t)cpid;
}

uint64_t ssfl_kill_common(uint64_t pid, uint64_t sig)
{
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    int32_t target = (int32_t)pid;
    if (pid == 0) target = -1; /* 进程组：兼容层只有一个进程组 */
    int32_t rc = ssfl_signal_send_pid(target, (int32_t)sig, 0, 0);
    return rc < 0 ? (uint64_t)(int64_t)rc : 0;
}

static uint64_t ssfl_fork_impl(void *frame, uint64_t new_stack)
{
    if (!frame) return (uint64_t)(int64_t)-EINVAL;
    Schedule::PAUSE();
    proc_t *proc = Schedule::ForkProcess();
    if (!proc) {
        Schedule::Resume();
        return (uint64_t)(int64_t)-ENOMEM;
    }
    thread_t *t = Schedule::ForkThread(proc, Schedule::this_thread(), frame);
    if (!t) {
        Schedule::Resume();
        return (uint64_t)(int64_t)-ENOMEM;
    }
    if (new_stack != 0) {
        t->ctx.rsp = new_stack;
        t->thread_stack = new_stack;
    }
    /* 复制父进程 SSFL 逻辑 fd/umask/cwd，并增加管道引用计数。 */
    int32_t parent_pid = ssfl_cur_pid();
    if (parent_pid >= 0) {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *pp = ssfl_proc_find_locked(parent_pid, false);
        if (pp) {
            ssfl_proc_state *cp = ssfl_proc_find_locked((int32_t)proc->id, true);
            if (cp) {
                *cp = *pp;
                cp->pid = (int32_t)proc->id;
                cp->used = 1;
                for (int32_t i = 0; i < kMaxFd; i++) {
                    if (!cp->fds[i].used) continue;
                    if (cp->fds[i].kind == SSFL_VK_PIPE) {
                        ssfl_pipe_ref_locked(cp->fds[i].pipe_id,
                                             cp->fds[i].pipe_end, 1);
                    } else if (cp->fds[i].kind == SSFL_VK_MEMFD ||
                               cp->fds[i].kind == SSFL_VK_EVENTFD ||
                               cp->fds[i].kind == SSFL_VK_TIMERFD ||
                               cp->fds[i].kind == SSFL_VK_EPOLL ||
                               cp->fds[i].kind == SSFL_VK_SIGNALFD ||
                               cp->fds[i].kind == SSFL_VK_INOTIFY ||
                               cp->fds[i].kind == SSFL_VK_SOCKET ||
                               cp->fds[i].kind == SSFL_VK_MQ) {
                        ssfl_extra_ref(cp->fds[i].kind, cp->fds[i].obj_id, 1);
                    }
                }
            }
        }
        ssfl_unlock(fl);
        ssfl_ext_proc_on_fork((int32_t)proc->id, parent_pid);
        ssfl_ext_ctrl_on_fork((int32_t)proc->id, parent_pid);
    }
    Schedule::Resume();
    return proc->id;
}

uint64_t ssfl_fork_common(void *frame)
{
    return ssfl_fork_impl(frame, 0);
}

uint64_t ssfl_getrandom_common(uint64_t ubuf, uint64_t len, uint64_t flags)
{
    if (len == 0) return 0;
    if (len > 4096u) len = 4096u;
    uint8_t kbuf[256];
    uint64_t done = 0;
    while (done < len) {
        uint64_t chunk = len - done;
        if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
        KmodSeatRandomFill(kbuf, chunk);
        if (!ssfl_copy_to_user(ubuf + done, kbuf, chunk))
            return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
        done += chunk;
    }
    (void)flags;
    return done;
}

uint64_t ssfl_ioctl_common(uint64_t fd, uint64_t req, uint64_t arg)
{
    (void)fd; (void)req; (void)arg;
    return (uint64_t)(int64_t)-ENOTTY;
}

uint64_t ssfl_dir_mk_common(uint64_t upath, uint64_t mode)
{
    return ssfl_mkdir_common(upath, kAT_FDCWD, mode);
}

uint64_t ssfl_exit_common(uint64_t code)
{
    int32_t pid = ssfl_cur_pid();
    ssfl_gui_release_pid(pid);
    for (int32_t fd = 3; fd < kMaxFd; fd++)
        (void)ssfl_close_common((uint64_t)fd);
    if (pid >= 0) {
        ssfl_ext_proc_on_exit(pid, (int32_t)(code & 0xffu));
        ssfl_ext_ctrl_on_exit(pid);
        ssfl_ext_sec_release_pid(pid);
        ssfl_ext_async_release_pid(pid);
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        if (p) ssfl_memset(p, 0, sizeof(*p));
        ssfl_unlock(fl);
    }
    Schedule::Exit((int32_t)(code & 0xffu));
    return 0;
}

uint64_t ssfl_sched_getaffinity_common(uint64_t pid, uint64_t cpusetsize,
                                              uint64_t mask_ptr)
{
    (void)pid;
    if (mask_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    if (cpusetsize < 8u) return (uint64_t)(int64_t)-EINVAL;
    thread_t *t = Schedule::this_thread();
    uint32_t cpu = t ? t->cpu_num : 0u;
    uint64_t mask = cpu < 64u ? (1ull << cpu) : 1ull;
    if (!ssfl_copy_to_user(mask_ptr, &mask, sizeof(mask)))
        return (uint64_t)(int64_t)-EFAULT;
    return 8;
}

uint64_t ssfl_sched_getparam_common(uint64_t pid, uint64_t param_ptr)
{
    (void)pid;
    if (param_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    int32_t prio = 0;
    if (!ssfl_copy_to_user(param_ptr, &prio, sizeof(prio)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_sched_rr_interval_common(uint64_t pid, uint64_t ts_ptr)
{
    (void)pid;
    if (ts_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    ssfl_timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 1000000;
    if (!ssfl_copy_to_user(ts_ptr, &ts, sizeof(ts)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_getresuid_common(uint64_t ruid_ptr, uint64_t euid_ptr,
                                      uint64_t suid_ptr)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    ssfl_cred_sync_from_kernel(p);
    uint32_t ru = p ? p->uid : 0, eu = p ? p->euid : 0, su = p ? p->suid : 0;
    ssfl_unlock(fl);
    if (ruid_ptr && !ssfl_copy_to_user(ruid_ptr, &ru, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    if (euid_ptr && !ssfl_copy_to_user(euid_ptr, &eu, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    if (suid_ptr && !ssfl_copy_to_user(suid_ptr, &su, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_sigaltstack_common(uint64_t ss_ptr, uint64_t old_ptr)
{
    (void)ss_ptr;
    if (old_ptr) {
        uint8_t buf[24];
        ssfl_memset(buf, 0, sizeof(buf));
        ssfl_wr32(buf + 8, 2u); /* SS_DISABLE */
        if (!ssfl_copy_to_user(old_ptr, buf, sizeof(buf)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    return 0;
}

uint64_t ssfl_times_common(uint64_t ubuf)
{
    if (ubuf) {
        int64_t tms[4] = {0, 0, 0, 0};
        if (!ssfl_copy_to_user(ubuf, tms, sizeof(tms)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    return ssfl_now_ms() / 10u;
}

uint64_t ssfl_getrusage_common(uint64_t who, uint64_t usage_ptr)
{
    (void)who;
    if (usage_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    uint8_t zero[144];
    ssfl_memset(zero, 0, sizeof(zero));
    if (!ssfl_copy_to_user(usage_ptr, zero, sizeof(zero)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_setitimer_zero_common(uint64_t which, uint64_t curr_ptr)
{
    (void)which;
    if (curr_ptr) {
        uint8_t zero[32];
        ssfl_memset(zero, 0, sizeof(zero));
        if (!ssfl_copy_to_user(curr_ptr, zero, sizeof(zero)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    return 0;
}

uint64_t ssfl_getgroups_common(uint64_t size, uint64_t list_ptr)
{
    return ssfl_getgroups_common2(size, list_ptr);
}

uint64_t ssfl_sigpending_common(uint64_t set_ptr, uint64_t sigsetsize)
{
    if (set_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    uint64_t zero = 0;
    uint64_t n = sigsetsize < 8u ? sigsetsize : 8u;
    if (n > 0 && !ssfl_copy_to_user(set_ptr, &zero, n))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_mincore_common(uint64_t addr, uint64_t length, uint64_t vec)
{
    (void)addr;
    uint64_t pages = (length + 4095u) / 4096u;
    if (pages > 4096u) return (uint64_t)(int64_t)-ENOMEM;
    uint8_t tmp[4096];
    for (uint64_t i = 0; i < pages; i++) tmp[i] = 1;
    if (pages && !ssfl_copy_to_user(vec, tmp, pages))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}
/* execve：复用 syscall_proc 的既有 sys_load/sys_launch，不引入新内核槽位。 */
/* ---- ELF 程序头探针与进程初始栈辅助向量重写 ----
 * 内核只负责创建通用初始栈（argc/argv/envp），不再认识任何生态相关的
 * 辅助向量；Linux ABI 所需的 AT_* 条目由本模块在 sys_load 返回子进程
 * 后、sys_launch 入队前直接重写子进程栈。 */
struct ssfl_elf_aux_info {
    uint64_t e_entry;
    uint64_t phdr_vaddr;
    uint64_t phent;
    uint64_t phnum;
    bool has_phdr;
    bool has_interp;
};

struct ssfl_aux_args {
    uint32_t argc;
    uint32_t envc;
    const char *argv_s[256];
    const char *envp_s[256];
    uint64_t argv_va[256];
    uint64_t envp_va[256];
};

static uint16_t ssfl_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t ssfl_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t ssfl_le64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

static uint64_t ssfl_align16(uint64_t v) { return (v + 15u) & ~15ull; }

static bool ssfl_elf_probe(const char *vpath, ssfl_elf_aux_info *out)
{
    ssfl_memset(out, 0, sizeof(*out));
    char rpath[kPathMax];
    if (ssfl_vpath_to_rpath(vpath, rpath, sizeof(rpath)) < 0) return false;
    int32_t sky_fd = -1;
    if (!ssfl_vfs || ssfl_vfs->open(rpath, KMOD_VFS_O_RDONLY, &sky_fd) != 0)
        return false;
    uint8_t hdr[4096];
    uint64_t got = 0;
    int32_t rr = ssfl_vfs->read(sky_fd, hdr, sizeof(hdr), &got);
    ssfl_vfs->close(sky_fd);
    if (rr != 0 || got < 64u) return false;
    if (hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') return false;
    if (hdr[4] != 2u) return false;
    uint64_t phoff = ssfl_le64(hdr + 32);
    uint16_t phent = ssfl_le16(hdr + 54);
    uint16_t phnum = ssfl_le16(hdr + 56);
    if (phent < 56u || phent > 256u || phnum == 0u || phnum > 256u) return false;
    out->e_entry = ssfl_le64(hdr + 24);
    out->phent = phent;
    out->phnum = phnum;
    uint64_t pt_phdr = 0, load_phdr = 0;
    bool has_pt = false;
    for (uint16_t i = 0; i < phnum; i++) {
        uint64_t off = phoff + (uint64_t)i * phent;
        if (off + 56u > got) break;
        const uint8_t *ph = hdr + off;
        uint32_t type = ssfl_le32(ph);
        if (type == 3u) out->has_interp = true;
        else if (type == 6u) { pt_phdr = ssfl_le64(ph + 16); has_pt = true; }
        else if (type == 1u && load_phdr == 0u && ssfl_le64(ph + 8) == 0u)
            load_phdr = ssfl_le64(ph + 16) + phoff;
    }
    if (has_pt) { out->phdr_vaddr = pt_phdr; out->has_phdr = pt_phdr != 0u; }
    else { out->phdr_vaddr = load_phdr; out->has_phdr = load_phdr != 0u; }
    return true;
}

static const char *ssfl_old_stack_str(const uint8_t *old, uint64_t old_len,
                                      uint64_t rsp, uint64_t stack_top,
                                      uint64_t va)
{
    if (va < rsp || va >= stack_top) return nullptr;
    uint64_t off = va - rsp;
    for (uint64_t i = off; i < old_len; i++)
        if (old[i] == 0) return (const char *)(old + off);
    return nullptr;
}

static bool ssfl_stack_write(uint8_t *out, uint64_t cap, uint64_t offset,
                             const void *src, uint64_t len)
{
    if (offset < len || offset > cap) return false;
    uint64_t idx = cap - offset;
    if (idx + len > cap) return false;
    ssfl_memcpy(out + idx, src, (size_t)len);
    return true;
}

static bool ssfl_stack_push64(uint8_t *out, uint64_t cap, uint64_t *offset,
                              uint64_t val)
{
    if (*offset > cap - 8u) return false;
    *offset += 8u;
    return ssfl_stack_write(out, cap, *offset, &val, 8u);
}

bool ssfl_auxv_finalize_child(int32_t child, const char *exe_vpath)
{
    if (child < 0 || !exe_vpath) return false;
    ssfl_elf_aux_info info;
    if (!ssfl_elf_probe(exe_vpath, &info)) {
        ssfl_log_str("[ssfl] auxv: ELF probe failed path=", exe_vpath);
        return false;
    }
    uint64_t key = (uint64_t)(uint32_t)child;
    uint64_t fl = spin_lock_irqsave(&PID2PROC_TREE_LOCK);
    proc_t *p = (proc_t *)art_search(pid2proc_tree, (const uint8_t *)&key, 8);
    if (p) proc_get(p);
    spin_unlock_irqrestore(&PID2PROC_TREE_LOCK, fl);
    if (!p) {
        ssfl_log_int("[ssfl] auxv: child not found ", child);
        return false;
    }
    thread_t *t = p->threads;
    if (!t || !t->pagemap || !t->stack) {
        ssfl_log_int("[ssfl] auxv: child has no thread/stack ", child);
        proc_put(p);
        return false;
    }
    const uint64_t stack_top = t->stack + 7u * 4096u;
    const uint64_t old_rsp = t->ctx.rsp;
    bool ok = false;
    uint8_t *old = nullptr;
    uint8_t *out = nullptr;
    ssfl_aux_args *a = nullptr;
    uint64_t old_len = 0, cap = 0;
    uint64_t argc64 = 0, pos = 0, offset = 0, rnd_va = 0, bias = 0, new_rsp = 0;
    uint32_t naux = 0;
    uint8_t rnd[16];
    uint64_t aux_t[18], aux_v[18];

    if (old_rsp >= stack_top || old_rsp < t->stack || (old_rsp & 7u) != 0u) {
        ssfl_log_str("[ssfl] auxv: bad child rsp ", exe_vpath);
        goto done;
    }
    old_len = stack_top - old_rsp;
    if (old_len < 8u || old_len > 24u * 1024u) {
        ssfl_log_int("[ssfl] auxv: bad stack rsp offset ", (int32_t)old_len);
        goto done;
    }
    old = (uint8_t *)kmalloc((size_t)old_len);
    a = (ssfl_aux_args *)kmalloc(sizeof(ssfl_aux_args));
    if (!old || !a) goto done;
    ssfl_memset(a, 0, sizeof(*a));
    if (!VMM::UserAccess::CopyFromUser(t->pagemap, old, (const void *)old_rsp,
                                       old_len)) {
        ssfl_log_str("[ssfl] auxv: copy old stack failed ", exe_vpath);
        goto done;
    }
    argc64 = ssfl_le64(old);
    pos = 8u;
    if (argc64 > 255u) goto done;
    a->argc = (uint32_t)argc64;
    for (uint32_t i = 0; i < a->argc; i++) {
        if (pos + 8u > old_len) goto done;
        uint64_t sp = ssfl_le64(old + pos);
        pos += 8u;
        a->argv_s[i] = ssfl_old_stack_str(old, old_len, old_rsp, stack_top, sp);
        if (!a->argv_s[i]) goto done;
    }
    if (pos + 8u > old_len) goto done;
    pos += 8u; /* argv NULL */
    for (;;) {
        if (pos + 8u > old_len) goto done;
        uint64_t sp = ssfl_le64(old + pos);
        pos += 8u;
        if (sp == 0u) break;
        if (a->envc >= 255u) goto done;
        a->envp_s[a->envc] = ssfl_old_stack_str(old, old_len, old_rsp, stack_top, sp);
        if (!a->envp_s[a->envc]) goto done;
        a->envc++;
    }

    cap = old_len + 1024u;
    if (cap > 24u * 1024u) cap = 24u * 1024u;
    out = (uint8_t *)kmalloc((size_t)cap);
    if (!out) goto done;

    offset = ((a->argc + a->envc) % 2u == 0u) ? 8u : 0u;
    for (uint32_t i = 0; i < a->argc; i++) {
        uint64_t size = ssfl_strlen(a->argv_s[i]) + 1u;
        offset += ssfl_align16(size);
        if (offset > cap) goto done;
        a->argv_va[i] = stack_top - offset;
        if (!ssfl_stack_write(out, cap, offset, a->argv_s[i], size)) goto done;
    }
    for (uint32_t i = 0; i < a->envc; i++) {
        uint64_t size = ssfl_strlen(a->envp_s[i]) + 1u;
        offset += ssfl_align16(size);
        if (offset > cap) goto done;
        a->envp_va[i] = stack_top - offset;
        if (!ssfl_stack_write(out, cap, offset, a->envp_s[i], size)) goto done;
    }
    offset += 16u;
    if (offset > cap) goto done;
    KmodSeatRandomFill(rnd, 16u);
    rnd_va = stack_top - offset;
    if (!ssfl_stack_write(out, cap, offset, rnd, 16u)) goto done;

    naux = 0;
    bias = t->ctx.rip - info.e_entry;
    if (info.has_phdr) {
        aux_t[naux] = 3u;  aux_v[naux++] = bias + info.phdr_vaddr; /* AT_PHDR */
        aux_t[naux] = 4u;  aux_v[naux++] = info.phent;             /* AT_PHENT */
        aux_t[naux] = 5u;  aux_v[naux++] = info.phnum;             /* AT_PHNUM */
    }
    aux_t[naux] = 6u;  aux_v[naux++] = 4096u;               /* AT_PAGESZ */
    aux_t[naux] = 9u;  aux_v[naux++] = t->ctx.rip;          /* AT_ENTRY */
    aux_t[naux] = 11u; aux_v[naux++] = 0u;                  /* AT_UID */
    aux_t[naux] = 12u; aux_v[naux++] = 0u;                  /* AT_EUID */
    aux_t[naux] = 13u; aux_v[naux++] = 0u;                  /* AT_GID */
    aux_t[naux] = 14u; aux_v[naux++] = 0u;                  /* AT_EGID */
    aux_t[naux] = 23u; aux_v[naux++] = 0u;                  /* AT_SECURE */
    aux_t[naux] = 25u; aux_v[naux++] = rnd_va;              /* AT_RANDOM */
    if (a->argc > 0u) {
        aux_t[naux] = 31u; aux_v[naux++] = a->argv_va[0];   /* AT_EXECFN */
    }
    aux_t[naux] = 0u;  aux_v[naux++] = 0u;                  /* AT_NULL */

    for (int32_t i = (int32_t)naux - 1; i >= 0; i--) {
        if (!ssfl_stack_push64(out, cap, &offset, aux_v[i])) goto done;
        if (!ssfl_stack_push64(out, cap, &offset, aux_t[i])) goto done;
    }
    if (!ssfl_stack_push64(out, cap, &offset, 0u)) goto done;
    for (int32_t i = (int32_t)a->envc - 1; i >= 0; i--)
        if (!ssfl_stack_push64(out, cap, &offset, a->envp_va[i])) goto done;
    if (!ssfl_stack_push64(out, cap, &offset, 0u)) goto done;
    for (int32_t i = (int32_t)a->argc - 1; i >= 0; i--)
        if (!ssfl_stack_push64(out, cap, &offset, a->argv_va[i])) goto done;
    if (!ssfl_stack_push64(out, cap, &offset, (uint64_t)a->argc)) goto done;

    new_rsp = stack_top - offset;
    if ((new_rsp & 15u) != 0u) {
        ssfl_log_str("[ssfl] auxv: misaligned new rsp ", exe_vpath);
        goto done;
    }
    if (!VMM::UserAccess::CopyToUser(t->pagemap, new_rsp, out + (cap - offset),
                                     offset)) {
        ssfl_log_int("[ssfl] auxv: copy new stack failed len ", (int32_t)offset);
        goto done;
    }
    t->ctx.rsp = new_rsp;
    t->thread_stack = new_rsp;
    if (info.has_interp) {
        /* 交给 ld.so 的动态程序需要可用的辅助向量；静态程序同样获得完整条目。 */
    }
    ok = true;

done:
    if (a) kfree(a);
    if (out) kfree(out);
    if (old) kfree(old);
    proc_put(p);
    return ok;
}

static uint64_t ssfl_user_arena_alloc(uint64_t pages)
{
    proc_t *me = Schedule::this_proc();
    if (!me || !me->pagemap) return 0;
    return (uint64_t)VMM::Alloc(me->pagemap, pages, true);
}

static void ssfl_user_arena_free(uint64_t addr)
{
    proc_t *me = Schedule::this_proc();
    if (me && me->pagemap && addr) VMM::Free(me->pagemap, (void *)addr);
}

uint64_t ssfl_execve_common(uint64_t upath, uint64_t argv, uint64_t envp)
{
    /* Linux 动态 ELF：ld.so 作为解释器，argv = [ld.so, target, args...] */
    uint64_t arena = 0;
    if (upath != 0) {
        char vpath[kPathMax];
        if (ssfl_user_cstr(vpath, sizeof(vpath), upath) < 0)
            return (uint64_t)(int64_t)-EFAULT;
        ssfl_elf_aux_info probe;
        bool _dyn = ssfl_elf_probe(vpath, &probe) && probe.has_interp;
        if (!ssfl_streq(vpath, "/mp/linux_ld.so") && _dyn) {
            arena = ssfl_user_arena_alloc(2u);
            if (!arena) return (uint64_t)(int64_t)-ENOMEM;
            const uint64_t u_argv = arena;
            const uint64_t u_envp = arena + 0x800u;
            const uint64_t u_ld   = arena + 0x1000u;
            const uint64_t u_tgt  = arena + 0x1200u;
            const uint64_t u_envs = arena + 0x1400u;
            /* 临时用户页只承载本次 sys_load 的参数，返回后立即解映射，
               不覆盖调用者仍然存活的栈或堆数据。 */
            if (!ssfl_copy_to_user(u_ld, "/mp/linux_ld.so", 16)) {
                ssfl_user_arena_free(arena);
                return (uint64_t)(int64_t)-EFAULT;
            }
            uint32_t vlen = (uint32_t)ssfl_strlen(vpath) + 1u;
            if (!ssfl_copy_to_user(u_tgt, vpath, vlen)) {
                ssfl_user_arena_free(arena);
                return (uint64_t)(int64_t)-EFAULT;
            }
            if (!ssfl_copy_to_user(u_envs, "LD_LIBRARY_PATH=/mp", 20)) {
                ssfl_user_arena_free(arena);
                return (uint64_t)(int64_t)-EFAULT;
            }
            uint64_t nargv[256];
            uint32_t argc = 0;
            nargv[argc++] = u_ld;
            nargv[argc++] = u_tgt;
            if (argv) {
                for (uint32_t i = 0; i < 240u; i++) {
                    uint64_t p = 0;
                    if (!ssfl_copy_from_user(&p, argv + (uint64_t)i * 8u, 8u)) break;
                    if (p == 0) break;
                    if (i == 0u) continue;  /* argv[0] 由 ld.so+target 取代 */
                    nargv[argc++] = p;
                }
            }
            nargv[argc] = 0;
            if (!ssfl_copy_to_user(u_argv, nargv, (uint64_t)(argc + 1u) * 8u)) {
                ssfl_user_arena_free(arena);
                return (uint64_t)(int64_t)-EFAULT;
            }
            uint64_t nenvp[256];
            uint32_t envc = 0;
            nenvp[envc++] = u_envs;
            if (envp) {
                for (uint32_t i = 0; i < 240u; i++) {
                    uint64_t p = 0;
                    if (!ssfl_copy_from_user(&p, envp + (uint64_t)i * 8u, 8u)) break;
                    if (p == 0) break;
                    nenvp[envc++] = p;
                }
            }
            nenvp[envc] = 0;
            if (!ssfl_copy_to_user(u_envp, nenvp, (uint64_t)(envc + 1u) * 8u)) {
                ssfl_user_arena_free(arena);
                return (uint64_t)(int64_t)-EFAULT;
            }
            upath = u_ld;
            argv  = u_argv;
            envp  = u_envp;
        }
    }
    uint64_t r = sys_load(upath, argv, envp, 0, 0, 0, nullptr);
    char load_vpath[kPathMax];
    bool got_vpath = upath != 0 &&
                     ssfl_user_cstr(load_vpath, sizeof(load_vpath), upath) >= 0;
    if (arena) ssfl_user_arena_free(arena);
    if ((int64_t)r < 0) return r;
    int32_t child = (int32_t)r;
    if (got_vpath) ssfl_auxv_finalize_child(child, load_vpath);
    uint64_t lr = sys_launch((uint64_t)child, 0, 0, 0, 0, 0, nullptr);
    if ((int64_t)lr < 0) return lr;
    for (;;) {
        int32_t cpid = 0, code = 0;
        if (Schedule::ConsumeChildExitEvent(&cpid, &code)) {
            if (cpid == child) {
                Schedule::Exit(code & 0xff);
                return 0;
            }
        } else {
            Schedule::Yield();
        }
    }
}

uint64_t ssfl_clone_common(uint64_t flags, uint64_t stack,
                                  uint64_t ptid, uint64_t ctid, uint64_t tls,
                                  void *frame)
{
    (void)flags; (void)ptid; (void)ctid; (void)tls;
    /* glibc posix_spawn 走 clone(CLONE_VM|CLONE_VFORK) + 子进程 execve。
       SSFL 不做共享地址空间线程：按 fork 复制地址空间并让子进程从调用方
       给的新栈返回，子进程紧接着 execve 重装镜像，语义对 spawn 足够。 */
    return ssfl_fork_impl(frame, stack);
}

/* 原生行 402：通用外部工具启动入口。
 *  tool_id=0 GCC 工具链；tool_id=1 linuxgui_demo；
 *  tool_id=2/3 X11/Wayland 服务端；tool_id=4/5 X11/Wayland 客户端。
 *  桌面只发通用请求；解释器路径、参数与环境变量全部由 SSFL 负责，
 *  主项目无需认识 Linux ABI 或 /mp/linux_ld.so。 */
static const char *const kToolExe[6] = {
    "/mp/gcc",          /* 0 经 ld.so 拉起，exe 记录为 gcc */
    "/mp/linuxgui_demo",
    "/mp/x11_server",
    "/mp/wayland_server",
    "/mp/x11_demo",
    "/mp/wayland_demo",
};

extern "C" uint64_t ssfl_launch_tool_entry(uint64_t tool_id, uint64_t a1,
                                           uint64_t a2, uint64_t a3,
                                           uint64_t a4, uint64_t a5,
                                           void *frame)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)frame;
    if (!ssfl_ready()) return (uint64_t)(int64_t)-ENOSYS;
    if (tool_id > 5u) return (uint64_t)(int64_t)-EINVAL;
    proc_t *caller = Schedule::this_proc();
    if (!caller || !caller->pagemap) return (uint64_t)(int64_t)-ESRCH;

    uint64_t arena = ssfl_user_arena_alloc(2u);
    if (!arena) return (uint64_t)(int64_t)-ENOMEM;
    const uint64_t u_argv = arena;
    const uint64_t u_envp = arena + 0x800u;
    const uint64_t u_ld   = arena + 0x1000u;
    const uint64_t u_arg2 = arena + 0x1040u;
    const bool tool_is_gcc = tool_id == 0u;
    const char *prog_path = tool_is_gcc ? "/mp/linux_ld.so" : kToolExe[tool_id];
    const char *exe_path  = kToolExe[tool_id];
    if (!ssfl_copy_to_user(u_ld, prog_path,
                           (uint32_t)ssfl_strlen(prog_path) + 1u)) {
        ssfl_user_arena_free(arena);
        return (uint64_t)(int64_t)-EFAULT;
    }

    uint64_t argv_va[32];
    uint32_t argc = 0;
    uint64_t str_cur = arena + 0x1100u;

    if (tool_is_gcc) {
        if (!ssfl_copy_to_user(u_arg2, "/mp/gcc", 8)) {
            ssfl_user_arena_free(arena);
            return (uint64_t)(int64_t)-EFAULT;
        }
        argv_va[argc++] = u_ld;
        argv_va[argc++] = u_arg2;
        static const char *const tool_args[] = {
            "-B/mp/", "-O0", "-nostdinc", "-nostdlib", "-static", "-no-pie",
            "-fno-stack-protector", "-o", "/mp/hello_linux", "/mp/gcc_hello.c",
            nullptr
        };
        for (uint32_t i = 0; tool_args[i]; i++) {
            uint32_t len = (uint32_t)ssfl_strlen(tool_args[i]) + 1u;
            if (argc + 1u >= 32u ||
                !ssfl_copy_to_user(str_cur, tool_args[i], len)) {
                ssfl_user_arena_free(arena);
                return (uint64_t)(int64_t)(argc + 1u >= 32u ? -E2BIG : -EFAULT);
            }
            argv_va[argc++] = str_cur;
            str_cur += (len + 15u) & ~15u;
        }
    } else {
        /* 静态 ET_EXEC 直接由 sys_load 装载，不套 ld.so 解释器（与 execve
           对无 PT_INTERP 的 ELF 的处理一致）。 */
        argv_va[argc++] = u_ld;
    }
    argv_va[argc++] = 0u;
    if (!ssfl_copy_to_user(u_argv, argv_va, (uint64_t)argc * 8u)) {
        ssfl_user_arena_free(arena);
        return (uint64_t)(int64_t)-EFAULT;
    }

    uint64_t envp_va[12];
    uint32_t envc = 0;
    static const char *const tool_env[] = {
        "LD_LIBRARY_PATH=/mp", "HOME=/mp", "PATH=/mp", "TMPDIR=/mp",
        "DISPLAY=:0", "WAYLAND_DISPLAY=wayland-0", "XDG_RUNTIME_DIR=/tmp",
        nullptr
    };
    for (uint32_t i = 0; tool_env[i]; i++) {
        uint32_t len = (uint32_t)ssfl_strlen(tool_env[i]) + 1u;
        if (!ssfl_copy_to_user(str_cur, tool_env[i], len)) {
            ssfl_user_arena_free(arena);
            return (uint64_t)(int64_t)-EFAULT;
        }
        envp_va[envc++] = str_cur;
        str_cur += (len + 15u) & ~15u;
    }
    envp_va[envc++] = 0u;
    if (!ssfl_copy_to_user(u_envp, envp_va, (uint64_t)envc * 8u)) {
        ssfl_user_arena_free(arena);
        return (uint64_t)(int64_t)-EFAULT;
    }

    uint32_t saved_eco = caller->eco;
    /* 同 400 端口：eco=1 只在调用线程上生效（线程级覆盖），不改 proc->eco，
       避免同进程其它线程在 sys_load 窗口内把原生 syscall 路由到 Linux 行。 */
    thread_t *self = Schedule::this_thread();
    uint32_t saved_ov = self ? self->eco_override : 0u;
    if (self) self->eco_override = KMOD_ECO_EXTERNAL + 1u;
    uint64_t loaded = sys_load(u_ld, u_argv, u_envp, 0, 0, 0, nullptr);
    if (self) self->eco_override = saved_ov;
    (void)saved_eco;
    ssfl_user_arena_free(arena);
    if ((int64_t)loaded < 0) return loaded;
    int32_t child = (int32_t)loaded;
    ssfl_auxv_finalize_child(child, prog_path);
    {
        ssfl_proc_state *cp = nullptr;
        uint64_t fl = ssfl_lock();
        cp = ssfl_proc_find_locked(child, true);
        if (cp) {
            ssfl_strcpy_cap(cp->exe_path, sizeof(cp->exe_path), exe_path);
            cp->exe_len = (uint32_t)ssfl_strlen(cp->exe_path);
        }
        ssfl_unlock(fl);
    }
    uint64_t launched = sys_launch((uint64_t)child, 0, 0, 0, 0, 0, nullptr);
    if ((int64_t)launched < 0) return launched;
    return (uint64_t)child;
}
