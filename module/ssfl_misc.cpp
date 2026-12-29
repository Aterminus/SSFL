// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 杂项系统调用：时间、定时器、身份与作业控制、能力、调度、
 * 进程扩展、密钥环、主机名及文件系统辅助。 */
#include "ssfl_internal.h"

namespace {

constexpr uint32_t kAtEmptyPath = 0x1000u;
constexpr uint32_t kAtSymlinkNofollow = 0x100u;
constexpr uint32_t kTimerAbstime = 1u;
constexpr uint32_t kWNohang = 1u;
constexpr uint32_t kWStopped = 2u;
constexpr uint32_t kWExited = 4u;
constexpr uint32_t kWContinued = 8u;
constexpr uint32_t kNowait = 0x01000000u;

struct misc_itimerval {
    struct ssfl_timeval it_interval;
    struct ssfl_timeval it_value;
};

struct misc_itimerspec {
    struct ssfl_timespec it_interval;
    struct ssfl_timespec it_value;
};

struct misc_proc_extra {
    int32_t used;
    int32_t pid;
    int32_t nice;
    int32_t sched_policy;
    int32_t sched_prio;
};
misc_proc_extra g_proc_extra[kMaxProc];

struct misc_itimer {
    int32_t armed;
    int32_t pid;
    uint64_t interval_ms;
    uint64_t next_ms;
};
misc_itimer g_itimer[3];

struct misc_ptimer {
    int32_t used;
    int32_t pid;
    int32_t clockid;
    int32_t notify;
    int32_t signo;
    uint64_t sigev_value;
    int32_t armed;
    uint64_t interval_ms;
    uint64_t next_ms;
    uint64_t overrun;
};
misc_ptimer g_ptimer[16];

struct misc_key {
    int32_t used;
    int32_t revoked;
    uint32_t serial;
    char type[32];
    char desc[64];
    uint32_t plen;
    uint8_t payload[256];
};
misc_key g_keys[64];
uint32_t g_next_key_serial = 1000u;

uint32_t g_hostname_len = 6u;
char g_hostname[65] = "skyline";
uint32_t g_domain_len = 0u;
char g_domainname[65];

struct misc_pidfd_map {
    int32_t obj_id;
    int32_t pid;
};
misc_pidfd_map g_pidfd_map[32];
int32_t g_flock_fd[kMaxFd];
uint8_t g_flock_ty[kMaxFd];

misc_proc_extra *proc_extra(int32_t pid)
{
    int32_t slot = pid % kMaxProc;
    if (slot < 0) slot += kMaxProc;
    misc_proc_extra *e = &g_proc_extra[slot];
    if (e->used && e->pid == pid) return e;
    if (!e->used) {
        ssfl_memset(e, 0, sizeof(*e));
        e->used = 1;
        e->pid = pid;
        e->sched_policy = 0;
        return e;
    }
    /* 槽冲突时按顺序找空槽，找不到就覆盖同槽。 */
    for (int32_t i = 0; i < kMaxProc; i++) {
        if (!g_proc_extra[i].used || g_proc_extra[i].pid == pid) {
            ssfl_memset(&g_proc_extra[i], 0, sizeof(g_proc_extra[i]));
            g_proc_extra[i].used = 1;
            g_proc_extra[i].pid = pid;
            return &g_proc_extra[i];
        }
    }
    ssfl_memset(e, 0, sizeof(*e));
    e->used = 1;
    e->pid = pid;
    return e;
}

uint64_t mono_now_ms(void) { return ssfl_now_ms(); }

uint64_t real_now_ms(void)
{
    return ssfl_rtc_unix() * 1000u + (ssfl_now_ms() % 1000u);
}

uint64_t clock_now_ms(int32_t clkid)
{
    if (clkid == 0 || clkid == 4 || clkid == 8 || clkid == 9 || clkid == 10 ||
        clkid == 11)
        return real_now_ms();
    return mono_now_ms();
}

int64_t timespec_to_ms(const ssfl_timespec &ts, bool *bad)
{
    *bad = false;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000ll) {
        *bad = true;
        return 0;
    }
    return ts.tv_sec * 1000ll + (ts.tv_nsec + 999999ll) / 1000000ll;
}

void ms_to_timespec(uint64_t ms, ssfl_timespec *ts)
{
    ts->tv_sec = (int64_t)(ms / 1000u);
    ts->tv_nsec = (int64_t)((ms % 1000u) * 1000000u);
}

int32_t key_find_locked(const char *type, const char *desc)
{
    for (int32_t i = 0; i < 64; i++) {
        if (g_keys[i].used && ssfl_streq(g_keys[i].type, type) &&
            ssfl_streq(g_keys[i].desc, desc))
            return i;
    }
    return -1;
}

int32_t key_find_serial_locked(uint32_t serial)
{
    for (int32_t i = 0; i < 64; i++)
        if (g_keys[i].used && g_keys[i].serial == serial) return i;
    return -1;
}

int32_t ptimer_slot(int32_t id)
{
    if (id < 0 || id >= 16) return -1;
    if (!g_ptimer[id].used) return -1;
    return id;
}

int32_t pidfd_lookup(uint64_t ufd, int32_t *pid_out)
{
    int32_t fd = (int32_t)ufd;
    ssfl_fd_meta m;
    if (ssfl_fd_snapshot(fd, &m) < 0) return -EBADF;
    if (m.kind != SSFL_VK_EVENTFD) return -EBADF;
    int32_t oid = m.obj_id;
    for (int32_t i = 0; i < 32; i++) {
        if (g_pidfd_map[i].obj_id == oid && g_pidfd_map[i].pid > 0) {
            *pid_out = g_pidfd_map[i].pid;
            return 0;
        }
    }
    return -EBADF;
}

} // namespace

/* ---- 时间与时钟 ---- */
uint64_t ssfl_time_common(uint64_t tloc)
{
    uint64_t sec = ssfl_rtc_unix();
    if (tloc && !ssfl_copy_to_user(tloc, &sec, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    return sec;
}

uint64_t ssfl_settimeofday_common(uint64_t tv, uint64_t tz)
{
    (void)tz;
    if (tv) {
        struct ssfl_timeval t;
        if (!ssfl_copy_from_user(&t, tv, sizeof(t)))
            return (uint64_t)(int64_t)-EFAULT;
        if (t.tv_usec < 0 || t.tv_usec >= 1000000ll)
            return (uint64_t)(int64_t)-EINVAL;
    }
    /* 内核 RTC 只读，实时时钟保持单调推进；合法调用返回成功。 */
    return 0;
}

uint64_t ssfl_clock_settime_common(uint64_t clkid, uint64_t tp)
{
    if (!tp) return (uint64_t)(int64_t)-EFAULT;
    if (clkid == 2 || clkid == 3) return (uint64_t)(int64_t)-EINVAL;
    if (clkid > 11u) return (uint64_t)(int64_t)-EINVAL;
    ssfl_timespec ts;
    if (!ssfl_copy_from_user(&ts, tp, sizeof(ts)))
        return (uint64_t)(int64_t)-EFAULT;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000ll)
        return (uint64_t)(int64_t)-EINVAL;
    return 0;
}

uint64_t ssfl_adjtimex_common(uint64_t tx)
{
    if (!tx) return (uint64_t)(int64_t)-EFAULT;
    uint8_t buf[208];
    if (!ssfl_copy_from_user(buf, tx, sizeof(buf)))
        return (uint64_t)(int64_t)-EFAULT;
    uint32_t modes = 0;
    ssfl_memcpy(&modes, buf, 4u);
    if (modes & ~0x00007fffu) return (uint64_t)(int64_t)-EINVAL;
    /* 返回当前时钟状态 TIME_OK=0，tick 固定 10000（USER_HZ）。 */
    uint8_t out[208];
    ssfl_memset(out, 0, sizeof(out));
    /* struct timex：status 在 40，constant 在 48，tick 在 88。 */
    ssfl_wr32(out + 40, 0);
    ssfl_wr64(out + 88, 10000ull);
    if (!ssfl_copy_to_user(tx, out, sizeof(out)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_clock_adjtime_common(uint64_t clkid, uint64_t tx)
{
    if (clkid != 0 && clkid != 1 && clkid != 4 && clkid != 6 && clkid != 8 &&
        clkid != 9)
        return (uint64_t)(int64_t)-EINVAL;
    return ssfl_adjtimex_common(tx);
}

/* ---- 进程/真实定时器 ---- */
void ssfl_misc_itimers_tick(void)
{
    uint64_t now = mono_now_ms();
    int32_t sig_pid[8];
    int32_t sig_num[8];
    int32_t sig_cnt = 0;
    int32_t ptim_ids[8];
    int32_t ptim_sig[8];
    uint8_t ptim_info[8][128];
    int32_t ptim_cnt = 0;

    uint64_t fl = ssfl_lock();
    for (int32_t i = 0; i < 3; i++) {
        if (!g_itimer[i].armed) continue;
        if (now < g_itimer[i].next_ms) continue;
        int32_t sig = (i == 0) ? 14 : (i == 1 ? 26 : 27);
        if (g_itimer[i].interval_ms > 0) {
            uint64_t iv = g_itimer[i].interval_ms;
            uint64_t n = g_itimer[i].next_ms + iv;
            while (n <= now) n += iv;
            g_itimer[i].next_ms = n;
        } else {
            g_itimer[i].armed = 0;
        }
        if (g_itimer[i].pid > 0 && sig_cnt < 8) {
            sig_pid[sig_cnt] = g_itimer[i].pid;
            sig_num[sig_cnt] = sig;
            sig_cnt++;
        }
    }
    for (int32_t i = 0; i < 16; i++) {
        if (!g_ptimer[i].used || !g_ptimer[i].armed) continue;
        uint64_t now_c = clock_now_ms(g_ptimer[i].clockid);
        if (now_c < g_ptimer[i].next_ms) continue;
        uint64_t over = 0;
        if (g_ptimer[i].interval_ms > 0) {
            uint64_t iv = g_ptimer[i].interval_ms;
            uint64_t n = g_ptimer[i].next_ms + iv;
            while (n <= now_c) { n += iv; over++; }
            g_ptimer[i].next_ms = n;
        } else {
            g_ptimer[i].armed = 0;
        }
        g_ptimer[i].overrun = over;
        if (g_ptimer[i].notify == 1) continue;
        if (ptim_cnt < 8) {
            ssfl_memset(ptim_info[ptim_cnt], 0, 128u);
            ssfl_wr32(ptim_info[ptim_cnt] + 0, (uint32_t)g_ptimer[i].signo);
            ssfl_wr32(ptim_info[ptim_cnt] + 8, (uint32_t)(int32_t)-2);
            ssfl_wr32(ptim_info[ptim_cnt] + 16, (uint32_t)i);
            ssfl_wr32(ptim_info[ptim_cnt] + 20, (uint32_t)(over & 0xffffffffu));
            ssfl_wr64(ptim_info[ptim_cnt] + 24, g_ptimer[i].sigev_value);
            ptim_ids[ptim_cnt] = g_ptimer[i].pid;
            ptim_sig[ptim_cnt] = g_ptimer[i].signo;
            ptim_cnt++;
        }
    }
    ssfl_unlock(fl);

    for (int32_t i = 0; i < sig_cnt; i++)
        (void)ssfl_signal_send_pid(sig_pid[i], sig_num[i], 0, 0);
    for (int32_t i = 0; i < ptim_cnt; i++) {
        if (ptim_sig[i] > 0 && ptim_sig[i] <= 64)
            (void)ssfl_signal_queue_info(ptim_ids[i], ptim_sig[i], ptim_info[i]);
    }
}

uint64_t ssfl_getitimer_common(uint64_t which, uint64_t cur)
{
    if (which > 2u) return (uint64_t)(int64_t)-EINVAL;
    if (!cur) return (uint64_t)(int64_t)-EFAULT;
    misc_itimerval out;
    ssfl_memset(&out, 0, sizeof(out));
    uint64_t fl = ssfl_lock();
    if (g_itimer[which].armed) {
        uint64_t now = mono_now_ms();
        uint64_t rem = g_itimer[which].next_ms > now
                       ? g_itimer[which].next_ms - now : 0;
        ssfl_timeval tv;
        tv.tv_sec = (int64_t)(rem / 1000u);
        tv.tv_usec = (int64_t)((rem % 1000u) * 1000u);
        ssfl_memcpy(&out.it_value, &tv, sizeof(tv));
        uint64_t iv = g_itimer[which].interval_ms;
        tv.tv_sec = (int64_t)(iv / 1000u);
        tv.tv_usec = (int64_t)((iv % 1000u) * 1000u);
        ssfl_memcpy(&out.it_interval, &tv, sizeof(tv));
    }
    ssfl_unlock(fl);
    if (!ssfl_copy_to_user(cur, &out, sizeof(out)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_setitimer_common(uint64_t which, uint64_t newv, uint64_t oldv)
{
    if (which > 2u) return (uint64_t)(int64_t)-EINVAL;
    if (!newv) return (uint64_t)(int64_t)-EFAULT;
    if (oldv) {
        uint64_t r = ssfl_getitimer_common(which, oldv);
        if ((int64_t)r < 0) return r;
    }
    misc_itimerval nv;
    if (!ssfl_copy_from_user(&nv, newv, sizeof(nv)))
        return (uint64_t)(int64_t)-EFAULT;
    if (nv.it_value.tv_sec < 0 || nv.it_value.tv_usec < 0 ||
        nv.it_value.tv_usec >= 1000000ll || nv.it_interval.tv_sec < 0 ||
        nv.it_interval.tv_usec < 0 || nv.it_interval.tv_usec >= 1000000ll)
        return (uint64_t)(int64_t)-EINVAL;
    uint64_t val_ms = (uint64_t)nv.it_value.tv_sec * 1000u +
                      (uint64_t)nv.it_value.tv_usec / 1000u;
    if (nv.it_value.tv_usec % 1000ll) val_ms++;
    uint64_t iv_ms = (uint64_t)nv.it_interval.tv_sec * 1000u +
                     (uint64_t)nv.it_interval.tv_usec / 1000u;
    int32_t pid = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    g_itimer[which].pid = pid;
    g_itimer[which].interval_ms = iv_ms;
    if (val_ms == 0) {
        g_itimer[which].armed = 0;
    } else {
        g_itimer[which].armed = 1;
        g_itimer[which].next_ms = mono_now_ms() + val_ms;
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_alarm_common(uint64_t seconds)
{
    int32_t pid = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    uint64_t old_rem = 0;
    if (g_itimer[0].armed) {
        uint64_t now = mono_now_ms();
        uint64_t rem = g_itimer[0].next_ms > now ? g_itimer[0].next_ms - now : 0;
        old_rem = (rem + 999u) / 1000u;
    }
    if (seconds == 0) {
        g_itimer[0].armed = 0;
        g_itimer[0].interval_ms = 0;
    } else {
        g_itimer[0].armed = 1;
        g_itimer[0].pid = pid;
        g_itimer[0].interval_ms = 0;
        g_itimer[0].next_ms = mono_now_ms() + seconds * 1000u;
    }
    ssfl_unlock(fl);
    return old_rem;
}

/* ---- POSIX 定时器 ---- */
uint64_t ssfl_timer_create_common(uint64_t clkid, uint64_t sevp, uint64_t tidp)
{
    if (!sevp || !tidp) return (uint64_t)(int64_t)-EFAULT;
    if (clkid > 11u || clkid == 2 || clkid == 3)
        return (uint64_t)(int64_t)-EINVAL;
    uint8_t se[24];
    if (!ssfl_copy_from_user(se, sevp, sizeof(se)))
        return (uint64_t)(int64_t)-EFAULT;
    int32_t notify = 0, signo = 0;
    uint64_t value = 0;
    ssfl_memcpy(&value, se, 8u);
    ssfl_memcpy(&signo, se + 8, 4u);
    ssfl_memcpy(&notify, se + 12, 4u);
    if (notify != 0 && notify != 1 && notify != 4)
        return (uint64_t)(int64_t)-EINVAL;
    if (notify != 1 && (signo < 1 || signo > 64))
        return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (int32_t i = 0; i < 16; i++)
        if (!g_ptimer[i].used) { id = i; break; }
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EAGAIN; }
    ssfl_memset(&g_ptimer[id], 0, sizeof(g_ptimer[id]));
    g_ptimer[id].used = 1;
    g_ptimer[id].pid = pid;
    g_ptimer[id].clockid = (int32_t)clkid;
    g_ptimer[id].notify = notify;
    g_ptimer[id].signo = signo;
    g_ptimer[id].sigev_value = value;
    ssfl_unlock(fl);
    int32_t out_id = id;
    if (!ssfl_copy_to_user(tidp, &out_id, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_timer_settime_common(uint64_t tid, uint64_t flags, uint64_t newv,
                                   uint64_t oldv)
{
    if (flags & ~(uint64_t)kTimerAbstime) return (uint64_t)(int64_t)-EINVAL;
    if (!newv) return (uint64_t)(int64_t)-EFAULT;
    int32_t id = ptimer_slot((int32_t)tid);
    if (id < 0) return (uint64_t)(int64_t)-EINVAL;
    if (oldv) {
        uint64_t r = ssfl_timer_gettime_common(tid, oldv);
        if ((int64_t)r < 0) return r;
    }
    misc_itimerspec nv;
    if (!ssfl_copy_from_user(&nv, newv, sizeof(nv)))
        return (uint64_t)(int64_t)-EFAULT;
    bool bad = false;
    int64_t val_ms = timespec_to_ms(nv.it_value, &bad);
    if (bad) return (uint64_t)(int64_t)-EINVAL;
    int64_t iv_ms = timespec_to_ms(nv.it_interval, &bad);
    if (bad) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    misc_ptimer *p = &g_ptimer[id];
    p->interval_ms = (uint64_t)iv_ms;
    if (val_ms == 0) {
        p->armed = 0;
        p->next_ms = 0;
    } else {
        p->armed = 1;
        if (flags & kTimerAbstime) p->next_ms = (uint64_t)val_ms;
        else p->next_ms = clock_now_ms(p->clockid) + (uint64_t)val_ms;
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_timer_gettime_common(uint64_t tid, uint64_t cur)
{
    if (!cur) return (uint64_t)(int64_t)-EFAULT;
    int32_t id = ptimer_slot((int32_t)tid);
    if (id < 0) return (uint64_t)(int64_t)-EINVAL;
    misc_itimerspec out;
    ssfl_memset(&out, 0, sizeof(out));
    uint64_t fl = ssfl_lock();
    misc_ptimer *p = &g_ptimer[id];
    if (p->armed) {
        uint64_t now = clock_now_ms(p->clockid);
        uint64_t rem = p->next_ms > now ? p->next_ms - now : 0;
        ms_to_timespec(rem, &out.it_value);
        ms_to_timespec(p->interval_ms, &out.it_interval);
    }
    ssfl_unlock(fl);
    if (!ssfl_copy_to_user(cur, &out, sizeof(out)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_timer_getoverrun_common(uint64_t tid)
{
    int32_t id = ptimer_slot((int32_t)tid);
    if (id < 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    uint64_t over = g_ptimer[id].overrun;
    g_ptimer[id].overrun = 0;
    ssfl_unlock(fl);
    return over;
}

uint64_t ssfl_timer_delete_common(uint64_t tid)
{
    int32_t id = ptimer_slot((int32_t)tid);
    if (id < 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    g_ptimer[id].used = 0;
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_clock_nanosleep_common(uint64_t clkid, uint64_t flags,
                                     uint64_t req, uint64_t rem)
{
    if (flags & ~0xffffffffull) return (uint64_t)(int64_t)-EINVAL;
    if (clkid > 11u && clkid != 0xffffffffu) return (uint64_t)(int64_t)-EINVAL;
    if (!req) return (uint64_t)(int64_t)-EFAULT;
    ssfl_timespec ts;
    if (!ssfl_copy_from_user(&ts, req, sizeof(ts)))
        return (uint64_t)(int64_t)-EFAULT;
    bool bad = false;
    uint64_t want_ms = (uint64_t)timespec_to_ms(ts, &bad);
    if (bad) return (uint64_t)(int64_t)-EINVAL;
    if (flags & kTimerAbstime) {
        if (clkid == 1u || clkid == 6u || clkid == 7u) {
            uint64_t now = mono_now_ms();
            want_ms = want_ms > now ? want_ms - now : 0;
        } else {
            uint64_t now = real_now_ms();
            want_ms = want_ms > now ? want_ms - now : 0;
        }
    }
    if (want_ms > 0) Schedule::Sleep(want_ms);
    else Schedule::Yield();
    (void)rem;
    return 0;
}

/* ---- 身份与作业控制 ---- */
uint64_t ssfl_setuid_common(uint64_t uid)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    uint32_t u = (uint32_t)uid;
    if (p->euid == 0) {
        p->uid = p->euid = p->suid = p->fsuid = u;
    } else if (u == p->uid || u == p->suid) {
        p->euid = p->fsuid = u;
    } else {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EPERM;
    }
    ssfl_cred_commit(p);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_setgid_common(uint64_t gid)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    uint32_t g = (uint32_t)gid;
    if (p->euid == 0) {
        p->gid = p->egid = p->sgid = p->fsgid = g;
    } else if (g == p->gid || g == p->sgid) {
        p->egid = p->fsgid = g;
    } else {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EPERM;
    }
    ssfl_cred_commit(p);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_setreuid_common(uint64_t ruid_raw, uint64_t euid_raw)
{
    int32_t ruid = (int32_t)ruid_raw, euid = (int32_t)euid_raw;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    if (p->euid != 0) {
        if (ruid != -1 && (uint32_t)ruid != p->uid && (uint32_t)ruid != p->euid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
        if (euid != -1 && (uint32_t)euid != p->uid && (uint32_t)euid != p->euid &&
            (uint32_t)euid != p->suid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
    }
    if (ruid != -1) p->uid = (uint32_t)ruid;
    if (euid != -1) p->euid = (uint32_t)euid;
    if (ruid != -1 || euid != -1) p->suid = p->euid;
    p->fsuid = p->euid;
    ssfl_cred_commit(p);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_setregid_common(uint64_t rgid_raw, uint64_t egid_raw)
{
    int32_t rgid = (int32_t)rgid_raw, egid = (int32_t)egid_raw;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    if (p->euid != 0) {
        if (rgid != -1 && (uint32_t)rgid != p->gid && (uint32_t)rgid != p->egid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
        if (egid != -1 && (uint32_t)egid != p->gid && (uint32_t)egid != p->egid &&
            (uint32_t)egid != p->sgid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
    }
    if (rgid != -1) p->gid = (uint32_t)rgid;
    if (egid != -1) p->egid = (uint32_t)egid;
    if (rgid != -1 || egid != -1) p->sgid = p->egid;
    p->fsgid = p->egid;
    ssfl_cred_commit(p);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_setresuid_common(uint64_t r_raw, uint64_t e_raw, uint64_t s_raw)
{
    int32_t r = (int32_t)r_raw, e = (int32_t)e_raw, s = (int32_t)s_raw;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    if (p->euid != 0) {
        if (r != -1 && (uint32_t)r != p->uid && (uint32_t)r != p->euid &&
            (uint32_t)r != p->suid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
        if (e != -1 && (uint32_t)e != p->uid && (uint32_t)e != p->euid &&
            (uint32_t)e != p->suid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
        if (s != -1 && (uint32_t)s != p->uid && (uint32_t)s != p->euid &&
            (uint32_t)s != p->suid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
    }
    if (r != -1) p->uid = (uint32_t)r;
    if (e != -1) p->euid = (uint32_t)e;
    if (s != -1) p->suid = (uint32_t)s;
    else if (r != -1 || e != -1) p->suid = p->euid;
    p->fsuid = p->euid;
    ssfl_cred_commit(p);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_setresgid_common(uint64_t r_raw, uint64_t e_raw, uint64_t s_raw)
{
    int32_t r = (int32_t)r_raw, e = (int32_t)e_raw, s = (int32_t)s_raw;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    if (p->euid != 0) {
        if (r != -1 && (uint32_t)r != p->gid && (uint32_t)r != p->egid &&
            (uint32_t)r != p->sgid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
        if (e != -1 && (uint32_t)e != p->gid && (uint32_t)e != p->egid &&
            (uint32_t)e != p->sgid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
        if (s != -1 && (uint32_t)s != p->gid && (uint32_t)s != p->egid &&
            (uint32_t)s != p->sgid) {
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM;
        }
    }
    if (r != -1) p->gid = (uint32_t)r;
    if (e != -1) p->egid = (uint32_t)e;
    if (s != -1) p->sgid = (uint32_t)s;
    else if (r != -1 || e != -1) p->sgid = p->egid;
    p->fsgid = p->egid;
    ssfl_cred_commit(p);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_getresgid_common(uint64_t r, uint64_t e, uint64_t s)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    if (!r || !e || !s) return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    ssfl_cred_sync_from_kernel(p);
    uint32_t rg = p ? p->gid : 0, eg = p ? p->egid : 0, sg = p ? p->sgid : 0;
    ssfl_unlock(fl);
    if (!ssfl_copy_to_user(r, &rg, 4u) || !ssfl_copy_to_user(e, &eg, 4u) ||
        !ssfl_copy_to_user(s, &sg, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_setfsuid_common(uint64_t uid_raw)
{
    int32_t uid = (int32_t)uid_raw;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    uint32_t old = p->fsuid;
    if (p->euid == 0 || (uint32_t)uid == p->uid || (uint32_t)uid == p->euid ||
        (uint32_t)uid == p->suid || (uint32_t)uid == p->fsuid) {
        p->fsuid = (uint32_t)uid;
        ssfl_cred_commit(p);
    }
    ssfl_unlock(fl);
    return old;
}

uint64_t ssfl_setfsgid_common(uint64_t gid_raw)
{
    int32_t gid = (int32_t)gid_raw;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    uint32_t old = p->fsgid;
    if (p->euid == 0 || (uint32_t)gid == p->gid || (uint32_t)gid == p->egid ||
        (uint32_t)gid == p->sgid || (uint32_t)gid == p->fsgid) {
        p->fsgid = (uint32_t)gid;
        ssfl_cred_commit(p);
    }
    ssfl_unlock(fl);
    return old;
}

uint64_t ssfl_getuid_common(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return 0;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    ssfl_cred_sync_from_kernel(p);
    uint32_t v = p ? p->uid : 0;
    ssfl_unlock(fl);
    return v;
}

uint64_t ssfl_geteuid_common(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return 0;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    ssfl_cred_sync_from_kernel(p);
    uint32_t v = p ? p->euid : 0;
    ssfl_unlock(fl);
    return v;
}

uint64_t ssfl_getgid_common(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return 0;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    ssfl_cred_sync_from_kernel(p);
    uint32_t v = p ? p->gid : 0;
    ssfl_unlock(fl);
    return v;
}

uint64_t ssfl_getegid_common(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return 0;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    ssfl_cred_sync_from_kernel(p);
    uint32_t v = p ? p->egid : 0;
    ssfl_unlock(fl);
    return v;
}

uint64_t ssfl_setpgid_common(uint64_t pid_raw, uint64_t pgid_raw)
{
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    int32_t pid = (int32_t)pid_raw;
    int32_t pgid = (int32_t)pgid_raw;
    if (pid == 0) pid = me;
    if (pgid < 0 || pid < 0) return (uint64_t)(int64_t)-EINVAL;
    if (pid != me) {
        proc_t *self = Schedule::this_proc();
        if (!self || !self->parent || (int32_t)self->parent->id != pid)
            return (uint64_t)(int64_t)-ESRCH;
    }
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESRCH; }
    if (p->sid == p->pid) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM; }
    p->pgid = (pgid == 0) ? pid : pgid;
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_getpgid_common(uint64_t pid_raw)
{
    int32_t me = ssfl_cur_pid();
    int32_t pid = (int32_t)pid_raw;
    if (pid == 0) pid = me;
    if (pid < 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESRCH; }
    int32_t pg = p->pgid ? p->pgid : p->pid;
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)pg;
}

uint64_t ssfl_setsid_common(void)
{
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(me, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    if (p->pgid == me) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM; }
    p->sid = me;
    p->pgid = me;
    ssfl_unlock(fl);
    return (uint64_t)me;
}

uint64_t ssfl_getsid_common(uint64_t pid_raw)
{
    int32_t me = ssfl_cur_pid();
    int32_t pid = (int32_t)pid_raw;
    if (pid == 0) pid = me;
    if (pid < 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESRCH; }
    int32_t sid = p->sid ? p->sid : p->pid;
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)sid;
}

/* ---- 能力、调度、优先级 ---- */
uint64_t ssfl_getgroups_common2(uint64_t size, uint64_t list)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    if (size > kSsflCredMaxGroups) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    if (size == 0) {
        /* getgroups(0, NULL) 返回附加组数量。 */
        uint32_t n = p->ngroups;
        ssfl_unlock(fl);
        return (uint64_t)n;
    }
    if (!list) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT; }
    if (size < p->ngroups) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    uint32_t local[kSsflCredMaxGroups];
    for (uint32_t i = 0; i < kSsflCredMaxGroups; i++) local[i] = p->groups[i];
    ssfl_unlock(fl);
    if (!ssfl_copy_to_user(list, local, (uint64_t)p->ngroups * 4u))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_setgroups_common(uint64_t size, uint64_t list)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    if (size > kSsflCredMaxGroups) return (uint64_t)(int64_t)-EINVAL;
    if (size && !list) return (uint64_t)(int64_t)-EFAULT;
    uint32_t new_groups[kSsflCredMaxGroups];
    ssfl_memset(new_groups, 0, sizeof(new_groups));
    for (uint64_t i = 0; i < size; i++) {
        if (!ssfl_copy_from_user(&new_groups[i], list + i * 4u, 4u))
            return (uint64_t)(int64_t)-EFAULT;
    }
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    ssfl_cred_sync_from_kernel(p);
    if (p->euid != 0) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EPERM;
    }
    p->ngroups = (uint32_t)size;
    for (uint32_t i = 0; i < kSsflCredMaxGroups; i++) p->groups[i] = new_groups[i];
    ssfl_cred_commit(p);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_capget_common(uint64_t hdr, uint64_t data)
{
    if (!hdr || !data) return (uint64_t)(int64_t)-EFAULT;
    uint32_t ver = 0;
    int32_t pid = 0;
    if (!ssfl_copy_from_user(&ver, hdr, 4u) ||
        !ssfl_copy_from_user(&pid, hdr + 4u, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    if (ver != 0x20080522u && ver != 0x19980330u && ver != 0x20071026u)
        return (uint64_t)(int64_t)-EINVAL;
    int32_t cur = ssfl_cur_pid();
    uint32_t eff = 0xffffffffu, prm = 0x1ffu, inh = 0u;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(cur, true);
    if (p) { eff = p->cap_eff; prm = p->cap_prm; inh = p->cap_inh; }
    ssfl_unlock(fl);
    /* 两套能力集（root/non-root）在本模块模型下填同一组本地位。 */
    uint32_t caps[6];
    caps[0] = eff; caps[1] = prm; caps[2] = inh;
    caps[3] = eff; caps[4] = prm; caps[5] = inh;
    uint64_t n = (ver == 0x19980330u) ? 16u : 24u;
    if (!ssfl_copy_to_user(data, caps, n))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_capset_common(uint64_t hdr, uint64_t data)
{
    if (!hdr || !data) return (uint64_t)(int64_t)-EFAULT;
    uint32_t ver = 0;
    int32_t pid = 0;
    if (!ssfl_copy_from_user(&ver, hdr, 4u) ||
        !ssfl_copy_from_user(&pid, hdr + 4u, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    if (ver != 0x20080522u && ver != 0x19980330u && ver != 0x20071026u)
        return (uint64_t)(int64_t)-EINVAL;
    if (pid != 0 && pid != ssfl_cur_pid()) return (uint64_t)(int64_t)-EPERM;
    uint32_t caps[6];
    uint64_t n = (ver == 0x19980330u) ? 16u : 24u;
    if (!ssfl_copy_from_user(caps, data, n))
        return (uint64_t)(int64_t)-EFAULT;
    int32_t cur = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(cur, true);
    if (p) {
        p->cap_eff = caps[0];
        p->cap_prm = caps[1];
        p->cap_inh = caps[2];
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_sched_setparam_common(uint64_t pid_raw, uint64_t param)
{
    if (!param) return (uint64_t)(int64_t)-EFAULT;
    int32_t pid = (int32_t)pid_raw;
    if (pid == 0) pid = ssfl_cur_pid();
    int32_t prio = 0;
    if (!ssfl_copy_from_user(&prio, param, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    if (prio < 0 || prio > 99) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESRCH; }
    proc_extra(pid)->sched_prio = prio;
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_sched_setscheduler_common(uint64_t pid_raw, uint64_t pol_raw,
                                        uint64_t param)
{
    int32_t pid = (int32_t)pid_raw;
    if (pid == 0) pid = ssfl_cur_pid();
    int32_t policy = (int32_t)pol_raw;
    if (policy < 0 || policy > 6) return (uint64_t)(int64_t)-EINVAL;
    int32_t prio = 0;
    if (param) {
        if (!ssfl_copy_from_user(&prio, param, 4u))
            return (uint64_t)(int64_t)-EFAULT;
    }
    if ((policy == 1 || policy == 2) && (prio < 1 || prio > 99))
        return (uint64_t)(int64_t)-EINVAL;
    if (policy == 0 && prio != 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESRCH; }
    misc_proc_extra *e = proc_extra(pid);
    e->sched_policy = policy;
    e->sched_prio = prio;
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_sched_getscheduler_common(uint64_t pid_raw)
{
    int32_t pid = (int32_t)pid_raw;
    if (pid == 0) pid = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESRCH; }
    int32_t pol = proc_extra(pid)->sched_policy;
    ssfl_unlock(fl);
    return (uint64_t)pol;
}

uint64_t ssfl_sched_priority_max_common(uint64_t pol_raw)
{
    int32_t pol = (int32_t)pol_raw;
    if (pol < 0 || pol > 6) return (uint64_t)(int64_t)-EINVAL;
    if (pol == 1 || pol == 2) return 99u;
    if (pol == 6) return 99u;
    return 0u;
}

uint64_t ssfl_sched_priority_min_common(uint64_t pol_raw)
{
    int32_t pol = (int32_t)pol_raw;
    if (pol < 0 || pol > 6) return (uint64_t)(int64_t)-EINVAL;
    if (pol == 1 || pol == 2) return 1u;
    if (pol == 6) return 1u;
    return 0u;
}

uint64_t ssfl_sched_setaffinity_common(uint64_t pid_raw, uint64_t size,
                                       uint64_t mask)
{
    int32_t pid = (int32_t)pid_raw;
    if (pid == 0) pid = ssfl_cur_pid();
    if (size < 8u) return (uint64_t)(int64_t)-EINVAL;
    if (!mask) return (uint64_t)(int64_t)-EFAULT;
    uint64_t first = 0;
    if (!ssfl_copy_from_user(&first, mask, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    if (size > 8u) {
        for (uint64_t off = 8; off < size && off < 128; off += 8) {
            uint64_t w = 0;
            if (!ssfl_copy_from_user(&w, mask + off, 8u))
                return (uint64_t)(int64_t)-EFAULT;
            if (w) { if (!first) first = 1; }
        }
    }
    if (first == 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_unlock(fl);
    if (!p) return (uint64_t)(int64_t)-ESRCH;
    return 0;
}

uint64_t ssfl_sched_attr_common(uint64_t pid_raw, uint64_t uattr, uint64_t size,
                                bool set)
{
    if (!uattr) return (uint64_t)(int64_t)-EFAULT;
    if (size < 48u) return (uint64_t)(int64_t)-EINVAL;
    if (size > 88u) size = 88u;
    int32_t pid = (int32_t)pid_raw;
    if (pid == 0) pid = ssfl_cur_pid();
    uint8_t attr[88];
    ssfl_memset(attr, 0, sizeof(attr));
    uint64_t copy_n = size > sizeof(attr) ? sizeof(attr) : size;
    if (!ssfl_copy_from_user(attr, uattr, copy_n))
        return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESRCH; }
    misc_proc_extra *e = proc_extra(pid);
    if (set) {
        uint32_t sz = 0, pol = 0, prio = 0;
        ssfl_memcpy(&sz, attr, 4u);
        ssfl_memcpy(&pol, attr + 4, 4u);
        ssfl_memcpy(&prio, attr + 20, 4u);
        if (sz != size) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        if (pol > 6 || prio > 99) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        e->sched_policy = (int32_t)pol;
        e->sched_prio = (int32_t)prio;
        ssfl_unlock(fl);
        return 0;
    }
    ssfl_memset(attr, 0, sizeof(attr));
    {
        uint32_t sz = 48u, pol = (uint32_t)e->sched_policy;
        int32_t nice = e->nice;
        uint32_t prio = (uint32_t)e->sched_prio;
        ssfl_memcpy(attr, &sz, 4u);
        ssfl_memcpy(attr + 4, &pol, 4u);
        ssfl_memcpy(attr + 16, &nice, 4u);
        ssfl_memcpy(attr + 20, &prio, 4u);
    }
    ssfl_unlock(fl);
    uint64_t out_n = size < 48u ? size : 48u;
    if (!ssfl_copy_to_user(uattr, attr, out_n))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_getpriority_common(uint64_t which_raw, uint64_t who_raw)
{
    int32_t which = (int32_t)which_raw;
    int32_t who = (int32_t)who_raw;
    if (which < 0 || which > 2) return (uint64_t)(int64_t)-EINVAL;
    if (which == 0 && who == 0) who = ssfl_cur_pid();
    if (which == 0) {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(who, false);
        if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESRCH; }
        int32_t nice = proc_extra(who)->nice;
        ssfl_unlock(fl);
        return (uint64_t)(20 - nice);
    }
    /* 进程组/用户优先级统一按当前进程返回。 */
    int32_t me = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(me, false);
    int32_t nice = p ? proc_extra(me)->nice : 0;
    ssfl_unlock(fl);
    return (uint64_t)(20 - nice);
}

uint64_t ssfl_setpriority_common(uint64_t which_raw, uint64_t who_raw,
                                 uint64_t prio_raw)
{
    int32_t which = (int32_t)which_raw;
    int32_t who = (int32_t)who_raw;
    int32_t prio = (int32_t)prio_raw;
    if (which < 0 || which > 2) return (uint64_t)(int64_t)-EINVAL;
    if (prio < -20) prio = -20;
    if (prio > 19) prio = 19;
    if (which == 0 && who == 0) who = ssfl_cur_pid();
    if (which != 0) who = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(who, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESRCH; }
    proc_extra(who)->nice = prio;
    ssfl_unlock(fl);
    return 0;
}

/* ---- personality / prctl 扩展 / rlimit ---- */
uint64_t ssfl_personality_common(uint64_t persona)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    uint32_t old = p->personality;
    if ((uint32_t)persona != 0xffffffffu) {
        if ((uint32_t)persona & ~0x00ffffffu) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EINVAL;
        }
        p->personality = (uint32_t)persona;
    }
    ssfl_unlock(fl);
    return old;
}

uint64_t ssfl_prctl_common2(uint64_t opt, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    switch (opt) {
    case 1: { /* PR_SET_PDEATHSIG */
        if (a1 > 64u) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        p->pdeathsig = (int32_t)a1;
        ssfl_unlock(fl);
        return 0;
    }
    case 2: { /* PR_GET_PDEATHSIG */
        int32_t v = p->pdeathsig;
        ssfl_unlock(fl);
        if (a1 && !ssfl_copy_to_user(a1, &v, 4u)) return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    case 3: { uint32_t v = p->dumpable; ssfl_unlock(fl); return v; }
    case 4:
        if (a1 > 1u) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        p->dumpable = (uint32_t)a1;
        ssfl_unlock(fl);
        return 0;
    case 5: case 7: case 9: case 11: case 13: case 21: case 27: case 30:
    case 42: case 46: case 51: case 57: { ssfl_unlock(fl); return 0; }
    case 6: case 8: case 10: case 12: case 14: case 24: case 26: case 28:
    case 29: case 41: case 45: case 52: case 53: case 58: case 65: case 66:
        ssfl_unlock(fl);
        return 0;
    case 15:
        ssfl_unlock(fl);
        return ssfl_prctl_common(opt, a1, a2, a3, a4);
    case 16:
        ssfl_unlock(fl);
        return ssfl_prctl_common(opt, a1, a2, a3, a4);
    case 22: /* PR_SET_SECCOMP */
        if (a1 == 0) { ssfl_unlock(fl); return 0; }
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    case 23: /* PR_CAPBSET_READ */
        ssfl_unlock(fl);
        if (a1 > 40u) return (uint64_t)(int64_t)-EINVAL;
        return 1u;
    case 36: /* PR_SET_CHILD_SUBREAPER */
        p->child_subreaper = a1 ? 1u : 0u;
        ssfl_unlock(fl);
        return 0;
    case 37: { uint32_t v = p->child_subreaper; ssfl_unlock(fl); return v; }
    case 38: /* PR_SET_NO_NEW_PRIVS */
        if (a1 != 0 && a1 != 1) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        p->no_new_privs = (uint32_t)a1;
        ssfl_unlock(fl);
        return 0;
    case 39: { uint32_t v = p->no_new_privs; ssfl_unlock(fl); return v; }
    case 47: { /* PR_CAP_AMBIENT */
        ssfl_unlock(fl);
        if (a1 > 4u) return (uint64_t)(int64_t)-EINVAL;
        if (a1 == 1u) return (a2 <= 40u) ? 0u : (uint64_t)(int64_t)-EINVAL;
        if (a1 == 2u || a1 == 3u) return (a2 <= 40u) ? 0u : (uint64_t)(int64_t)-EINVAL;
        return 0;
    }
    default:
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EINVAL;
    }
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)-EINVAL;
}

uint64_t ssfl_setrlimit_common(uint64_t res, uint64_t rlim)
{
    if (!rlim) return (uint64_t)(int64_t)-EFAULT;
    if (res > 15u) return (uint64_t)(int64_t)-EINVAL;
    ssfl_rlimit rl;
    if (!ssfl_copy_from_user(&rl, rlim, sizeof(rl)))
        return (uint64_t)(int64_t)-EFAULT;
    if (rl.rlim_cur > rl.rlim_max) return (uint64_t)(int64_t)-EINVAL;
    return 0;
}

/* ---- 等待与进程扩展 ---- */
uint64_t ssfl_waitid_common(uint64_t which_raw, uint64_t pid_raw,
                            uint64_t info_ptr, uint64_t options,
                            uint64_t rusage_ptr)
{
    (void)pid_raw;
    int32_t which = (int32_t)which_raw;
    if (which < 0 || which > 3) return (uint64_t)(int64_t)-EINVAL;
    const uint64_t known = 0x0000000fu | 0x01000000u | 0x20000000u |
                           0x40000000u | 0x80000000u;
    if (options & ~known) return (uint64_t)(int64_t)-EINVAL;
    if (!(options & (kWStopped | kWExited | kWContinued)))
        return (uint64_t)(int64_t)-EINVAL;
    int32_t cpid = 0, code = 0;
    bool got = Schedule::ConsumeChildExitEvent(&cpid, &code);
    if (!got) {
        if (options & kWNohang) {
            if (info_ptr) {
                uint8_t zero[128];
                ssfl_memset(zero, 0, sizeof(zero));
                if (!ssfl_copy_to_user(info_ptr, zero, sizeof(zero)))
                    return (uint64_t)(int64_t)-EFAULT;
            }
            return 0;
        }
        for (;;) {
            Schedule::Yield();
            if (Schedule::ConsumeChildExitEvent(&cpid, &code)) { got = true; break; }
        }
    }
    if (!got) return (uint64_t)(int64_t)-ECHILD;
    if (info_ptr) {
        uint8_t si[128];
        ssfl_memset(si, 0, sizeof(si));
        ssfl_wr32(si + 0, 17u);              /* SIGCHLD */
        ssfl_wr32(si + 8, 1u);               /* CLD_EXITED */
        ssfl_wr32(si + 16, (uint32_t)cpid);  /* si_pid */
        ssfl_wr32(si + 20, 0u);              /* si_uid */
        ssfl_wr32(si + 24, (uint32_t)(code & 0xff)); /* si_status */
        if (!ssfl_copy_to_user(info_ptr, si, sizeof(si)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    if (rusage_ptr) {
        uint8_t zero[144];
        ssfl_memset(zero, 0, sizeof(zero));
        if (!ssfl_copy_to_user(rusage_ptr, zero, sizeof(zero)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    return 0;
}

uint64_t ssfl_close_range_common(uint64_t first, uint64_t last, uint64_t flags)
{
    if (first > last) return (uint64_t)(int64_t)-EINVAL;
    if (flags & ~(uint64_t)(2u | 4u)) return (uint64_t)(int64_t)-EINVAL;
    if (last > (uint64_t)(kMaxFd - 1)) last = (uint64_t)(kMaxFd - 1);
    if (flags & 4u) { /* CLOSE_RANGE_CLOEXEC */
        int32_t pid = ssfl_cur_pid();
        if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        if (!p) { ssfl_unlock(fl); return 0; }
        for (uint64_t fd = first; fd <= last; fd++) {
            if (fd < kMaxFd && p->fds[fd].used) p->fds[fd].fd_cloexec = 1;
        }
        ssfl_unlock(fl);
        return 0;
    }
    if (first < 3u) first = 3u;
    for (uint64_t fd = first; fd <= last; fd++)
        (void)ssfl_close_common(fd);
    return 0;
}

uint64_t ssfl_dup3_common(uint64_t oldfd, uint64_t newfd, uint64_t flags)
{
    if ((int32_t)oldfd == (int32_t)newfd) return (uint64_t)(int64_t)-EINVAL;
    if (flags & ~(uint64_t)kLinuxO_CLOEXEC) return (uint64_t)(int64_t)-EINVAL;
    if ((int32_t)newfd < 0 || (int32_t)newfd >= kMaxFd)
        return (uint64_t)(int64_t)-EBADF;
    uint64_t r = ssfl_dup2_common(oldfd, newfd);
    if ((int64_t)r < 0) return r;
    if (flags & kLinuxO_CLOEXEC) {
        int32_t pid = ssfl_cur_pid();
        if (pid >= 0) {
            uint64_t fl = ssfl_lock();
            ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
            ssfl_fd_entry *e = ssfl_fd_locked(p, (int32_t)newfd);
            if (e) e->fd_cloexec = 1;
            ssfl_unlock(fl);
        }
    }
    return r;
}

uint64_t ssfl_execveat_common(uint64_t dirfd_raw, uint64_t path, uint64_t argv,
                              uint64_t envp, uint64_t flags)
{
    if (flags & ~(uint64_t)(kAtEmptyPath | kAtSymlinkNofollow))
        return (uint64_t)(int64_t)-EINVAL;
    if (!path) return (uint64_t)(int64_t)-EFAULT;
    char pbuf[2];
    int32_t pn = ssfl_user_cstr(pbuf, sizeof(pbuf), path);
    if (pn < 0) return (uint64_t)(int64_t)pn;
    bool empty = (pn == 0);
    char vpath[kPathMax];
    int32_t rc = 0;
    if (empty) {
        if (!(flags & kAtEmptyPath)) return (uint64_t)(int64_t)-ENOENT;
        if ((int32_t)dirfd_raw < 0) return (uint64_t)(int64_t)-EBADF;
        ssfl_fd_meta m;
        rc = ssfl_fd_snapshot((int32_t)dirfd_raw, &m);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (m.is_dir) return (uint64_t)(int64_t)-EACCES;
        ssfl_strcpy_cap(vpath, sizeof(vpath), m.vpath);
    } else if ((int32_t)dirfd_raw == kAT_FDCWD) {
        return ssfl_execve_common(path, argv, envp);
    } else {
        ssfl_path_info pi;
        rc = ssfl_resolve_info(path, (int32_t)dirfd_raw, &pi);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (pi.kind == SSFL_VK_VDIR) return (uint64_t)(int64_t)-EACCES;
        if ((flags & kAtSymlinkNofollow) && pi.kind == SSFL_VK_REAL)
            return (uint64_t)(int64_t)-ELOOP;
        ssfl_strcpy_cap(vpath, sizeof(vpath), pi.vpath);
    }
    if (!vpath[0]) return (uint64_t)(int64_t)-ENOENT;
    uint64_t arena = ssfl_mmap_common(0, 4096u, 1u | 2u, 0x02u | 0x20u,
                                      (uint64_t)(int64_t)-1, 0);
    if ((int64_t)arena < 0) return arena;
    size_t len = ssfl_strlen(vpath) + 1u;
    if (len > 4096u ||
        !ssfl_copy_to_user(arena, vpath, len)) {
        (void)ssfl_munmap_common(arena, 4096u);
        return (uint64_t)(int64_t)-EFAULT;
    }
    uint64_t r = ssfl_execve_common(arena, argv, envp);
    (void)ssfl_munmap_common(arena, 4096u);
    return r;
}

uint64_t ssfl_clone3_common(uint64_t uargs, uint64_t size, void *frame)
{
    if (!uargs) return (uint64_t)(int64_t)-EFAULT;
    if (size < 64u) return (uint64_t)(int64_t)-EINVAL;
    if (size > 88u) return (uint64_t)(int64_t)-E2BIG;
    uint8_t ca[88];
    ssfl_memset(ca, 0, sizeof(ca));
    if (!ssfl_copy_from_user(ca, uargs, size))
        return (uint64_t)(int64_t)-EFAULT;
    uint64_t flags = 0, pidfd = 0, child_tid = 0, parent_tid = 0, exit_sig = 0;
    uint64_t stack = 0, stack_size = 0, tls = 0;
    ssfl_memcpy(&flags, ca + 0, 8u);
    ssfl_memcpy(&pidfd, ca + 8, 8u);
    ssfl_memcpy(&child_tid, ca + 16, 8u);
    ssfl_memcpy(&parent_tid, ca + 24, 8u);
    ssfl_memcpy(&exit_sig, ca + 32, 8u);
    ssfl_memcpy(&stack, ca + 40, 8u);
    ssfl_memcpy(&stack_size, ca + 48, 8u);
    ssfl_memcpy(&tls, ca + 56, 8u);
    (void)pidfd;
    if (exit_sig > 64u) return (uint64_t)(int64_t)-EINVAL;
    if ((flags & 0xffull) == 0x11ull) { /* CLONE_THREAD|CLONE_SIGHAND：无共享线程支持 */
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    }
    uint64_t stack_top = stack ? (stack + stack_size) : 0;
    return ssfl_clone_common(flags, stack_top, parent_tid, child_tid, tls, frame);
}

uint64_t ssfl_tkill_tgkill_check(uint64_t tgid, uint64_t tid, uint64_t sig,
                                 bool check_tgid)
{
    if (check_tgid) return ssfl_tgkill_common(tgid, tid, sig);
    return ssfl_tkill_common(tid, sig);
}

uint64_t ssfl_process_vm_common(uint64_t pid_raw, uint64_t local_iov,
                                uint64_t liovcnt, uint64_t remote_iov,
                                uint64_t riovcnt, uint64_t flags,
                                bool write_remote)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    if (liovcnt == 0 || riovcnt == 0 || liovcnt > 128u || riovcnt > 128u)
        return (uint64_t)(int64_t)-EINVAL;
    if (!local_iov || !remote_iov) return (uint64_t)(int64_t)-EFAULT;
    int32_t me = ssfl_cur_pid();
    int32_t pid = (int32_t)pid_raw;
    if (pid != me) {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        ssfl_unlock(fl);
        if (!p) return (uint64_t)(int64_t)-ESRCH;
        return (uint64_t)(int64_t)-EPERM;
    }
    ssfl_iovec li[128], ri[128];
    if (!ssfl_copy_from_user(li, local_iov, liovcnt * 16u) ||
        !ssfl_copy_from_user(ri, remote_iov, riovcnt * 16u))
        return (uint64_t)(int64_t)-EFAULT;
    uint64_t l_idx = 0, r_idx = 0, l_off = 0, r_off = 0, total = 0;
    uint8_t buf[512];
    while (l_idx < liovcnt && r_idx < riovcnt) {
        uint64_t l_rem = li[l_idx].iov_len - l_off;
        uint64_t r_rem = ri[r_idx].iov_len - r_off;
        while (l_rem == 0 && l_idx + 1 < liovcnt) { l_idx++; l_off = 0; l_rem = li[l_idx].iov_len; }
        while (r_rem == 0 && r_idx + 1 < riovcnt) { r_idx++; r_off = 0; r_rem = ri[r_idx].iov_len; }
        if (l_rem == 0 || r_rem == 0) break;
        uint64_t n = l_rem < r_rem ? l_rem : r_rem;
        if (n > sizeof(buf)) n = sizeof(buf);
        if (write_remote) {
            if (!ssfl_copy_from_user(buf, li[l_idx].iov_base + l_off, n))
                return total ? total : (uint64_t)(int64_t)-EFAULT;
            if (!ssfl_copy_to_user(ri[r_idx].iov_base + r_off, buf, n))
                return total ? total : (uint64_t)(int64_t)-EFAULT;
        } else {
            if (!ssfl_copy_from_user(buf, ri[r_idx].iov_base + r_off, n))
                return total ? total : (uint64_t)(int64_t)-EFAULT;
            if (!ssfl_copy_to_user(li[l_idx].iov_base + l_off, buf, n))
                return total ? total : (uint64_t)(int64_t)-EFAULT;
        }
        l_off += n; r_off += n; total += n;
        if (l_off == li[l_idx].iov_len) { l_idx++; l_off = 0; }
        if (r_off == ri[r_idx].iov_len) { r_idx++; r_off = 0; }
    }
    return total;
}

uint64_t ssfl_process_madvise_common(uint64_t pidfd, uint64_t iov, uint64_t cnt,
                                     uint64_t advice, uint64_t flags)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    if (cnt == 0 || cnt > 1024u) return (uint64_t)(int64_t)-EINVAL;
    if (!iov) return (uint64_t)(int64_t)-EFAULT;
    int32_t pid = 0;
    int32_t r = pidfd_lookup(pidfd, &pid);
    if (r < 0) return (uint64_t)(int64_t)r;
    if (advice > 25u && advice != 1025u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t total = 0;
    for (uint64_t i = 0; i < cnt; i++) {
        ssfl_iovec v;
        if (!ssfl_copy_from_user(&v, iov + i * 16u, 16u))
            return (uint64_t)(int64_t)-EFAULT;
        total += v.iov_len;
    }
    return total;
}

uint64_t ssfl_kcmp_common(uint64_t pid1_raw, uint64_t pid2_raw, uint64_t type,
                          uint64_t idx1, uint64_t idx2)
{
    int32_t me = ssfl_cur_pid();
    int32_t pid1 = (int32_t)pid1_raw, pid2 = (int32_t)pid2_raw;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p1 = ssfl_proc_find_locked(pid1, false);
    ssfl_proc_state *p2 = ssfl_proc_find_locked(pid2, false);
    ssfl_unlock(fl);
    if (!p1 || !p2) return (uint64_t)(int64_t)-ESRCH;
    if (pid1 != me || pid2 != me) return (uint64_t)(int64_t)-EPERM;
    if (type == 0u) {
        if ((int32_t)idx1 < 0 || (int32_t)idx1 >= kMaxFd ||
            (int32_t)idx2 < 0 || (int32_t)idx2 >= kMaxFd)
            return (uint64_t)(int64_t)-EINVAL;
        ssfl_fd_meta a, b;
        int32_t ra = ssfl_fd_snapshot((int32_t)idx1, &a);
        int32_t rb = ssfl_fd_snapshot((int32_t)idx2, &b);
        if (ra < 0 || rb < 0) return (uint64_t)(int64_t)-EBADF;
        if (a.kind != b.kind) return (uint64_t)(int64_t)(a.kind < b.kind ? 1 : 2);
        if (a.kind == SSFL_VK_PIPE && a.pipe_id == b.pipe_id) return 0;
        if ((a.kind == SSFL_VK_MEMFD || a.kind == SSFL_VK_EVENTFD ||
             a.kind == SSFL_VK_SOCKET) && a.obj_id == b.obj_id) return 0;
        if (a.kind == SSFL_VK_REAL && a.sky_fd == b.sky_fd) return 0;
        if (a.kind == SSFL_VK_REAL && b.kind == SSFL_VK_REAL)
            return ssfl_streq(a.vpath, b.vpath) ? 0 : 1;
        return (uint64_t)(int64_t)2;
    }
    return 0;
}

uint64_t ssfl_membarrier_common(uint64_t cmd, uint64_t flags, uint64_t cpu)
{
    (void)cpu;
    if (cmd == 0u) return 0x3fu; /* QUERY */
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    switch (cmd) {
    case 1u: case 2u: case 16u: case 32u: case 64u:
        return 0;
    case 4u: case 8u: case 256u: case 512u: case 1024u:
        return 0;
    default:
        return (uint64_t)(int64_t)-EINVAL;
    }
}

uint64_t ssfl_rseq_common(uint64_t rseq, uint64_t len, uint64_t sig,
                          uint64_t flags)
{
    (void)rseq; (void)len; (void)sig; (void)flags;
    return (uint64_t)(int64_t)-EOPNOTSUPP;
}

uint64_t ssfl_cachestat_common(uint64_t fd, uint64_t range, uint64_t cstat,
                               uint64_t flags)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    if (!range || !cstat) return (uint64_t)(int64_t)-EFAULT;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    uint64_t r[2];
    if (!ssfl_copy_from_user(r, range, 16u)) return (uint64_t)(int64_t)-EFAULT;
    uint64_t cached = (r[1] + 4095u) / 4096u;
    uint64_t out[5] = { cached, 0, 0, 0, 0 };
    if (!ssfl_copy_to_user(cstat, out, sizeof(out)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_map_shadow_stack_common(uint64_t addr, uint64_t size, uint64_t flags)
{
    if (flags & ~(uint64_t)1u) return (uint64_t)(int64_t)-EINVAL;
    if (size == 0 || (size & 4095u) != 0) return (uint64_t)(int64_t)-EINVAL;
    if (addr & 0xfffull) return (uint64_t)(int64_t)-EINVAL;
    uint32_t mflags = 0x02u | 0x20u;
    if (addr) mflags |= 0x10u;
    return ssfl_mmap_common(addr, size, 1u | 2u, mflags,
                            (uint64_t)(int64_t)-1, 0);
}

uint64_t ssfl_set_numa_stub(uint64_t a0, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    return (uint64_t)(int64_t)-EOPNOTSUPP;
}

uint64_t ssfl_sethostname_common(uint64_t name, uint64_t len, bool domain)
{
    if (len > 64u) return (uint64_t)(int64_t)-EINVAL;
    if (len && !name) return (uint64_t)(int64_t)-EFAULT;
    char buf[65];
    ssfl_memset(buf, 0, sizeof(buf));
    if (len && !ssfl_copy_from_user(buf, name, len))
        return (uint64_t)(int64_t)-EFAULT;
    for (uint64_t i = 0; i < len; i++)
        if (buf[i] == 0) return (uint64_t)(int64_t)-EINVAL;
    if (domain) {
        ssfl_memset(g_domainname, 0, sizeof(g_domainname));
        ssfl_memcpy(g_domainname, buf, (size_t)len);
        g_domain_len = (uint32_t)len;
    } else {
        ssfl_memset(g_hostname, 0, sizeof(g_hostname));
        ssfl_memcpy(g_hostname, buf, (size_t)len);
        g_hostname_len = (uint32_t)len;
    }
    return 0;
}

/* ---- 密钥环 ---- */
uint64_t ssfl_add_key_common(uint64_t utype, uint64_t udesc, uint64_t payload,
                             uint64_t plen, uint64_t ringid)
{
    (void)ringid;
    if (plen > 256u) return (uint64_t)(int64_t)-E2BIG;
    if (!utype || !udesc) return (uint64_t)(int64_t)-EFAULT;
    if (plen && !payload) return (uint64_t)(int64_t)-EFAULT;
    char type[32], desc[64];
    int32_t r = ssfl_user_cstr(type, sizeof(type), utype);
    if (r < 0) return (uint64_t)(int64_t)(r == -EFAULT ? -EFAULT : -EINVAL);
    r = ssfl_user_cstr(desc, sizeof(desc), udesc);
    if (r < 0) return (uint64_t)(int64_t)(r == -EFAULT ? -EFAULT : -EINVAL);
    if (!type[0] || !desc[0]) return (uint64_t)(int64_t)-EINVAL;
    uint8_t val[256];
    if (plen && !ssfl_copy_from_user(val, payload, plen))
        return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    int32_t idx = key_find_locked(type, desc);
    if (idx < 0) {
        for (int32_t i = 0; i < 64; i++) if (!g_keys[i].used) { idx = i; break; }
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EDQUOT; }
        ssfl_memset(&g_keys[idx], 0, sizeof(g_keys[idx]));
        g_keys[idx].used = 1;
        g_keys[idx].serial = g_next_key_serial++;
        ssfl_strcpy_cap(g_keys[idx].type, sizeof(g_keys[idx].type), type);
        ssfl_strcpy_cap(g_keys[idx].desc, sizeof(g_keys[idx].desc), desc);
    }
    g_keys[idx].revoked = 0;
    g_keys[idx].plen = (uint32_t)plen;
    if (plen) ssfl_memcpy(g_keys[idx].payload, val, (size_t)plen);
    uint32_t serial = g_keys[idx].serial;
    ssfl_unlock(fl);
    return serial;
}

uint64_t ssfl_request_key_common(uint64_t utype, uint64_t udesc, uint64_t callout,
                                 uint64_t dest)
{
    (void)callout; (void)dest;
    if (!utype || !udesc) return (uint64_t)(int64_t)-EFAULT;
    char type[32], desc[64];
    int32_t r = ssfl_user_cstr(type, sizeof(type), utype);
    if (r < 0) return (uint64_t)(int64_t)(r == -EFAULT ? -EFAULT : -EINVAL);
    r = ssfl_user_cstr(desc, sizeof(desc), udesc);
    if (r < 0) return (uint64_t)(int64_t)(r == -EFAULT ? -EFAULT : -EINVAL);
    uint64_t fl = ssfl_lock();
    int32_t idx = key_find_locked(type, desc);
    uint32_t serial = (idx >= 0 && !g_keys[idx].revoked) ? g_keys[idx].serial : 0;
    ssfl_unlock(fl);
    if (!serial) return (uint64_t)(int64_t)-ENOKEY;
    return serial;
}

uint64_t ssfl_keyctl_common(uint64_t op, uint64_t a2, uint64_t a3,
                            uint64_t a4, uint64_t a5)
{
    (void)a5;
    switch (op) {
    case 0u: { /* GET_KEYRING_ID */
        int32_t id = (int32_t)a2;
        if (id < 0) return 2000000000u + (uint32_t)(-id);
        uint64_t fl = ssfl_lock();
        int32_t idx = key_find_serial_locked((uint32_t)id);
        ssfl_unlock(fl);
        if (idx >= 0) return id;
        if (a3) return 2000000000u;
        return (uint64_t)(int64_t)-ENOKEY;
    }
    case 1u: return 2000000001u; /* JOIN_SESSION_KEYRING */
    case 2u: { /* UPDATE */
        if (a4 > 256u) return (uint64_t)(int64_t)-E2BIG;
        uint8_t val[256];
        if (a4 && !ssfl_copy_from_user(val, a3, a4))
            return (uint64_t)(int64_t)-EFAULT;
        uint64_t fl = ssfl_lock();
        int32_t idx = key_find_serial_locked((uint32_t)a2);
        if (idx < 0 || g_keys[idx].revoked) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-ENOKEY;
        }
        g_keys[idx].plen = (uint32_t)a4;
        if (a4) ssfl_memcpy(g_keys[idx].payload, val, (size_t)a4);
        ssfl_unlock(fl);
        return 0;
    }
    case 3u: { /* REVOKE */
        uint64_t fl = ssfl_lock();
        int32_t idx = key_find_serial_locked((uint32_t)a2);
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOKEY; }
        g_keys[idx].revoked = 1;
        ssfl_unlock(fl);
        return 0;
    }
    case 4u: case 5u: { /* CHOWN / SETPERM */
        uint64_t fl = ssfl_lock();
        int32_t idx = key_find_serial_locked((uint32_t)a2);
        ssfl_unlock(fl);
        return idx < 0 ? (uint64_t)(int64_t)-ENOKEY : 0u;
    }
    case 6u: { /* DESCRIBE */
        uint64_t fl = ssfl_lock();
        int32_t idx = key_find_serial_locked((uint32_t)a2);
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOKEY; }
        char out[160];
        out[0] = 0;
        ssfl_strcpy_cap(out, sizeof(out), g_keys[idx].type);
        ssfl_strcpy_cap(out + ssfl_strlen(out), sizeof(out) - ssfl_strlen(out),
                        ";uid=0;gid=0;perm=0x3f3f0000;");
        ssfl_strcpy_cap(out + ssfl_strlen(out), sizeof(out) - ssfl_strlen(out),
                        g_keys[idx].desc);
        uint64_t n = ssfl_strlen(out) + 1u;
        ssfl_unlock(fl);
        if (a3 && a4 < n) return a4 + 1u;
        if (a3 && a4 >= n && !ssfl_copy_to_user(a3, out, n))
            return (uint64_t)(int64_t)-EFAULT;
        return n;
    }
    case 7u: { /* CLEAR */
        uint64_t fl = ssfl_lock();
        if ((int32_t)a2 < 0) {
            ssfl_unlock(fl);
            return 0;
        }
        ssfl_unlock(fl);
        return 0;
    }
    case 8u: case 9u: return 0; /* LINK / UNLINK */
    case 10u: { /* SEARCH */
        char type[32], desc[64];
        if (ssfl_user_cstr(type, sizeof(type), a2) < 0 ||
            ssfl_user_cstr(desc, sizeof(desc), a3) < 0)
            return (uint64_t)(int64_t)-EFAULT;
        uint64_t fl = ssfl_lock();
        int32_t idx = key_find_locked(type, desc);
        uint32_t serial = (idx >= 0 && !g_keys[idx].revoked) ? g_keys[idx].serial : 0;
        ssfl_unlock(fl);
        return serial ? serial : (uint64_t)(int64_t)-ENOKEY;
    }
    case 11u: { /* READ */
        uint64_t fl = ssfl_lock();
        int32_t idx = key_find_serial_locked((uint32_t)a2);
        if (idx < 0 || g_keys[idx].revoked) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-ENOKEY;
        }
        uint32_t plen = g_keys[idx].plen;
        uint8_t val[256];
        ssfl_memcpy(val, g_keys[idx].payload, plen);
        ssfl_unlock(fl);
        if (a4 == 0) return plen;
        if (!a3) return (uint64_t)(int64_t)-EFAULT;
        if (a4 < plen) return (uint64_t)(int64_t)-ERANGE;
        if (plen && !ssfl_copy_to_user(a3, val, plen))
            return (uint64_t)(int64_t)-EFAULT;
        return plen;
    }
    case 12u: { /* INSTANTIATE */
        if (a4 > 256u) return (uint64_t)(int64_t)-E2BIG;
        uint8_t val[256];
        if (a4 && !ssfl_copy_from_user(val, a3, a4))
            return (uint64_t)(int64_t)-EFAULT;
        uint64_t fl = ssfl_lock();
        int32_t idx = key_find_serial_locked((uint32_t)a2);
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOKEY; }
        g_keys[idx].plen = (uint32_t)a4;
        if (a4) ssfl_memcpy(g_keys[idx].payload, val, (size_t)a4);
        ssfl_unlock(fl);
        return 0;
    }
    case 13u: { /* NEGATE */
        uint64_t fl = ssfl_lock();
        int32_t idx = key_find_serial_locked((uint32_t)a2);
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOKEY; }
        g_keys[idx].revoked = 1;
        g_keys[idx].plen = 0;
        ssfl_unlock(fl);
        return 0;
    }
    case 14u: return 0;  /* SET_REQKEY_KEYRING */
    case 15u: case 16u: case 18u: case 21u: return 0;
    default:
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    }
}

uint64_t ssfl_fsopen_like(uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    return (uint64_t)(int64_t)-EOPNOTSUPP;
}

/* ---- pidfd ---- */
uint64_t ssfl_pidfd_open_common(uint64_t pid_raw, uint64_t flags)
{
    if (flags & ~(uint64_t)kLinuxO_CLOEXEC) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = (int32_t)pid_raw;
    if (pid <= 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_unlock(fl);
    if (!p) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fd = ssfl_eventfd_common(0, (flags & kLinuxO_CLOEXEC) ? kLinuxO_CLOEXEC : 0u, true);
    if ((int64_t)fd < 0) return fd;
    ssfl_fd_meta m;
    if (ssfl_fd_snapshot((int32_t)fd, &m) < 0)
        return (uint64_t)(int64_t)-EBADF;
    int32_t oid = m.obj_id;
    for (int32_t i = 0; i < 32; i++) {
        if (g_pidfd_map[i].obj_id == 0 || g_pidfd_map[i].obj_id == oid) {
            g_pidfd_map[i].obj_id = oid;
            g_pidfd_map[i].pid = pid;
            break;
        }
    }
    return fd;
}

uint64_t ssfl_pidfd_send_signal_common(uint64_t pidfd, uint64_t sig_raw,
                                       uint64_t info, uint64_t flags)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    int32_t sig = (int32_t)sig_raw;
    if (sig < 0 || sig > 64) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = 0;
    int32_t r = pidfd_lookup(pidfd, &pid);
    if (r < 0) return (uint64_t)(int64_t)r;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_unlock(fl);
    if (!p) return (uint64_t)(int64_t)-ESRCH;
    if (info) {
        uint8_t si[128];
        if (!ssfl_copy_from_user(si, info, sizeof(si)))
            return (uint64_t)(int64_t)-EFAULT;
        int32_t code = 0;
        ssfl_memcpy(&code, si + 8, 4u);
        if (sig && code >= 0) return (uint64_t)(int64_t)-EINVAL;
        int32_t isig = 0;
        ssfl_memcpy(&isig, si, 4u);
        if (sig && isig != sig) return (uint64_t)(int64_t)-EINVAL;
        if (sig) return (uint64_t)(int64_t)ssfl_signal_queue_info(pid, sig, si);
    }
    int32_t rc = ssfl_signal_send_pid(pid, sig, 0, 0);
    return rc < 0 ? (uint64_t)(int64_t)rc : 0;
}

uint64_t ssfl_pidfd_getfd_common(uint64_t pidfd, uint64_t targetfd,
                                 uint64_t flags)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = 0;
    int32_t r = pidfd_lookup(pidfd, &pid);
    if (r < 0) return (uint64_t)(int64_t)r;
    int32_t me = ssfl_cur_pid();
    if (pid != me) return (uint64_t)(int64_t)-EPERM;
    return ssfl_dup_common(targetfd, false, 3);
}

/* ---- 杂项文件辅助 ---- */
uint64_t ssfl_flock_common(uint64_t fd_raw, uint64_t op_raw)
{
    int32_t fd = (int32_t)fd_raw;
    uint32_t op = (uint32_t)op_raw;
    uint32_t nb = op & 4u;           /* LOCK_NB */
    uint32_t cmd = op & ~4u;         /* 去掉 LOCK_NB，保留 LOCK_SH/EX/UN */
    if (cmd != 1u && cmd != 2u && cmd != 8u)
        return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (cmd == 8u) { /* LOCK_UN */
        if (fd >= 0 && fd < kMaxFd) g_flock_ty[fd] = 0;
        return 0;
    }
    int32_t pid = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    bool conflict = false;
    for (int32_t i = 0; i < kMaxFd; i++) {
        if (!p->fds[i].used || i == fd) continue;
        if (g_flock_ty[i] == 0) continue;
        if (ssfl_streq(p->fds[i].path, m.vpath)) {
            if (cmd == 2u || g_flock_ty[i] == 2u) { conflict = true; break; }
        }
    }
    if (conflict && nb) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EWOULDBLOCK; }
    if (conflict) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EDEADLK; }
    g_flock_fd[fd] = fd;
    g_flock_ty[fd] = (uint8_t)cmd;
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_fadvise_common(uint64_t fd, uint64_t off, uint64_t len,
                             uint64_t advice)
{
    (void)off; (void)len;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (advice > 5u) return (uint64_t)(int64_t)-EINVAL;
    return 0;
}

uint64_t ssfl_ustat_common(uint64_t dev, uint64_t ubuf)
{
    (void)dev;
    if (!ubuf) return (uint64_t)(int64_t)-EFAULT;
    uint8_t st[32];
    ssfl_memset(st, 0, sizeof(st));
    ssfl_strcpy_cap((char *)st + 16, 6u, "ext4");
    if (!ssfl_copy_to_user(ubuf, st, sizeof(st)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}