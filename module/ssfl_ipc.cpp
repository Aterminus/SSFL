// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL IPC 与多路复用：poll/select、eventfd、timerfd、epoll、inotify、
 * POSIX 消息队列、SysV 共享内存/信号量/消息队列，以及扩展描述符分发。 */
#include "ssfl_internal.h"
#include <mem/pmm.h>

namespace {

constexpr int32_t kMaxEventfd = 24;
constexpr int32_t kMaxTimerfd = 16;
constexpr int32_t kMaxEpoll = 8;
constexpr int32_t kMaxInotify = 8;
constexpr int32_t kMaxMqueue = 8;
constexpr int32_t kMaxShm = 8;
constexpr int32_t kMaxSemSet = 8;
constexpr int32_t kMaxMsgq = 8;
constexpr int32_t kMaxEpItems = 24;
constexpr int32_t kMaxInotifyWatches = 16;
constexpr int32_t kMaxInotifyEvents = 24;
constexpr int32_t kMaxMqMsgs = 8;
constexpr int32_t kMqMsgMax = 256;
constexpr int32_t kMaxSem = 16;
constexpr int32_t kMaxSemOps = 16;
constexpr int32_t kMaxMsgqMsgs = 8;
constexpr int32_t kMsgMax = 256;
constexpr int32_t kShmMaxPages = 16;

constexpr uint32_t kEfdSemaphore = 1u;
constexpr uint32_t kEfdNonblock = 04000u;
constexpr uint32_t kEfdCloexec = 02000000u;
constexpr uint32_t kTfdNonblock = 04000u;
constexpr uint32_t kTfdCloexec = 02000000u;
constexpr uint32_t kTfdAbstime = 1u;
constexpr uint32_t kEpollCtlAdd = 1u;
constexpr uint32_t kEpollCtlDel = 2u;
constexpr uint32_t kEpollCtlMod = 3u;
constexpr uint32_t kEpollOneShot = 1u << 30;
constexpr uint32_t kEpollEt = 1u << 31;
constexpr uint32_t kInModify = 0x00000002u;
constexpr uint32_t kInAttrib = 0x00000004u;
constexpr uint32_t kInMovedFrom = 0x00000040u;
constexpr uint32_t kInMovedTo = 0x00000080u;
constexpr uint32_t kInCreate = 0x00000100u;
constexpr uint32_t kInDelete = 0x00000200u;
constexpr uint32_t kInDeleteSelf = 0x00000400u;
constexpr uint32_t kInMoveSelf = 0x00000800u;
constexpr uint32_t kInIgnored = 0x00008000u;
constexpr uint32_t kInAllEvents = 0x00000fffu;

struct ssfl_eventfd_obj {
    int32_t used;
    int32_t refs;
    uint64_t counter;
    uint32_t flags;
};

struct ssfl_timerfd_obj {
    int32_t used;
    int32_t refs;
    int32_t clockid;
    uint32_t flags;
    uint64_t interval_ns;
    uint64_t next_ns;
    uint64_t ticks;
};

struct ssfl_epitem {
    int32_t used;
    int32_t fd;
    uint32_t events;
    uint64_t data;
    uint8_t notified; /* ET：已上报过一次，待下一边沿清除 */
};

/* 阻塞等待期间的信号掩码上下文：进入时临时替换阻塞集，返回前恢复。 */
struct ssfl_sigwait_ctx {
    uint64_t old_blocked;
    bool active;
};

static int32_t ssfl_sigctx_begin(uint64_t mask_arg, uint64_t sigsetsize,
                                bool argpack, ssfl_sigwait_ctx *ctx)
{
    ctx->active = false;
    if (mask_arg == 0) return 0;
    uint64_t set = 0;
    uint64_t len = sigsetsize;
    if (argpack) {
        uint64_t setp = 0, slen = 0;
        if (!ssfl_copy_from_user(&setp, mask_arg, 8u)) return -EFAULT;
        if (!ssfl_copy_from_user(&slen, mask_arg + 8u, 8u)) return -EFAULT;
        len = slen;
        if (setp == 0) return 0;
        if (!ssfl_copy_from_user(&set, setp, 8u)) return -EFAULT;
    } else {
        if (!ssfl_copy_from_user(&set, mask_arg, 8u)) return -EFAULT;
    }
    if (len != 8u) return -EINVAL;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return -ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (!p) { ssfl_unlock(fl); return -ESRCH; }
    ctx->old_blocked = p->sig_blocked;
    p->sig_blocked = set | kSigUnblockable;
    ctx->active = true;
    ssfl_unlock(fl);
    return 0;
}

static void ssfl_sigctx_end(ssfl_sigwait_ctx *ctx)
{
    if (!ctx->active) return;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (p) p->sig_blocked = ctx->old_blocked;
    ssfl_unlock(fl);
    ctx->active = false;
}

/* 存在未阻塞的待决信号时返回 true：等待循环据此退出并回 EINTR。 */
static bool ssfl_wait_pending(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return false;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    bool intr = p && (p->sig_pending & ~p->sig_blocked & ~kSigUnblockable) != 0;
    ssfl_unlock(fl);
    return intr;
}

struct ssfl_epoll_obj {
    int32_t used;
    int32_t refs;
    uint32_t flags;
    ssfl_epitem items[kMaxEpItems];
};

struct ssfl_inotify_watch {
    int32_t used;
    int32_t wd;
    uint32_t mask;
    char path[kPathMax];
};

struct ssfl_inotify_event {
    int32_t wd;
    uint32_t mask;
    uint32_t cookie;
    uint32_t len;
    char name[64];
};

struct ssfl_inotify_obj {
    int32_t used;
    int32_t refs;
    uint32_t flags;
    int32_t next_wd;
    ssfl_inotify_watch watches[kMaxInotifyWatches];
    ssfl_inotify_event events[kMaxInotifyEvents];
    uint32_t ev_head;
    uint32_t ev_count;
};

struct ssfl_mq_msg {
    uint32_t prio;
    uint32_t len;
    uint8_t data[kMqMsgMax];
};

struct ssfl_mqueue_obj {
    int32_t used;
    int32_t refs;
    int32_t named;
    uint32_t flags;
    uint64_t maxmsg;
    uint64_t msgsize;
    char name[64];
    ssfl_mq_msg msgs[kMaxMqMsgs];
    uint32_t head;
    uint32_t count;
};

struct ssfl_shm_obj {
    int32_t used;
    int32_t key;
    int32_t id;
    uint32_t mode;
    uint64_t size;
    uint32_t pages;
    uint64_t phys[kShmMaxPages];
};

struct ssfl_shm_attach {
    int32_t used;
    int32_t pid;
    int32_t shmid;
    uint64_t addr;
    uint32_t pages;
};

struct ssfl_sem_set {
    int32_t used;
    int32_t key;
    int32_t id;
    uint32_t mode;
    uint32_t count;
    struct {
        int32_t val;
        int32_t last_pid;
    } sems[kMaxSem];
};

struct ssfl_msgbuf {
    int64_t type;
    uint32_t len;
    uint8_t text[kMsgMax];
};

struct ssfl_msgq_obj {
    int32_t used;
    int32_t key;
    int32_t id;
    uint32_t mode;
    ssfl_msgbuf msgs[kMaxMsgqMsgs];
    uint32_t head;
    uint32_t count;
};

ssfl_eventfd_obj g_eventfds[kMaxEventfd];
ssfl_timerfd_obj g_timerfds[kMaxTimerfd];
ssfl_epoll_obj g_epolls[kMaxEpoll];
ssfl_inotify_obj g_inotifys[kMaxInotify];
ssfl_mqueue_obj g_mqueues[kMaxMqueue];
ssfl_shm_obj g_shms[kMaxShm];
ssfl_shm_attach g_shm_atts[16];
ssfl_sem_set g_sem_sets[kMaxSemSet];
ssfl_msgq_obj g_msgqs[kMaxMsgq];
int32_t g_next_shm_id = 1;
int32_t g_next_sem_id = 1;
int32_t g_next_msg_id = 1;

uint64_t clock_now_ns(int32_t clkid)
{
    uint64_t ms = ssfl_now_ms();
    if (clkid == 0 || clkid == 5 || clkid == 8 || clkid == 9) {
        return ssfl_rtc_unix() * 1000000000ull + (ms % 1000u) * 1000000ull;
    }
    return ms * 1000000ull;
}

bool valid_clock(int32_t clkid)
{
    return clkid >= 0 && clkid <= 11;
}

int32_t alloc_eventfd_slot_locked(uint64_t initval, uint32_t flags)
{
    for (int32_t i = 0; i < kMaxEventfd; i++) {
        if (!g_eventfds[i].used) {
            g_eventfds[i].used = 1;
            g_eventfds[i].refs = 1;
            g_eventfds[i].counter = initval;
            g_eventfds[i].flags = flags;
            return i;
        }
    }
    return -1;
}

uint64_t eventfd_read_impl(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count)
{
    if (count < 8u) return (uint64_t)(int64_t)-EINVAL;
    if (m->obj_id < 0 || m->obj_id >= kMaxEventfd)
        return (uint64_t)(int64_t)-EBADF;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_eventfd_obj *o = &g_eventfds[m->obj_id];
        if (!o->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        if (o->counter > 0) {
            uint64_t v = 0;
            if (o->flags & kEfdSemaphore) {
                v = 1;
                o->counter--;
            } else {
                v = o->counter;
                o->counter = 0;
            }
            ssfl_unlock(fl);
            if (!ssfl_copy_to_user(ubuf, &v, sizeof(v)))
                return (uint64_t)(int64_t)-EFAULT;
            return 8u;
        }
        bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0 ||
                        (o->flags & kEfdNonblock) != 0;
        ssfl_unlock(fl);
        if (nonblock) return (uint64_t)(int64_t)-EAGAIN;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint64_t eventfd_write_impl(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count)
{
    if (count < 8u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t add = 0;
    if (!ssfl_copy_from_user(&add, ubuf, sizeof(add)))
        return (uint64_t)(int64_t)-EFAULT;
    if (add == 0xffffffffffffffffull) return (uint64_t)(int64_t)-EINVAL;
    if (m->obj_id < 0 || m->obj_id >= kMaxEventfd)
        return (uint64_t)(int64_t)-EBADF;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_eventfd_obj *o = &g_eventfds[m->obj_id];
        if (!o->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        if (o->counter <= 0xfffffffffffffffeull - add) {
            o->counter += add;
            ssfl_unlock(fl);
            return 8u;
        }
        bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0 ||
                        (o->flags & kEfdNonblock) != 0;
        ssfl_unlock(fl);
        if (nonblock) return (uint64_t)(int64_t)-EAGAIN;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint32_t eventfd_poll_impl(int32_t id, uint32_t events)
{
    if (id < 0 || id >= kMaxEventfd) return kPollNval;
    uint64_t fl = ssfl_lock();
    uint32_t rev = 0;
    if (!g_eventfds[id].used) rev = kPollNval;
    else {
        if (g_eventfds[id].counter > 0) rev |= kPollIn;
        if (g_eventfds[id].counter < 0xfffffffffffffffeull) rev |= kPollOut;
    }
    ssfl_unlock(fl);
    (void)events;
    return rev;
}

uint32_t eventfd_poll_raw(const ssfl_fd_meta *m, uint32_t events)
{
    return eventfd_poll_impl(m->obj_id, events);
}

uint64_t timerfd_create_impl(uint64_t clockid, uint64_t flags)
{
    if (!valid_clock((int32_t)clockid)) return (uint64_t)(int64_t)-EINVAL;
    if (flags & ~(kTfdNonblock | kTfdCloexec))
        return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (int32_t i = 0; i < kMaxTimerfd; i++) {
        if (!g_timerfds[i].used) { id = i; break; }
    }
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMFILE; }
    g_timerfds[id].used = 1;
    g_timerfds[id].refs = 1;
    g_timerfds[id].clockid = (int32_t)clockid;
    g_timerfds[id].flags = (uint32_t)flags;
    g_timerfds[id].interval_ns = 0;
    g_timerfds[id].next_ns = 0;
    g_timerfds[id].ticks = 0;
    ssfl_unlock(fl);
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_TIMERFD;
    m.obj_id = id;
    m.flags = (uint32_t)flags & kLinuxO_NONBLOCK;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "anon_inode:[timerfd]");
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, (uint32_t)flags, &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        g_timerfds[id].used = 0;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    return (uint64_t)lfd;
}

void timerfd_tick_locked(ssfl_timerfd_obj *o, uint64_t now)
{
    if (o->next_ns == 0) return;
    if (now < o->next_ns) return;
    if (o->interval_ns == 0) {
        o->ticks += 1;
        o->next_ns = 0;
        return;
    }
    uint64_t elapsed = now - o->next_ns;
    uint64_t n = elapsed / o->interval_ns + 1u;
    o->ticks += n;
    o->next_ns += n * o->interval_ns;
}

uint64_t timerfd_read_impl(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count)
{
    if (count < 8u) return (uint64_t)(int64_t)-EINVAL;
    if (m->obj_id < 0 || m->obj_id >= kMaxTimerfd)
        return (uint64_t)(int64_t)-EBADF;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_timerfd_obj *o = &g_timerfds[m->obj_id];
        if (!o->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        timerfd_tick_locked(o, clock_now_ns(o->clockid));
        if (o->ticks > 0) {
            uint64_t t = o->ticks;
            o->ticks = 0;
            if (o->interval_ns == 0) o->next_ns = 0;
            ssfl_unlock(fl);
            if (!ssfl_copy_to_user(ubuf, &t, sizeof(t)))
                return (uint64_t)(int64_t)-EFAULT;
            return 8u;
        }
        bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0 ||
                        (o->flags & kTfdNonblock) != 0;
        ssfl_unlock(fl);
        if (nonblock) return (uint64_t)(int64_t)-EAGAIN;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint32_t timerfd_poll_impl(const ssfl_fd_meta *m, uint32_t events)
{
    if (m->obj_id < 0 || m->obj_id >= kMaxTimerfd) return kPollNval;
    uint64_t fl = ssfl_lock();
    ssfl_timerfd_obj *o = &g_timerfds[m->obj_id];
    uint32_t rev = 0;
    if (!o->used) rev = kPollNval;
    else {
        timerfd_tick_locked(o, clock_now_ns(o->clockid));
        if (o->ticks > 0) rev |= kPollIn;
    }
    ssfl_unlock(fl);
    (void)events;
    return rev;
}

uint64_t timerfd_settime_impl(uint64_t fd, uint64_t flags, uint64_t newv,
                              uint64_t oldv)
{
    if (flags & ~(kTfdAbstime | 2u)) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_TIMERFD) return (uint64_t)(int64_t)-EINVAL;
    if (m.obj_id < 0 || m.obj_id >= kMaxTimerfd) return (uint64_t)(int64_t)-EBADF;
    if (!newv) return (uint64_t)(int64_t)-EFAULT;
    ssfl_timespec itv[2];
    if (!ssfl_copy_from_user(itv, newv, sizeof(itv)))
        return (uint64_t)(int64_t)-EFAULT;
    for (int i = 0; i < 2; i++) {
        if (itv[i].tv_sec < 0 || itv[i].tv_nsec < 0 ||
            itv[i].tv_nsec >= 1000000000ll)
            return (uint64_t)(int64_t)-EINVAL;
    }
    uint64_t iv_ns = (uint64_t)itv[0].tv_sec * 1000000000ull + (uint64_t)itv[0].tv_nsec;
    uint64_t val_ns = (uint64_t)itv[1].tv_sec * 1000000000ull + (uint64_t)itv[1].tv_nsec;
    uint64_t fl = ssfl_lock();
    ssfl_timerfd_obj *o = &g_timerfds[m.obj_id];
    if (!o->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    uint64_t now = clock_now_ns(o->clockid);
    timerfd_tick_locked(o, now);
    if (oldv) {
        int64_t rem = (int64_t)(o->next_ns > now ? o->next_ns - now : 0);
        ssfl_timespec oitv[2];
        oitv[0].tv_sec = (int64_t)(o->interval_ns / 1000000000ull);
        oitv[0].tv_nsec = (int64_t)(o->interval_ns % 1000000000ull);
        oitv[1].tv_sec = rem / 1000000000ll;
        oitv[1].tv_nsec = rem % 1000000000ll;
        if (!ssfl_copy_to_user(oldv, oitv, sizeof(oitv))) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EFAULT;
        }
    }
    o->ticks = 0;
    o->interval_ns = iv_ns;
    if (val_ns == 0) {
        o->next_ns = 0;
    } else if (flags & kTfdAbstime) {
        o->next_ns = val_ns;
    } else {
        o->next_ns = now + val_ns;
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t timerfd_gettime_impl(uint64_t fd, uint64_t cur)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_TIMERFD) return (uint64_t)(int64_t)-EINVAL;
    if (m.obj_id < 0 || m.obj_id >= kMaxTimerfd) return (uint64_t)(int64_t)-EBADF;
    if (!cur) return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    ssfl_timerfd_obj *o = &g_timerfds[m.obj_id];
    if (!o->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    uint64_t now = clock_now_ns(o->clockid);
    timerfd_tick_locked(o, now);
    int64_t rem = (int64_t)(o->next_ns > now ? o->next_ns - now : 0);
    ssfl_timespec itv[2];
    itv[0].tv_sec = (int64_t)(o->interval_ns / 1000000000ull);
    itv[0].tv_nsec = (int64_t)(o->interval_ns % 1000000000ull);
    itv[1].tv_sec = rem / 1000000000ll;
    itv[1].tv_nsec = rem % 1000000000ll;
    ssfl_unlock(fl);
    if (!ssfl_copy_to_user(cur, itv, sizeof(itv)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t epoll_create_impl(uint64_t size, uint64_t flags, bool is1)
{
    if (is1) {
        if (size != 0 || (flags & ~(kLinuxO_CLOEXEC | kLinuxO_NONBLOCK)))
            return (uint64_t)(int64_t)-EINVAL;
    } else {
        if ((int32_t)size <= 0) return (uint64_t)(int64_t)-EINVAL;
        if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    }
    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (int32_t i = 0; i < kMaxEpoll; i++) {
        if (!g_epolls[i].used) { id = i; break; }
    }
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMFILE; }
    ssfl_memset(&g_epolls[id], 0, sizeof(g_epolls[id]));
    g_epolls[id].used = 1;
    g_epolls[id].refs = 1;
    g_epolls[id].flags = (uint32_t)flags;
    ssfl_unlock(fl);
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_EPOLL;
    m.obj_id = id;
    m.flags = is1 ? (uint32_t)flags : kLinuxO_RDWR;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "anon_inode:[eventpoll]");
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, is1 ? (uint32_t)flags : 0u, &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        g_epolls[id].used = 0;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    return (uint64_t)lfd;
}

uint64_t epoll_ctl_impl(uint64_t epfd, uint64_t op, uint64_t fd, uint64_t evptr)
{
    ssfl_fd_meta em;
    int32_t rc = ssfl_fd_snapshot((int32_t)epfd, &em);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (em.kind != SSFL_VK_EPOLL) return (uint64_t)(int64_t)-EINVAL;
    if (op > kEpollCtlMod || op < kEpollCtlAdd)
        return (uint64_t)(int64_t)-EINVAL;
    if ((int32_t)epfd == (int32_t)fd) return (uint64_t)(int64_t)-EINVAL;
    if (em.obj_id < 0 || em.obj_id >= kMaxEpoll) return (uint64_t)(int64_t)-EBADF;
    ssfl_fd_meta tm;
    rc = ssfl_fd_snapshot((int32_t)fd, &tm);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (tm.kind == SSFL_VK_EPOLL) return (uint64_t)(int64_t)-EINVAL;
    uint8_t evbuf[12];
    uint32_t events = 0;
    uint64_t data = 0;
    if (op != kEpollCtlDel) {
        if (!evptr) return (uint64_t)(int64_t)-EFAULT;
        if (!ssfl_copy_from_user(evbuf, evptr, sizeof(evbuf)))
            return (uint64_t)(int64_t)-EFAULT;
        ssfl_memcpy(&events, evbuf, 4u);
        ssfl_memcpy(&data, evbuf + 4, 8u);
    }
    uint64_t fl = ssfl_lock();
    ssfl_epoll_obj *eo = &g_epolls[em.obj_id];
    if (!eo->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    int32_t found = -1;
    int32_t freei = -1;
    for (int32_t i = 0; i < kMaxEpItems; i++) {
        if (eo->items[i].used && eo->items[i].fd == (int32_t)fd) { found = i; break; }
        if (!eo->items[i].used && freei < 0) freei = i;
    }
    if (op == kEpollCtlAdd) {
        if (found >= 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EEXIST; }
        if (freei < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOSPC; }
        eo->items[freei].used = 1;
        eo->items[freei].fd = (int32_t)fd;
        eo->items[freei].events = events;
        eo->items[freei].data = data;
        eo->items[freei].notified = 0;
    } else if (op == kEpollCtlMod) {
        if (found < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
        eo->items[found].events = events;
        eo->items[found].data = data;
        eo->items[found].notified = 0;
    } else {
        if (found < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
        eo->items[found].used = 0;
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t epoll_wait_impl(uint64_t epfd, uint64_t events, uint64_t max,
                         uint64_t timeout, uint64_t sigmask, uint64_t sigsetsize,
                         bool has_sigmask, bool use_timespec)
{
    if ((int64_t)max <= 0 || max > 1024u) return (uint64_t)(int64_t)-EINVAL;
    if (!events) return (uint64_t)(int64_t)-EFAULT;
    ssfl_fd_meta em;
    int32_t rc = ssfl_fd_snapshot((int32_t)epfd, &em);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (em.kind != SSFL_VK_EPOLL) return (uint64_t)(int64_t)-EINVAL;
    if (em.obj_id < 0 || em.obj_id >= kMaxEpoll) return (uint64_t)(int64_t)-EBADF;
    /* epoll_pwait/pwait2：等待期间临时替换信号掩码，返回前恢复。 */
    ssfl_sigwait_ctx sigctx;
    sigctx.active = false;
    if (has_sigmask) {
        int32_t mrc = ssfl_sigctx_begin(sigmask, sigsetsize, false, &sigctx);
        if (mrc < 0) return (uint64_t)(int64_t)mrc;
    }
    int64_t timeout_ms = (int64_t)timeout;
    if (use_timespec) {
        if (timeout == 0 || timeout == (uint64_t)-1) timeout_ms = -1;
        else {
            ssfl_timespec ts;
            if (!ssfl_copy_from_user(&ts, timeout, sizeof(ts))) {
                ssfl_sigctx_end(&sigctx);
                return (uint64_t)(int64_t)-EFAULT;
            }
            if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000ll) {
                ssfl_sigctx_end(&sigctx);
                return (uint64_t)(int64_t)-EINVAL;
            }
            timeout_ms = ts.tv_sec * 1000ll + ts.tv_nsec / 1000000ll;
            if (ts.tv_sec > 0 && timeout_ms == 0) timeout_ms = 1;
        }
    } else if (timeout != (uint64_t)-1 && (int64_t)timeout < 0) {
        timeout_ms = -1;
    }
    uint64_t start = ssfl_now_ms();
    uint64_t ret = 0;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_epoll_obj *eo = &g_epolls[em.obj_id];
        if (!eo->used) { ssfl_unlock(fl); ret = (uint64_t)(int64_t)-EBADF; break; }
        ssfl_epitem snap[kMaxEpItems];
        ssfl_memcpy(snap, eo->items, sizeof(snap));
        ssfl_unlock(fl);
        uint64_t out_n = 0;
        for (int32_t i = 0; i < kMaxEpItems && out_n < max; i++) {
            if (!snap[i].used) continue;
            ssfl_fd_meta fm;
            if (ssfl_fd_snapshot(snap[i].fd, &fm) < 0) continue;
            uint32_t want = snap[i].events & ~(kEpollOneShot | kEpollEt);
            uint32_t rev = ssfl_fd_ready(&fm, want | kPollErr | kPollHup);
            uint32_t report = rev & (want | kPollErr | kPollHup | kPollRdhup);
            bool is_et = (snap[i].events & kEpollEt) != 0;
            bool emit;
            if (is_et) {
                /* 边沿触发：就绪边沿上报一次，保持已通知直到状态回落。 */
                emit = report != 0u && !snap[i].notified;
            } else {
                emit = report != 0u;
            }
            /* 未就绪的 ET 项清除已通知状态，允许下次就绪重新上报。 */
            if (is_et && report == 0u) {
                fl = ssfl_lock();
                for (int32_t j = 0; j < kMaxEpItems; j++) {
                    if (g_epolls[em.obj_id].items[j].used &&
                        g_epolls[em.obj_id].items[j].fd == snap[i].fd)
                        g_epolls[em.obj_id].items[j].notified = 0;
                }
                ssfl_unlock(fl);
            }
            if (!emit) continue;
            uint8_t evb[12];
            ssfl_memcpy(evb, &report, 4u);
            ssfl_memcpy(evb + 4, &snap[i].data, 8u);
            if (!ssfl_copy_to_user(events + out_n * 12u, evb, sizeof(evb))) {
                ssfl_sigctx_end(&sigctx);
                return out_n > 0 ? (uint64_t)(int64_t)out_n
                                 : (uint64_t)(int64_t)-EFAULT;
            }
            out_n++;
            fl = ssfl_lock();
            for (int32_t j = 0; j < kMaxEpItems; j++) {
                if (g_epolls[em.obj_id].items[j].used &&
                    g_epolls[em.obj_id].items[j].fd == snap[i].fd) {
                    if (is_et) g_epolls[em.obj_id].items[j].notified = 1;
                    if (snap[i].events & kEpollOneShot) {
                        g_epolls[em.obj_id].items[j].events &= ~(kPollIn | kPollOut);
                        g_epolls[em.obj_id].items[j].notified = 0;
                    }
                }
            }
            ssfl_unlock(fl);
        }
        if (out_n > 0) { ret = out_n; break; }
        if (timeout_ms == 0) break;
        if (timeout_ms > 0 && ssfl_now_ms() - start >= (uint64_t)timeout_ms) break;
        if (ssfl_wait_pending()) { ret = (uint64_t)(int64_t)-EINTR; break; }
        Schedule::Yield();
    }
    ssfl_sigctx_end(&sigctx);
    return ret;
}

uint64_t inotify_init_impl(uint64_t flags, bool is1)
{
    if (flags & ~(kLinuxO_CLOEXEC | kLinuxO_NONBLOCK))
        return (uint64_t)(int64_t)-EINVAL;
    if (!is1 && flags != 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (int32_t i = 0; i < kMaxInotify; i++) {
        if (!g_inotifys[i].used) { id = i; break; }
    }
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMFILE; }
    ssfl_memset(&g_inotifys[id], 0, sizeof(g_inotifys[id]));
    g_inotifys[id].used = 1;
    g_inotifys[id].refs = 1;
    g_inotifys[id].flags = (uint32_t)flags;
    g_inotifys[id].next_wd = 1;
    ssfl_unlock(fl);
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_INOTIFY;
    m.obj_id = id;
    m.flags = (uint32_t)flags & kLinuxO_NONBLOCK;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "anon_inode:inotify");
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, (uint32_t)flags, &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        g_inotifys[id].used = 0;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    return (uint64_t)lfd;
}

uint64_t inotify_add_impl(uint64_t fd, uint64_t upath, uint64_t mask)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_INOTIFY) return (uint64_t)(int64_t)-EINVAL;
    if (m.obj_id < 0 || m.obj_id >= kMaxInotify) return (uint64_t)(int64_t)-EBADF;
    if (mask == 0 || (mask & ~(kInAllEvents | 0x20000000u | 0x40000000u)))
        return (uint64_t)(int64_t)-EINVAL;
    ssfl_path_info pi;
    rc = ssfl_resolve_info(upath, kAT_FDCWD, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (pi.kind == SSFL_VK_NONE) return (uint64_t)(int64_t)-ENOENT;
    uint64_t fl = ssfl_lock();
    ssfl_inotify_obj *o = &g_inotifys[m.obj_id];
    if (!o->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    for (int32_t i = 0; i < kMaxInotifyWatches; i++) {
        if (o->watches[i].used && ssfl_streq(o->watches[i].path, pi.vpath)) {
            o->watches[i].mask = (uint32_t)mask;
            int32_t wd = o->watches[i].wd;
            ssfl_unlock(fl);
            return (uint64_t)wd;
        }
    }
    for (int32_t i = 0; i < kMaxInotifyWatches; i++) {
        if (!o->watches[i].used) {
            o->watches[i].used = 1;
            o->watches[i].wd = o->next_wd++;
            o->watches[i].mask = (uint32_t)mask;
            ssfl_strcpy_cap(o->watches[i].path, sizeof(o->watches[i].path), pi.vpath);
            int32_t wd = o->watches[i].wd;
            ssfl_unlock(fl);
            return (uint64_t)wd;
        }
    }
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)-ENOSPC;
}

uint64_t inotify_rm_impl(uint64_t fd, uint64_t wd)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_INOTIFY) return (uint64_t)(int64_t)-EINVAL;
    if (m.obj_id < 0 || m.obj_id >= kMaxInotify) return (uint64_t)(int64_t)-EBADF;
    if (wd == 0 || wd > 0x7fffffffULL) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    ssfl_inotify_obj *o = &g_inotifys[m.obj_id];
    if (!o->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    for (int32_t i = 0; i < kMaxInotifyWatches; i++) {
        if (o->watches[i].used && o->watches[i].wd == (int32_t)wd) {
            uint32_t ignored[4] = { (uint32_t)wd, kInIgnored, 0, 0 };
            uint32_t slot = (o->ev_head + o->ev_count) % kMaxInotifyEvents;
            if (o->ev_count < kMaxInotifyEvents) {
                o->events[slot].wd = (int32_t)ignored[0];
                o->events[slot].mask = ignored[1];
                o->events[slot].cookie = 0;
                o->events[slot].len = 0;
                o->ev_count++;
            }
            o->watches[i].used = 0;
            ssfl_unlock(fl);
            return 0;
        }
    }
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)-EINVAL;
}

uint64_t inotify_read_impl(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count)
{
    if (m->obj_id < 0 || m->obj_id >= kMaxInotify)
        return (uint64_t)(int64_t)-EBADF;
    if (count < 16u) return (uint64_t)(int64_t)-EINVAL;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_inotify_obj *o = &g_inotifys[m->obj_id];
        if (!o->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        if (o->ev_count > 0) {
            uint64_t done = 0;
            while (o->ev_count > 0) {
                ssfl_inotify_event *ev = &o->events[o->ev_head];
                uint32_t total = 16u + ev->len;
                if (done + total > count) break;
                if (done > 0 && total > count - done) break;
                uint8_t hdr[16];
                ssfl_wr32(hdr + 0, (uint32_t)ev->wd);
                ssfl_wr32(hdr + 4, ev->mask);
                ssfl_wr32(hdr + 8, ev->cookie);
                ssfl_wr32(hdr + 12, ev->len);
                if (!ssfl_copy_to_user(ubuf + done, hdr, 16u) ||
                    (ev->len && !ssfl_copy_to_user(ubuf + done + 16u, ev->name, ev->len))) {
                    ssfl_unlock(fl);
                    return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
                }
                done += total;
                o->ev_head = (o->ev_head + 1u) % kMaxInotifyEvents;
                o->ev_count--;
            }
            ssfl_unlock(fl);
            return done;
        }
        bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0 ||
                        (o->flags & kLinuxO_NONBLOCK) != 0;
        ssfl_unlock(fl);
        if (nonblock) return (uint64_t)(int64_t)-EAGAIN;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint32_t inotify_poll_impl(const ssfl_fd_meta *m)
{
    if (m->obj_id < 0 || m->obj_id >= kMaxInotify) return kPollNval;
    uint64_t fl = ssfl_lock();
    uint32_t rev = 0;
    if (!g_inotifys[m->obj_id].used) rev = kPollNval;
    else if (g_inotifys[m->obj_id].ev_count > 0) rev |= kPollIn;
    ssfl_unlock(fl);
    return rev;
}

/* 把事件放进所有匹配的 inotify 实例。调用方不得持有 g_ssfl_lock。 */
void inotify_emit_impl(const char *vpath, uint32_t mask, const char *name)
{
    if (!vpath) return;
    const char *slash = nullptr;
    for (const char *p = vpath; *p; p++) if (*p == '/') slash = p;
    size_t name_len = name ? ssfl_strlen(name) : 0;
    if (name_len > 47u) name_len = 47u;
    uint64_t fl = ssfl_lock();
    for (int32_t oi = 0; oi < kMaxInotify; oi++) {
        ssfl_inotify_obj *o = &g_inotifys[oi];
        if (!o->used) continue;
        for (int32_t wi = 0; wi < kMaxInotifyWatches; wi++) {
            ssfl_inotify_watch *w = &o->watches[wi];
            if (!w->used) continue;
            bool match = ssfl_streq(w->path, vpath);
            if (!match && name && slash) {
                char parent[kPathMax];
                size_t plen = (size_t)(slash - vpath);
                if (plen == 0) { parent[0] = '/'; parent[1] = 0; }
                else {
                    if (plen >= sizeof(parent)) plen = sizeof(parent) - 1u;
                    ssfl_memcpy(parent, vpath, plen);
                    parent[plen] = '\0';
                }
                match = ssfl_streq(w->path, parent);
            }
            if (!match) continue;
            uint32_t eff = mask & w->mask;
            if (!eff) continue;
            if (o->ev_count >= kMaxInotifyEvents) continue;
            uint32_t slot = (o->ev_head + o->ev_count) % kMaxInotifyEvents;
            ssfl_inotify_event *ev = &o->events[slot];
            ev->wd = w->wd;
            ev->mask = eff;
            ev->cookie = 0;
            uint32_t len = (uint32_t)((name_len + 16u) & ~15u);
            ev->len = len;
            ssfl_memset(ev->name, 0, sizeof(ev->name));
            if (name) ssfl_memcpy(ev->name, name, name_len);
            o->ev_count++;
        }
    }
    ssfl_unlock(fl);
}

/* ---- POSIX message queues ---- */
int32_t find_mqueue_name(const char *name)
{
    for (int32_t i = 0; i < kMaxMqueue; i++)
        if (g_mqueues[i].used && g_mqueues[i].named &&
            ssfl_streq(g_mqueues[i].name, name))
            return i;
    return -1;
}

uint64_t mq_open_impl(uint64_t uname, uint64_t oflag, uint64_t mode, uint64_t attr_ptr)
{
    char name[64];
    if (ssfl_user_cstr(name, sizeof(name), uname) < 0)
        return (uint64_t)(int64_t)-EINVAL;
    if (name[0] != '/' || name[1] == '\0') return (uint64_t)(int64_t)-EINVAL;
    uint32_t of = (uint32_t)oflag;
    if (of & ~(kLinuxO_RDONLY | kLinuxO_WRONLY | kLinuxO_RDWR |
               kLinuxO_CREAT | kLinuxO_EXCL | kLinuxO_NONBLOCK | kLinuxO_CLOEXEC))
        return (uint64_t)(int64_t)-EINVAL;
    uint64_t maxmsg = 8, msgsize = kMqMsgMax;
    if (attr_ptr) {
        uint64_t a[8];
        if (!ssfl_copy_from_user(a, attr_ptr, sizeof(a)))
            return (uint64_t)(int64_t)-EFAULT;
        maxmsg = a[1];
        msgsize = a[2];
        if (maxmsg == 0 || maxmsg > kMaxMqMsgs) return (uint64_t)(int64_t)-EINVAL;
        if (msgsize == 0 || msgsize > kMqMsgMax) return (uint64_t)(int64_t)-EINVAL;
    }
    uint64_t fl = ssfl_lock();
    int32_t id = find_mqueue_name(name);
    if (id >= 0) {
        if ((of & (kLinuxO_CREAT | kLinuxO_EXCL)) == (kLinuxO_CREAT | kLinuxO_EXCL)) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EEXIST;
        }
        g_mqueues[id].refs++;
        ssfl_unlock(fl);
    } else {
        if (!(of & kLinuxO_CREAT)) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
        id = -1;
        for (int32_t i = 0; i < kMaxMqueue; i++)
            if (!g_mqueues[i].used) { id = i; break; }
        if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMFILE; }
        ssfl_memset(&g_mqueues[id], 0, sizeof(g_mqueues[id]));
        g_mqueues[id].used = 1;
        g_mqueues[id].refs = 1;
        g_mqueues[id].named = 1;
        g_mqueues[id].maxmsg = maxmsg;
        g_mqueues[id].msgsize = msgsize;
        ssfl_strcpy_cap(g_mqueues[id].name, sizeof(g_mqueues[id].name), name);
        ssfl_unlock(fl);
    }
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_MQ;
    m.obj_id = id;
    m.flags = (of & (kLinuxO_RDONLY | kLinuxO_WRONLY | kLinuxO_NONBLOCK | kLinuxO_CLOEXEC));
    m.mq_flags = (of & kLinuxO_NONBLOCK) ? 1 : 0;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "mqueue");
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, of & (kLinuxO_NONBLOCK | kLinuxO_CLOEXEC), &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        if (--g_mqueues[id].refs <= 0) g_mqueues[id].used = 0;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    return (uint64_t)lfd;
}

uint64_t mq_unlink_impl(uint64_t uname)
{
    char name[64];
    if (ssfl_user_cstr(name, sizeof(name), uname) < 0)
        return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    int32_t id = find_mqueue_name(name);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
    g_mqueues[id].named = 0;
    ssfl_unlock(fl);
    return 0;
}

uint64_t mq_send_impl(uint64_t fd, uint64_t umsg, uint64_t len, uint64_t prio,
                      uint64_t abs_timeout)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_MQ) return (uint64_t)(int64_t)-EBADF;
    if (m.flags & kLinuxO_RDONLY) return (uint64_t)(int64_t)-EBADF;
    if (prio > 32768u) return (uint64_t)(int64_t)-EINVAL;
    if (m.obj_id < 0 || m.obj_id >= kMaxMqueue) return (uint64_t)(int64_t)-EBADF;
    uint8_t tmp[kMqMsgMax];
    if (len > kMqMsgMax) return (uint64_t)(int64_t)-EMSGSIZE;
    if (len && !ssfl_copy_from_user(tmp, umsg, len)) return (uint64_t)(int64_t)-EFAULT;
    uint64_t deadline = 0;
    bool has_deadline = false;
    if (abs_timeout) {
        ssfl_timespec ts;
        if (!ssfl_copy_from_user(&ts, abs_timeout, sizeof(ts)))
            return (uint64_t)(int64_t)-EFAULT;
        deadline = (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
        has_deadline = true;
    }
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_mqueue_obj *q = &g_mqueues[m.obj_id];
        if (!q->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        if (len > q->msgsize) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMSGSIZE; }
        if (q->count < q->maxmsg) {
            ssfl_mq_msg *msg = &q->msgs[(q->head + q->count) % kMaxMqMsgs];
            msg->prio = (uint32_t)prio;
            msg->len = (uint32_t)len;
            if (len) ssfl_memcpy(msg->data, tmp, len);
            q->count++;
            ssfl_unlock(fl);
            return 0;
        }
        bool nonblock = (m.flags & kLinuxO_NONBLOCK) != 0;
        ssfl_unlock(fl);
        if (nonblock) return (uint64_t)(int64_t)-EAGAIN;
        if (has_deadline && ssfl_now_ms() >= deadline) return (uint64_t)(int64_t)-ETIMEDOUT;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint64_t mq_receive_impl(uint64_t fd, uint64_t umsg, uint64_t len,
                         uint64_t prio_ptr, uint64_t abs_timeout)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_MQ) return (uint64_t)(int64_t)-EBADF;
    if ((m.flags & kLinuxO_ACCMODE) == kLinuxO_WRONLY) return (uint64_t)(int64_t)-EBADF;
    if (m.obj_id < 0 || m.obj_id >= kMaxMqueue) return (uint64_t)(int64_t)-EBADF;
    uint64_t deadline = 0;
    bool has_deadline = false;
    if (abs_timeout) {
        ssfl_timespec ts;
        if (!ssfl_copy_from_user(&ts, abs_timeout, sizeof(ts)))
            return (uint64_t)(int64_t)-EFAULT;
        deadline = (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
        has_deadline = true;
    }
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_mqueue_obj *q = &g_mqueues[m.obj_id];
        if (!q->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        if (len < q->msgsize) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMSGSIZE; }
        if (q->count > 0) {
            ssfl_mq_msg *msg = &q->msgs[q->head];
            uint32_t mlen = msg->len;
            uint32_t mprio = msg->prio;
            uint8_t copy[kMqMsgMax];
            ssfl_memcpy(copy, msg->data, mlen);
            q->head = (q->head + 1u) % kMaxMqMsgs;
            q->count--;
            ssfl_unlock(fl);
            if (mlen && !ssfl_copy_to_user(umsg, copy, mlen))
                return (uint64_t)(int64_t)-EFAULT;
            if (prio_ptr && !ssfl_copy_to_user(prio_ptr, &mprio, 4u))
                return (uint64_t)(int64_t)-EFAULT;
            return mlen;
        }
        bool nonblock = (m.flags & kLinuxO_NONBLOCK) != 0;
        ssfl_unlock(fl);
        if (nonblock) return (uint64_t)(int64_t)-EAGAIN;
        if (has_deadline && ssfl_now_ms() >= deadline) return (uint64_t)(int64_t)-ETIMEDOUT;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint64_t mq_getsetattr_impl(uint64_t fd, uint64_t newattr, uint64_t oldattr)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_MQ) return (uint64_t)(int64_t)-EBADF;
    if (newattr) return (uint64_t)(int64_t)-EINVAL;
    if (oldattr) {
        uint64_t a[8];
        if (!ssfl_copy_from_user(a, oldattr, sizeof(a)))
            return (uint64_t)(int64_t)-EFAULT;
        if (m.obj_id < 0 || m.obj_id >= kMaxMqueue) return (uint64_t)(int64_t)-EBADF;
        uint64_t fl = ssfl_lock();
        ssfl_mqueue_obj *q = &g_mqueues[m.obj_id];
        if (!q->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        uint64_t out[9];
        out[0] = q->flags | (uint64_t)m.mq_flags;
        out[1] = q->maxmsg;
        out[2] = q->msgsize;
        out[3] = q->count;
        out[4] = 0; out[5] = 0; out[6] = 0; out[7] = 0;
        ssfl_unlock(fl);
        if (!ssfl_copy_to_user(oldattr, out, 64u))
            return (uint64_t)(int64_t)-EFAULT;
    }
    (void)newattr;
    return 0;
}

/* ---- SysV 共享内存 ---- */
int32_t find_shm_id(int32_t id)
{
    for (int32_t i = 0; i < kMaxShm; i++)
        if (g_shms[i].used && g_shms[i].id == id) return i;
    return -1;
}

int32_t find_shm_key(int32_t key)
{
    for (int32_t i = 0; i < kMaxShm; i++)
        if (g_shms[i].used && g_shms[i].key == key) return i;
    return -1;
}

uint64_t shmget_impl(uint64_t key_raw, uint64_t size, uint64_t shmflg)
{
    int32_t key = (int32_t)key_raw;
    uint32_t mode = (uint32_t)shmflg & 0777u;
    bool creat = (shmflg & 01000u) != 0;
    bool excl = (shmflg & 02000u) != 0;
    if (size > kShmMaxPages * 4096u) size = kShmMaxPages * 4096u;
    if (key == 0) { creat = true; excl = false; }
    uint64_t fl = ssfl_lock();
    int32_t idx = key == 0 ? -1 : find_shm_key(key);
    if (idx >= 0) {
        if (excl && creat) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EEXIST; }
        if (size > g_shms[idx].size) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        int32_t id = g_shms[idx].id;
        ssfl_unlock(fl);
        return (uint64_t)id;
    }
    if (!creat) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
    idx = -1;
    for (int32_t i = 0; i < kMaxShm; i++)
        if (!g_shms[i].used) { idx = i; break; }
    if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOSPC; }
    uint64_t pages = (size + 4095u) / 4096u;
    if (pages == 0) pages = 1;
    uint64_t phys[kShmMaxPages];
    ssfl_memset(phys, 0, sizeof(phys));
    for (uint64_t p = 0; p < pages; p++) {
        void *pg = PMM::Request();
        if (!pg) {
            for (uint64_t q = 0; q < p; q++) PMM::Free((void *)phys[q]);
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-ENOMEM;
        }
        phys[p] = (uint64_t)pg;
        ssfl_memset((void *)(phys[p] + hhdm_offset), 0, 4096u);
    }
    ssfl_memset(&g_shms[idx], 0, sizeof(g_shms[idx]));
    g_shms[idx].used = 1;
    g_shms[idx].key = key;
    g_shms[idx].id = g_next_shm_id++;
    g_shms[idx].mode = mode;
    g_shms[idx].size = pages * 4096u;
    g_shms[idx].pages = (uint32_t)pages;
    for (uint64_t p = 0; p < pages; p++) g_shms[idx].phys[p] = phys[p];
    int32_t id = g_shms[idx].id;
    ssfl_unlock(fl);
    return (uint64_t)id;
}

uint64_t shmat_impl(uint64_t shmid_raw, uint64_t shmaddr, uint64_t shmflg)
{
    int32_t shmid = (int32_t)shmid_raw;
    uint64_t fl = ssfl_lock();
    int32_t idx = find_shm_id(shmid);
    if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    uint32_t pages = g_shms[idx].pages;
    uint64_t phys[kShmMaxPages];
    ssfl_memcpy(phys, g_shms[idx].phys, sizeof(phys));
    ssfl_unlock(fl);
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;
    uint64_t vflags = MM_READ | MM_WRITE | MM_USER;
    if (shmflg & 010000u) vflags = MM_READ | MM_USER;
    uint64_t hint = shmaddr;
    if (hint && (shmflg & 020000u)) hint &= ~4095ull;
    if (hint && (hint & 4095u)) return (uint64_t)(int64_t)-EINVAL;
    spinlock_lock(&pm->vma_lock);
    uint64_t base = VMM::VMA::InternalAlloc(pm, pages, vflags, hint);
    if (!base) { spinlock_unlock(&pm->vma_lock); return (uint64_t)(int64_t)-ENOMEM; }
    spinlock_lock(&pm->pt_lock);
    for (uint32_t i = 0; i < pages; i++)
        VMM::Map4K(pm, base + (uint64_t)i * 4096u, phys[i], vflags);
    VMM::NewMapping(pm, base, pages, vflags);
    spinlock_unlock(&pm->pt_lock);
    spinlock_unlock(&pm->vma_lock);
    int32_t pid = ssfl_cur_pid();
    fl = ssfl_lock();
    for (int32_t i = 0; i < 16; i++) {
        if (!g_shm_atts[i].used) {
            g_shm_atts[i].used = 1;
            g_shm_atts[i].pid = pid;
            g_shm_atts[i].shmid = shmid;
            g_shm_atts[i].addr = base;
            g_shm_atts[i].pages = pages;
            break;
        }
    }
    ssfl_unlock(fl);
    return base;
}

void detach_range_locked(uint64_t addr, uint32_t pages)
{
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return;
    for (uint32_t i = 0; i < pages; i++) VMM::Unmap(pm, addr + (uint64_t)i * 4096u);
    spinlock_lock(&pm->vma_lock);
    for (;;) {
        vma_region_t *r = VMM::VMA::FindRegion(pm, addr);
        if (!r) break;
        VMM::VMA::RemoveRegion(pm, r);
        break;
    }
    spinlock_unlock(&pm->vma_lock);
}

uint64_t shmdt_impl(uint64_t addr)
{
    if ((addr & 4095u) != 0) return (uint64_t)(int64_t)-EINVAL;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    for (int32_t i = 0; i < 16; i++) {
        if (g_shm_atts[i].used && g_shm_atts[i].pid == pid &&
            g_shm_atts[i].addr == addr) {
            uint32_t pages = g_shm_atts[i].pages;
            g_shm_atts[i].used = 0;
            ssfl_unlock(fl);
            detach_range_locked(addr, pages);
            return 0;
        }
    }
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)-EINVAL;
}

uint64_t shmctl_impl(uint64_t shmid_raw, uint64_t cmd, uint64_t buf)
{
    int32_t shmid = (int32_t)shmid_raw;
    uint64_t fl = ssfl_lock();
    int32_t idx = find_shm_id(shmid);
    if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    if (cmd == 0) { /* IPC_RMID */
        for (int32_t i = 0; i < 16; i++)
            if (g_shm_atts[i].used && g_shm_atts[i].shmid == shmid)
                g_shm_atts[i].used = 0;
        for (uint32_t p = 0; p < g_shms[idx].pages; p++)
            PMM::Free((void *)g_shms[idx].phys[p]);
        g_shms[idx].used = 0;
        ssfl_unlock(fl);
        return 0;
    }
    if (cmd == 2) { /* IPC_STAT */
        uint8_t st[112];
        ssfl_memset(st, 0, sizeof(st));
        ssfl_wr32(st + 0, (uint32_t)g_shms[idx].key);
        ssfl_wr32(st + 4, 0);
        ssfl_wr32(st + 8, 0);
        ssfl_wr32(st + 12, 0);
        ssfl_wr32(st + 16, 0);
        ssfl_wr32(st + 20, g_shms[idx].mode);
        ssfl_wr64(st + 64, 0);
        ssfl_wr64(st + 72, g_shms[idx].size);
        uint64_t nattch = 0;
        for (int32_t i = 0; i < 16; i++)
            if (g_shm_atts[i].used && g_shm_atts[i].shmid == shmid) nattch++;
        ssfl_wr64(st + 88, nattch);
        ssfl_unlock(fl);
        if (!ssfl_copy_to_user(buf, st, sizeof(st)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    if (cmd == 1) { /* IPC_SET */
        uint32_t mode = 0;
        if (!ssfl_copy_from_user(&mode, buf + 20, 4u)) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EFAULT;
        }
        g_shms[idx].mode = mode & 0777u;
        ssfl_unlock(fl);
        return 0;
    }
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)-EINVAL;
}

/* ---- SysV 信号量 ---- */
uint64_t semget_impl(uint64_t key_raw, uint64_t nsems, uint64_t semflg)
{
    int32_t key = (int32_t)key_raw;
    bool creat = (semflg & 01000u) != 0;
    bool excl = (semflg & 02000u) != 0;
    if (nsems == 0 || nsems > kMaxSem) return (uint64_t)(int64_t)-EINVAL;
    if (key == 0) { creat = true; excl = false; }
    uint64_t fl = ssfl_lock();
    for (int32_t i = 0; i < kMaxSemSet; i++) {
        if (g_sem_sets[i].used && g_sem_sets[i].key == key && key != 0) {
            if (creat && excl) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EEXIST; }
            if (nsems > g_sem_sets[i].count) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
            int32_t id = g_sem_sets[i].id;
            ssfl_unlock(fl);
            return (uint64_t)id;
        }
    }
    if (!creat) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
    int32_t idx = -1;
    for (int32_t i = 0; i < kMaxSemSet; i++)
        if (!g_sem_sets[i].used) { idx = i; break; }
    if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOSPC; }
    ssfl_memset(&g_sem_sets[idx], 0, sizeof(g_sem_sets[idx]));
    g_sem_sets[idx].used = 1;
    g_sem_sets[idx].key = key;
    g_sem_sets[idx].id = g_next_sem_id++;
    g_sem_sets[idx].mode = (uint32_t)semflg & 0777u;
    g_sem_sets[idx].count = (uint32_t)nsems;
    for (uint32_t i = 0; i < nsems; i++) g_sem_sets[idx].sems[i].val = 0;
    int32_t id = g_sem_sets[idx].id;
    ssfl_unlock(fl);
    return (uint64_t)id;
}

int32_t find_sem_id(int32_t id)
{
    for (int32_t i = 0; i < kMaxSemSet; i++)
        if (g_sem_sets[i].used && g_sem_sets[i].id == id) return i;
    return -1;
}

struct ssfl_sembuf {
    uint16_t num;
    int16_t op;
    int16_t flg;
};

uint64_t semtimedop_impl(uint64_t semid_raw, uint64_t sops, uint64_t nsops,
                         uint64_t timeout)
{
    int32_t semid = (int32_t)semid_raw;
    if (nsops == 0 || nsops > kMaxSemOps) return (uint64_t)(int64_t)-E2BIG;
    ssfl_sembuf ops[kMaxSemOps];
    if (!ssfl_copy_from_user(ops, sops, nsops * sizeof(ssfl_sembuf)))
        return (uint64_t)(int64_t)-EFAULT;
    uint64_t deadline_ms = 0;
    bool timed = false;
    if (timeout) {
        ssfl_timespec ts;
        if (!ssfl_copy_from_user(&ts, timeout, sizeof(ts)))
            return (uint64_t)(int64_t)-EFAULT;
        if (ts.tv_sec < 0 || ts.tv_nsec < 0) return (uint64_t)(int64_t)-EINVAL;
        deadline_ms = ssfl_now_ms() +
                      (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
        timed = true;
    }
    for (;;) {
        uint64_t fl = ssfl_lock();
        int32_t idx = find_sem_id(semid);
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        ssfl_sem_set *ss = &g_sem_sets[idx];
        bool ok = true;
        for (uint64_t i = 0; i < nsops; i++) {
            if (ops[i].num >= ss->count) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EFBIG; }
            int32_t v = ss->sems[ops[i].num].val;
            if (ops[i].op < 0 && v < -ops[i].op) { ok = false; break; }
            if (ops[i].op == 0 && v != 0) { ok = false; break; }
        }
        if (ok) {
            for (uint64_t i = 0; i < nsops; i++) {
                ss->sems[ops[i].num].val += ops[i].op;
                ss->sems[ops[i].num].last_pid = ssfl_cur_pid();
            }
            ssfl_unlock(fl);
            return 0;
        }
        bool nowait = false;
        for (uint64_t i = 0; i < nsops; i++)
            if (ops[i].flg & 04000) nowait = true;
        ssfl_unlock(fl);
        if (nowait) return (uint64_t)(int64_t)-EAGAIN;
        if (timed && ssfl_now_ms() >= deadline_ms) return (uint64_t)(int64_t)-ETIMEDOUT;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint64_t semctl_impl(uint64_t semid_raw, uint64_t semnum, uint64_t cmd, uint64_t arg)
{
    int32_t semid = (int32_t)semid_raw;
    uint64_t fl = ssfl_lock();
    int32_t idx = find_sem_id(semid);
    if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    ssfl_sem_set *ss = &g_sem_sets[idx];
    switch ((uint32_t)cmd & 0xffffu) {
    case 0: /* IPC_RMID */
        ss->used = 0;
        ssfl_unlock(fl);
        return 0;
    case 12: { /* GETVAL */
        if (semnum >= ss->count) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        int32_t v = ss->sems[semnum].val;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)v;
    }
    case 13: { /* GETALL */
        if (arg == 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT; }
        int32_t vals[kMaxSem];
        for (uint32_t i = 0; i < ss->count; i++) vals[i] = ss->sems[i].val;
        uint32_t n = ss->count;
        ssfl_unlock(fl);
        if (!ssfl_copy_to_user(arg, vals, n * sizeof(int32_t)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    case 14: { /* GETPID */
        if (semnum >= ss->count) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        int32_t p = ss->sems[semnum].last_pid;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)p;
    }
    case 15: { /* GETNCNT */
        if (semnum >= ss->count) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        ssfl_unlock(fl);
        return 0;
    }
    case 16: { /* SETVAL */
        if (semnum >= ss->count) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        int32_t v = (int32_t)arg;
        if (v < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ERANGE; }
        ss->sems[semnum].val = v;
        ssfl_unlock(fl);
        return 0;
    }
    case 17: { /* SETALL */
        if (arg == 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT; }
        int32_t vals[kMaxSem];
        if (!ssfl_copy_from_user(vals, arg, ss->count * sizeof(int32_t))) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EFAULT;
        }
        for (uint32_t i = 0; i < ss->count; i++) {
            if (vals[i] < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ERANGE; }
            ss->sems[i].val = vals[i];
        }
        ssfl_unlock(fl);
        return 0;
    }
    case 2: { /* IPC_STAT */
        uint8_t st[112];
        ssfl_memset(st, 0, sizeof(st));
        ssfl_wr32(st + 0, (uint32_t)ss->key);
        ssfl_wr32(st + 20, ss->mode);
        ssfl_wr64(st + 72, ss->count);
        ssfl_unlock(fl);
        if (!ssfl_copy_to_user(arg, st, sizeof(st)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    case 1: { /* IPC_SET */
        uint32_t mode = 0;
        if (!ssfl_copy_from_user(&mode, arg + 20, 4u)) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EFAULT;
        }
        ss->mode = mode & 0777u;
        ssfl_unlock(fl);
        return 0;
    }
    default:
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EINVAL;
    }
}

/* ---- SysV 消息队列 ---- */
uint64_t msgget_impl(uint64_t key_raw, uint64_t msgflg)
{
    int32_t key = (int32_t)key_raw;
    bool creat = (msgflg & 01000u) != 0;
    bool excl = (msgflg & 02000u) != 0;
    if (key == 0) { creat = true; excl = false; }
    uint64_t fl = ssfl_lock();
    for (int32_t i = 0; i < kMaxMsgq; i++) {
        if (g_msgqs[i].used && g_msgqs[i].key == key && key != 0) {
            if (creat && excl) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EEXIST; }
            int32_t id = g_msgqs[i].id;
            ssfl_unlock(fl);
            return (uint64_t)id;
        }
    }
    if (!creat) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
    int32_t idx = -1;
    for (int32_t i = 0; i < kMaxMsgq; i++)
        if (!g_msgqs[i].used) { idx = i; break; }
    if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOSPC; }
    ssfl_memset(&g_msgqs[idx], 0, sizeof(g_msgqs[idx]));
    g_msgqs[idx].used = 1;
    g_msgqs[idx].key = key;
    g_msgqs[idx].id = g_next_msg_id++;
    g_msgqs[idx].mode = (uint32_t)msgflg & 0777u;
    int32_t id = g_msgqs[idx].id;
    ssfl_unlock(fl);
    return (uint64_t)id;
}

int32_t find_msgq_id(int32_t id)
{
    for (int32_t i = 0; i < kMaxMsgq; i++)
        if (g_msgqs[i].used && g_msgqs[i].id == id) return i;
    return -1;
}

uint64_t msgsnd_impl(uint64_t msqid_raw, uint64_t msgp, uint64_t msgsz, uint64_t msgflg)
{
    int32_t msqid = (int32_t)msqid_raw;
    if (msgsz > kMsgMax) return (uint64_t)(int64_t)-EINVAL;
    int64_t type = 0;
    if (!ssfl_copy_from_user(&type, msgp, sizeof(type)))
        return (uint64_t)(int64_t)-EFAULT;
    if (type <= 0) return (uint64_t)(int64_t)-EINVAL;
    uint8_t text[kMsgMax];
    if (msgsz && !ssfl_copy_from_user(text, msgp + 8u, msgsz))
        return (uint64_t)(int64_t)-EFAULT;
    for (;;) {
        uint64_t fl = ssfl_lock();
        int32_t idx = find_msgq_id(msqid);
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        ssfl_msgq_obj *q = &g_msgqs[idx];
        if (q->count < kMaxMsgqMsgs) {
            ssfl_msgbuf *m = &q->msgs[(q->head + q->count) % kMaxMsgqMsgs];
            m->type = type;
            m->len = (uint32_t)msgsz;
            if (msgsz) ssfl_memcpy(m->text, text, msgsz);
            q->count++;
            ssfl_unlock(fl);
            return 0;
        }
        ssfl_unlock(fl);
        if (msgflg & 04000u) return (uint64_t)(int64_t)-EAGAIN;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint64_t msgrcv_impl(uint64_t msqid_raw, uint64_t msgp, uint64_t msgsz,
                     uint64_t msgtyp_raw, uint64_t msgflg)
{
    int32_t msqid = (int32_t)msqid_raw;
    int64_t msgtyp = (int64_t)msgtyp_raw;
    if (msgsz > kMsgMax) msgsz = kMsgMax;
    for (;;) {
        uint64_t fl = ssfl_lock();
        int32_t idx = find_msgq_id(msqid);
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        ssfl_msgq_obj *q = &g_msgqs[idx];
        int32_t pick = -1;
        for (uint32_t i = 0; i < q->count; i++) {
            uint32_t slot = (q->head + i) % kMaxMsgqMsgs;
            int64_t t = q->msgs[slot].type;
            if (msgtyp == 0 || (msgtyp > 0 && t == msgtyp) ||
                (msgtyp < 0 && t <= -msgtyp)) {
                pick = (int32_t)slot;
                break;
            }
        }
        if (pick >= 0) {
            ssfl_msgbuf *m = &q->msgs[pick];
            bool noerror = (msgflg & 010000u) != 0;
            if (m->len > msgsz && !noerror) {
                ssfl_unlock(fl);
                return (uint64_t)(int64_t)-E2BIG;
            }
            uint32_t copy_len = m->len > msgsz ? (uint32_t)msgsz : m->len;
            int64_t type = m->type;
            uint8_t text[kMsgMax];
            ssfl_memcpy(text, m->text, copy_len);
            if (pick == (int32_t)q->head) {
                q->head = (q->head + 1u) % kMaxMsgqMsgs;
                q->count--;
            } else {
                /* 非队首消息：删除并搬移后续槽位，保持队列连续。 */
                uint32_t pos = ((uint32_t)pick + kMaxMsgqMsgs - q->head) % kMaxMsgqMsgs;
                for (uint32_t j = pos; j + 1u < q->count; j++) {
                    uint32_t a = (q->head + j) % kMaxMsgqMsgs;
                    uint32_t b = (q->head + j + 1u) % kMaxMsgqMsgs;
                    q->msgs[a] = q->msgs[b];
                }
                q->count--;
            }
            ssfl_unlock(fl);
            if (!ssfl_copy_to_user(msgp, &type, sizeof(type)) ||
                (copy_len && !ssfl_copy_to_user(msgp + 8u, text, copy_len)))
                return (uint64_t)(int64_t)-EFAULT;
            return copy_len;
        }
        bool nowait = (msgflg & 04000u) != 0;
        ssfl_unlock(fl);
        if (nowait) return (uint64_t)(int64_t)-ENOMSG;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint64_t msgctl_impl(uint64_t msqid_raw, uint64_t cmd, uint64_t buf)
{
    int32_t msqid = (int32_t)msqid_raw;
    uint64_t fl = ssfl_lock();
    int32_t idx = find_msgq_id(msqid);
    if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    ssfl_msgq_obj *q = &g_msgqs[idx];
    if (cmd == 0) {
        q->used = 0;
        ssfl_unlock(fl);
        return 0;
    }
    if (cmd == 2) {
        uint8_t st[112];
        ssfl_memset(st, 0, sizeof(st));
        ssfl_wr32(st + 0, (uint32_t)q->key);
        ssfl_wr32(st + 20, q->mode);
        ssfl_wr64(st + 72, q->count);
        ssfl_unlock(fl);
        if (!ssfl_copy_to_user(buf, st, sizeof(st)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    if (cmd == 1) {
        uint32_t mode = 0;
        if (!ssfl_copy_from_user(&mode, buf + 20, 4u)) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EFAULT;
        }
        q->mode = mode & 0777u;
        ssfl_unlock(fl);
        return 0;
    }
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)-EINVAL;
}

uint64_t mq_poll(const ssfl_fd_meta *m, uint32_t events)
{
    if (m->obj_id < 0 || m->obj_id >= kMaxMqueue) return kPollNval;
    uint64_t fl = ssfl_lock();
    ssfl_mqueue_obj *q = &g_mqueues[m->obj_id];
    uint32_t rev = 0;
    if (!q->used) rev = kPollNval;
    else {
        if (q->count > 0 && (m->flags & kLinuxO_ACCMODE) != kLinuxO_WRONLY)
            rev |= kPollIn;
        if (q->count < q->maxmsg && (m->flags & kLinuxO_ACCMODE) != kLinuxO_RDONLY)
            rev |= kPollOut;
    }
    ssfl_unlock(fl);
    (void)events;
    return rev;
}

uint64_t mq_read_by_meta(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count)
{
    if (m->obj_id < 0 || m->obj_id >= kMaxMqueue) return (uint64_t)(int64_t)-EBADF;
    if (count < 8u) return (uint64_t)(int64_t)-EINVAL;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_mqueue_obj *q = &g_mqueues[m->obj_id];
        if (!q->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        if (q->count > 0) {
            uint32_t len = q->msgs[q->head].len;
            if (len > count - 8u) len = (uint32_t)(count - 8u);
            uint8_t out[8 + kMqMsgMax];
            ssfl_wr32(out, q->msgs[q->head].prio);
            ssfl_wr32(out + 4, q->msgs[q->head].len);
            ssfl_memcpy(out + 8, q->msgs[q->head].data, len);
            q->head = (q->head + 1u) % kMaxMqMsgs;
            q->count--;
            ssfl_unlock(fl);
            if (!ssfl_copy_to_user(ubuf, out, 8u + len))
                return (uint64_t)(int64_t)-EFAULT;
            return 8u + len;
        }
        bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0;
        ssfl_unlock(fl);
        if (nonblock) return (uint64_t)(int64_t)-EAGAIN;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint64_t mq_write_by_meta(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count)
{
    if (m->obj_id < 0 || m->obj_id >= kMaxMqueue) return (uint64_t)(int64_t)-EBADF;
    if (count < 8u) return (uint64_t)(int64_t)-EINVAL;
    uint8_t in[8 + kMqMsgMax];
    uint64_t payload = count - 8u;
    if (payload > kMqMsgMax) payload = kMqMsgMax;
    if (!ssfl_copy_from_user(in, ubuf, 8u + payload)) return (uint64_t)(int64_t)-EFAULT;
    uint32_t prio = 0;
    ssfl_memcpy(&prio, in, 4u);
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_mqueue_obj *q = &g_mqueues[m->obj_id];
        if (!q->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        if (q->count < q->maxmsg) {
            ssfl_mq_msg *msg = &q->msgs[(q->head + q->count) % kMaxMqMsgs];
            msg->prio = prio;
            msg->len = (uint32_t)payload;
            ssfl_memcpy(msg->data, in + 8, payload);
            q->count++;
            ssfl_unlock(fl);
            return count;
        }
        bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0;
        ssfl_unlock(fl);
        if (nonblock) return (uint64_t)(int64_t)-EAGAIN;
        if (ssfl_wait_pending()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

} // namespace

/* ---- poll/select ---- */
struct ssfl_pollfd_k {
    int32_t fd;
    int16_t events;
    int16_t revents;
};

int32_t ssfl_fd_ready(const ssfl_fd_meta *m, uint32_t events)
{
    if (!m) return kPollNval;
    uint32_t rev = 0;
    switch (m->kind) {
    case SSFL_VK_PIPE: {
        uint64_t fl = ssfl_lock();
        ssfl_pipe *pp = (m->pipe_id >= 0 && m->pipe_id < kMaxPipes)
                        ? &g_pipes[m->pipe_id] : nullptr;
        if (!pp || !pp->used) rev = kPollNval;
        else if (m->pipe_end == 0) {
            if (pp->count > 0) rev |= kPollIn;
            if (pp->writers <= 0) rev |= kPollHup;
        } else {
            if (pp->readers <= 0) rev |= kPollErr;
            else if (pp->count < kPipeBufSize) rev |= kPollOut;
        }
        ssfl_unlock(fl);
        break;
    }
    case SSFL_VK_DEV_NULL:
    case SSFL_VK_DEV_ZERO:
    case SSFL_VK_DEV_URANDOM:
    case SSFL_VK_DEV_FULL:
        rev = kPollIn | kPollOut;
        if (m->kind == SSFL_VK_DEV_FULL) rev |= kPollErr;
        break;
    case SSFL_VK_REAL:
    case SSFL_VK_VDIR:
        if (m->is_dir) rev = kPollIn | kPollRdnorm;
        else rev = kPollIn | kPollOut | kPollRdnorm | kPollWrnorm;
        break;
    case SSFL_VK_MEMFD:
        rev = ssfl_memfd_poll(m, events);
        break;
    case SSFL_VK_EVENTFD:
        rev = eventfd_poll_raw(m, events);
        break;
    case SSFL_VK_TIMERFD:
        rev = timerfd_poll_impl(m, events);
        break;
    case SSFL_VK_EPOLL:
    case SSFL_VK_SIGNALFD:
    case SSFL_VK_INOTIFY:
    case SSFL_VK_SOCKET:
    case SSFL_VK_MQ:
        if (m->kind == SSFL_VK_SIGNALFD) rev = ssfl_signalfd_poll(m, events);
        else if (m->kind == SSFL_VK_INOTIFY) rev = inotify_poll_impl(m);
        else if (m->kind == SSFL_VK_SOCKET) rev = ssfl_sock_poll(m, events);
        else if (m->kind == SSFL_VK_MQ) rev = mq_poll(m, events);
        else rev = kPollIn;
        break;
    default:
        rev = kPollNval;
        break;
    }
    if (m->kind == SSFL_VK_EPOLL) rev &= ~kPollIn;
    /* 错误与挂起事件不受 interest 屏蔽；其余按 events 过滤。 */
    uint32_t err = rev & (kPollErr | kPollHup | kPollNval | kPollRdhup);
    uint32_t norm = rev & events;
    return (int32_t)(err | norm);
}

uint64_t ssfl_poll_common(uint64_t fds, uint64_t nfds, uint64_t timeout)
{
    return (uint64_t)(int64_t)ssfl_poll_do(fds, nfds, (int64_t)timeout);
}

int32_t ssfl_poll_do(uint64_t fds_ptr, uint64_t nfds, int64_t timeout_ms)
{
    if (nfds > 1024u) return -EINVAL;
    if (nfds > 0 && fds_ptr == 0) return -EFAULT;
    ssfl_pollfd_k pfd[1024];
    for (uint64_t i = 0; i < nfds; i++) {
        if (!ssfl_copy_from_user(&pfd[i], fds_ptr + i * 8u, 8u)) return -EFAULT;
        pfd[i].revents = 0;
    }
    uint64_t start = ssfl_now_ms();
    for (;;) {
        int32_t ready = 0;
        for (uint64_t i = 0; i < nfds; i++) {
            pfd[i].revents = 0;
            if (pfd[i].fd < 0) continue;
            ssfl_fd_meta m;
            if (pfd[i].fd < 3 || ssfl_fd_snapshot(pfd[i].fd, &m) < 0) {
                pfd[i].revents = (int16_t)kPollNval;
                ready++;
                continue;
            }
            uint32_t ev = (uint32_t)(uint16_t)pfd[i].events;
            int32_t rv = ssfl_fd_ready(&m, ev);
            pfd[i].revents = (int16_t)rv;
            if (rv) ready++;
        }
        if (ready > 0 || timeout_ms == 0) {
            for (uint64_t i = 0; i < nfds; i++) {
                if (!ssfl_copy_to_user(fds_ptr + i * 8u, &pfd[i], 8u))
                    return -EFAULT;
            }
            return ready;
        }
        if (timeout_ms > 0 && ssfl_now_ms() - start >= (uint64_t)timeout_ms) {
            for (uint64_t i = 0; i < nfds; i++) {
                pfd[i].revents = 0;
                if (!ssfl_copy_to_user(fds_ptr + i * 8u, &pfd[i], 8u))
                    return -EFAULT;
            }
            return 0;
        }
        if (ssfl_wait_pending()) return -EINTR;
        Schedule::Yield();
    }
}

uint64_t ssfl_select_common(uint64_t nfds, uint64_t rfds, uint64_t wfds,
                            uint64_t efds, uint64_t timeout,
                            uint64_t sigmask_arg, bool pselect6)
{
    if (nfds > 1024u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t set_bytes = (nfds + 63u) / 64u * 8u;
    if (set_bytes > 128u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t rset[16], wset[16], eset[16];
    ssfl_memset(rset, 0, sizeof(rset));
    ssfl_memset(wset, 0, sizeof(wset));
    ssfl_memset(eset, 0, sizeof(eset));
    if (rfds && set_bytes && !ssfl_copy_from_user(rset, rfds, set_bytes))
        return (uint64_t)(int64_t)-EFAULT;
    if (wfds && set_bytes && !ssfl_copy_from_user(wset, wfds, set_bytes))
        return (uint64_t)(int64_t)-EFAULT;
    if (efds && set_bytes && !ssfl_copy_from_user(eset, efds, set_bytes))
        return (uint64_t)(int64_t)-EFAULT;
    int64_t timeout_ms = -1;
    if (timeout) {
        ssfl_timeval tv;
        if (pselect6) {
            ssfl_timespec ts;
            if (!ssfl_copy_from_user(&ts, timeout, sizeof(ts)))
                return (uint64_t)(int64_t)-EFAULT;
            if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000ll)
                return (uint64_t)(int64_t)-EINVAL;
            timeout_ms = ts.tv_sec * 1000ll + ts.tv_nsec / 1000000ll;
        } else {
            if (!ssfl_copy_from_user(&tv, timeout, sizeof(tv)))
                return (uint64_t)(int64_t)-EFAULT;
            if (tv.tv_sec < 0 || tv.tv_usec < 0 || tv.tv_usec >= 1000000ll)
                return (uint64_t)(int64_t)-EINVAL;
            timeout_ms = tv.tv_sec * 1000ll + tv.tv_usec / 1000ll;
        }
        if (timeout_ms > 0 && timeout_ms < 1) timeout_ms = 1;
    }
    /* pselect6：阻塞期间临时替换信号掩码（argpack：{sigset_t*, size}），返回前恢复。 */
    ssfl_sigwait_ctx sigctx;
    sigctx.active = false;
    int32_t mrc = ssfl_sigctx_begin(sigmask_arg, 8u, pselect6, &sigctx);
    if (mrc < 0) return (uint64_t)(int64_t)mrc;
    uint64_t start = ssfl_now_ms();
    uint64_t rout[16], wout[16], eout[16];
    int64_t ret = 0;
    for (;;) {
        ssfl_memset(rout, 0, sizeof(rout));
        ssfl_memset(wout, 0, sizeof(wout));
        ssfl_memset(eout, 0, sizeof(eout));
        int32_t total = 0;
        for (uint64_t fd = 0; fd < nfds; fd++) {
            uint64_t bit = 1ull << (fd & 63u);
            uint64_t wi = fd / 64u;
            bool want_r = (rset[wi] & bit) != 0;
            bool want_w = (wset[wi] & bit) != 0;
            bool want_e = (eset[wi] & bit) != 0;
            if (!want_r && !want_w && !want_e) continue;
            ssfl_fd_meta m;
            uint32_t want = 0;
            if (want_r) want |= kPollIn;
            if (want_w) want |= kPollOut;
            if (want_e) want |= kPollPri | kPollErr;
            if (fd < 3 || ssfl_fd_snapshot((int32_t)fd, &m) < 0) {
                if (want_r) rout[wi] |= bit;
                if (want_w) wout[wi] |= bit;
                if (want_e) eout[wi] |= bit;
                total++;
                continue;
            }
            int32_t rv = ssfl_fd_ready(&m, want);
            if ((rv & (kPollIn | kPollHup | kPollRdhup)) && want_r) {
                rout[wi] |= bit; total++;
            }
            if ((rv & (kPollOut | kPollErr)) && want_w) {
                wout[wi] |= bit; total++;
            }
            if ((rv & (kPollErr | kPollPri)) && want_e) {
                eout[wi] |= bit; total++;
            }
        }
        if (total > 0 || timeout_ms == 0 ||
            (timeout_ms > 0 && ssfl_now_ms() - start >= (uint64_t)timeout_ms)) {
            if (rfds && !ssfl_copy_to_user(rfds, rout, set_bytes)) {
                ssfl_sigctx_end(&sigctx);
                return (uint64_t)(int64_t)-EFAULT;
            }
            if (wfds && !ssfl_copy_to_user(wfds, wout, set_bytes)) {
                ssfl_sigctx_end(&sigctx);
                return (uint64_t)(int64_t)-EFAULT;
            }
            if (efds && !ssfl_copy_to_user(efds, eout, set_bytes)) {
                ssfl_sigctx_end(&sigctx);
                return (uint64_t)(int64_t)-EFAULT;
            }
            ret = total;
            break;
        }
        if (ssfl_wait_pending()) { ret = -EINTR; break; }
        Schedule::Yield();
    }
    ssfl_sigctx_end(&sigctx);
    return (uint64_t)ret;
}

uint64_t ssfl_pselect6_common(uint64_t nfds, uint64_t rfds, uint64_t wfds,
                              uint64_t efds, uint64_t timeout, uint64_t sigmask)
{
    return ssfl_select_common(nfds, rfds, wfds, efds, timeout, sigmask, true);
}

uint64_t ssfl_ppoll_common(uint64_t fds, uint64_t nfds, uint64_t tsp,
                           uint64_t sigmask, uint64_t sigsetsize)
{
    int64_t timeout_ms = -1;
    if (tsp) {
        ssfl_timespec ts;
        if (!ssfl_copy_from_user(&ts, tsp, sizeof(ts)))
            return (uint64_t)(int64_t)-EFAULT;
        if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000ll)
            return (uint64_t)(int64_t)-EINVAL;
        timeout_ms = ts.tv_sec * 1000ll + ts.tv_nsec / 1000000ll;
        if (ts.tv_sec > 0 && timeout_ms == 0) timeout_ms = 1;
    }
    /* ppoll：阻塞期间临时替换信号掩码，返回前恢复。 */
    ssfl_sigwait_ctx sigctx;
    sigctx.active = false;
    int32_t mrc = ssfl_sigctx_begin(sigmask, sigsetsize, false, &sigctx);
    if (mrc < 0) return (uint64_t)(int64_t)mrc;
    int32_t prc = ssfl_poll_do(fds, nfds, timeout_ms);
    ssfl_sigctx_end(&sigctx);
    return (uint64_t)(int64_t)prc;
}

/* ---- 各对象公共入口 ---- */
uint64_t ssfl_eventfd_common(uint64_t initval, uint64_t flags, bool is2)
{
    if (!is2) {
        if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    } else if (flags & ~(kEfdSemaphore | kEfdNonblock | kEfdCloexec)) {
        return (uint64_t)(int64_t)-EINVAL;
    }
    uint64_t fl = ssfl_lock();
    int32_t id = alloc_eventfd_slot_locked(initval, (uint32_t)flags);
    ssfl_unlock(fl);
    if (id < 0) return (uint64_t)(int64_t)-EMFILE;
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_EVENTFD;
    m.obj_id = id;
    m.flags = (uint32_t)flags & kLinuxO_NONBLOCK;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "anon_inode:[eventfd]");
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, is2 ? ((uint32_t)flags & kLinuxO_CLOEXEC) : 0u, &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        g_eventfds[id].used = 0;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    return (uint64_t)lfd;
}

uint64_t ssfl_epoll_create_common(uint64_t size, uint64_t flags, bool is1)
{
    return epoll_create_impl(size, flags, is1);
}

uint64_t ssfl_epoll_ctl_common(uint64_t epfd, uint64_t op, uint64_t fd, uint64_t ev)
{
    return epoll_ctl_impl(epfd, op, fd, ev);
}

uint64_t ssfl_epoll_wait_common(uint64_t epfd, uint64_t events, uint64_t max,
                                uint64_t timeout, uint64_t sigmask,
                                uint64_t sigsetsize, bool has_sigmask,
                                bool use_timespec)
{
    return epoll_wait_impl(epfd, events, max, timeout, sigmask, sigsetsize,
                           has_sigmask, use_timespec);
}

uint64_t ssfl_timerfd_create_common(uint64_t clockid, uint64_t flags)
{
    return timerfd_create_impl(clockid, flags);
}

uint64_t ssfl_timerfd_settime_common(uint64_t fd, uint64_t flags,
                                     uint64_t newv, uint64_t oldv)
{
    return timerfd_settime_impl(fd, flags, newv, oldv);
}

uint64_t ssfl_timerfd_gettime_common(uint64_t fd, uint64_t cur)
{
    return timerfd_gettime_impl(fd, cur);
}

uint64_t ssfl_inotify_init_common(uint64_t flags, bool is1)
{
    return inotify_init_impl(flags, is1);
}

uint64_t ssfl_inotify_add_common(uint64_t fd, uint64_t path, uint64_t mask)
{
    return inotify_add_impl(fd, path, mask);
}

uint64_t ssfl_inotify_rm_common(uint64_t fd, uint64_t wd)
{
    return inotify_rm_impl(fd, wd);
}

void ssfl_inotify_emit(const char *vpath, uint32_t mask, const char *name)
{
    inotify_emit_impl(vpath, mask, name);
}

uint64_t ssfl_mq_open_common(uint64_t name, uint64_t oflag, uint64_t mode,
                             uint64_t attr)
{
    return mq_open_impl(name, oflag, mode, attr);
}

uint64_t ssfl_mq_unlink_common(uint64_t name)
{
    return mq_unlink_impl(name);
}

uint64_t ssfl_mq_timedsend_common(uint64_t fd, uint64_t msg, uint64_t len,
                                  uint64_t prio, uint64_t abs_timeout)
{
    return mq_send_impl(fd, msg, len, prio, abs_timeout);
}

uint64_t ssfl_mq_timedreceive_common(uint64_t fd, uint64_t msg, uint64_t len,
                                     uint64_t prio_ptr, uint64_t abs_timeout)
{
    return mq_receive_impl(fd, msg, len, prio_ptr, abs_timeout);
}

uint64_t ssfl_mq_notify_common(uint64_t fd, uint64_t sevp)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_MQ) return (uint64_t)(int64_t)-EBADF;
    if (sevp != 0) return (uint64_t)(int64_t)-EINVAL;
    return 0;
}

uint64_t ssfl_mq_getsetattr_common(uint64_t fd, uint64_t newattr,
                                   uint64_t oldattr)
{
    return mq_getsetattr_impl(fd, newattr, oldattr);
}

uint64_t ssfl_shmget_common(uint64_t key, uint64_t size, uint64_t flg)
{
    return shmget_impl(key, size, flg);
}

uint64_t ssfl_shmat_common(uint64_t shmid, uint64_t addr, uint64_t flg)
{
    return shmat_impl(shmid, addr, flg);
}

uint64_t ssfl_shmctl_common(uint64_t shmid, uint64_t cmd, uint64_t buf)
{
    return shmctl_impl(shmid, cmd, buf);
}

uint64_t ssfl_shmdt_common(uint64_t addr)
{
    return shmdt_impl(addr);
}

uint64_t ssfl_semget_common(uint64_t key, uint64_t nsems, uint64_t flg)
{
    return semget_impl(key, nsems, flg);
}

uint64_t ssfl_semop_common(uint64_t semid, uint64_t sops, uint64_t nsops)
{
    return semtimedop_impl(semid, sops, nsops, 0);
}

uint64_t ssfl_semtimedop_common(uint64_t semid, uint64_t sops, uint64_t nsops,
                                uint64_t timeout)
{
    return semtimedop_impl(semid, sops, nsops, timeout);
}

uint64_t ssfl_semctl_common(uint64_t semid, uint64_t semnum, uint64_t cmd,
                            uint64_t arg)
{
    return semctl_impl(semid, semnum, cmd, arg);
}

uint64_t ssfl_msgget_common(uint64_t key, uint64_t flg)
{
    return msgget_impl(key, flg);
}

uint64_t ssfl_msgsnd_common(uint64_t msqid, uint64_t msgp, uint64_t msgsz,
                            uint64_t flg)
{
    return msgsnd_impl(msqid, msgp, msgsz, flg);
}

uint64_t ssfl_msgrcv_common(uint64_t msqid, uint64_t msgp, uint64_t msgsz,
                            uint64_t msgtyp, uint64_t flg)
{
    return msgrcv_impl(msqid, msgp, msgsz, msgtyp, flg);
}

uint64_t ssfl_msgctl_common(uint64_t msqid, uint64_t cmd, uint64_t buf)
{
    return msgctl_impl(msqid, cmd, buf);
}

uint64_t ssfl_ioctl_common2(uint64_t fd, uint64_t req, uint64_t arg)
{
    int32_t lfd = (int32_t)fd;
    if (lfd < 0) return (uint64_t)(int64_t)-EBADF;
    if (lfd < 3) {
        if (req == 0x5401u) { /* TCGETS */
            if (!arg) return (uint64_t)(int64_t)-EFAULT;
            uint8_t t[60];
            ssfl_memset(t, 0, sizeof(t));
            ssfl_wr32(t, 0x0500u); /* B115200 */
            ssfl_wr32(t + 8, 0x4d02u); /* OPOST|ONLCR */
            if (!ssfl_copy_to_user(arg, t, sizeof(t)))
                return (uint64_t)(int64_t)-EFAULT;
            return 0;
        }
        if (req == 0x5412u || req == 0x5413u) { /* TIOCGWINSZ */
            if (!arg) return (uint64_t)(int64_t)-EFAULT;
            uint16_t ws[4] = { 25u, 80u, 0u, 0u };
            if (!ssfl_copy_to_user(arg, ws, sizeof(ws)))
                return (uint64_t)(int64_t)-EFAULT;
            return 0;
        }
        if (req == 0x5421u) return 0; /* TIOCNXCL/TIOCEXCL 类终端控制 */
        return (uint64_t)(int64_t)-ENOTTY;
    }
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    bool handled = false;
    uint64_t out = ssfl_extra_ioctl(&m, req, arg, &handled);
    if (handled) return out;
    return (uint64_t)(int64_t)-ENOTTY;
}

/* ---- 扩展描述符分发 ---- */
bool ssfl_extra_read(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                     uint64_t *out)
{
    switch (m->kind) {
    case SSFL_VK_MEMFD:
        return ssfl_memfd_read(m, ubuf, count, 0, false, out);
    case SSFL_VK_EVENTFD:
        *out = eventfd_read_impl(m, ubuf, count);
        return true;
    case SSFL_VK_TIMERFD:
        *out = timerfd_read_impl(m, ubuf, count);
        return true;
    case SSFL_VK_SIGNALFD:
        return ssfl_signalfd_read(m, ubuf, count, out);
    case SSFL_VK_INOTIFY:
        *out = inotify_read_impl(m, ubuf, count);
        return true;
    case SSFL_VK_SOCKET:
        return ssfl_sock_read(m, ubuf, count, out);
    case SSFL_VK_MQ:
        *out = mq_read_by_meta(m, ubuf, count);
        return true;
    case SSFL_VK_EPOLL:
        *out = (uint64_t)(int64_t)-EINVAL;
        return true;
    default:
        return false;
    }
}

bool ssfl_extra_write(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                      uint64_t *out)
{
    switch (m->kind) {
    case SSFL_VK_MEMFD:
        return ssfl_memfd_write(m, ubuf, count, 0, false, out);
    case SSFL_VK_EVENTFD:
        *out = eventfd_write_impl(m, ubuf, count);
        return true;
    case SSFL_VK_TIMERFD:
    case SSFL_VK_EPOLL:
    case SSFL_VK_SIGNALFD:
    case SSFL_VK_INOTIFY:
        *out = (uint64_t)(int64_t)-EINVAL;
        return true;
    case SSFL_VK_SOCKET:
        return ssfl_sock_write(m, ubuf, count, out);
    case SSFL_VK_MQ:
        *out = mq_write_by_meta(m, ubuf, count);
        return true;
    default:
        return false;
    }
}

uint64_t ssfl_extra_read_pread(const ssfl_fd_meta *m, uint64_t ubuf,
                               uint64_t count, uint64_t offset, bool *handled)
{
    if (m->kind == SSFL_VK_MEMFD) {
        *handled = true;
        uint64_t out = 0;
        (void)ssfl_memfd_read(m, ubuf, count, offset, true, &out);
        return out;
    }
    *handled = false;
    return 0;
}

uint64_t ssfl_extra_write_pwrite(const ssfl_fd_meta *m, uint64_t ubuf,
                                 uint64_t count, uint64_t offset, bool *handled)
{
    if (m->kind == SSFL_VK_MEMFD) {
        *handled = true;
        uint64_t out = 0;
        (void)ssfl_memfd_write(m, ubuf, count, offset, true, &out);
        return out;
    }
    *handled = false;
    return 0;
}

bool ssfl_extra_lseek(const ssfl_fd_meta *m, int64_t offset, uint64_t whence,
                      uint64_t *out)
{
    if (m->kind == SSFL_VK_MEMFD)
        return ssfl_memfd_lseek(m, offset, whence, out) ? true : false;
    if (m->kind == SSFL_VK_EVENTFD || m->kind == SSFL_VK_TIMERFD ||
        m->kind == SSFL_VK_SIGNALFD || m->kind == SSFL_VK_INOTIFY ||
        m->kind == SSFL_VK_EPOLL || m->kind == SSFL_VK_MQ) {
        *out = (uint64_t)(int64_t)-ESPIPE;
        return true;
    }
    return false;
}

bool ssfl_extra_stat(const ssfl_fd_meta *m, ssfl_stat *st)
{
    if (m->kind == SSFL_VK_MEMFD) return ssfl_memfd_stat(m, st);
    if (m->kind == SSFL_VK_SOCKET) return ssfl_sock_stat(m, st);
    if (m->kind == SSFL_VK_EVENTFD || m->kind == SSFL_VK_TIMERFD ||
        m->kind == SSFL_VK_EPOLL || m->kind == SSFL_VK_SIGNALFD ||
        m->kind == SSFL_VK_INOTIFY || m->kind == SSFL_VK_MQ) {
        uint32_t mode = kS_IFREG | 0600u;
        int64_t size = 0;
        uint64_t ino = 0x510000ull + (uint64_t)m->kind * 1000u + (uint64_t)(m->obj_id & 0xff);
        ssfl_fill_stat_full(st, mode, size, ino, 1u, 0u);
        st->st_blksize = 4096;
        return true;
    }
    return false;
}

bool ssfl_extra_truncate(const ssfl_fd_meta *m, int64_t len, bool *handled,
                         uint64_t *rc)
{
    if (m->kind == SSFL_VK_MEMFD) {
        *handled = true;
        return ssfl_memfd_truncate(m, len, rc);
    }
    *handled = false;
    return false;
}

void ssfl_extra_close(uint8_t kind, int32_t id)
{
    /* 调用方持有 g_ssfl_lock。 */
    switch (kind) {
    case SSFL_VK_MEMFD: ssfl_memfd_close(id); break;
    case SSFL_VK_SOCKET: ssfl_sock_close(id); break;
    case SSFL_VK_EVENTFD:
        if (id >= 0 && id < kMaxEventfd && g_eventfds[id].used &&
            --g_eventfds[id].refs <= 0) g_eventfds[id].used = 0;
        break;
    case SSFL_VK_TIMERFD:
        if (id >= 0 && id < kMaxTimerfd && g_timerfds[id].used &&
            --g_timerfds[id].refs <= 0) g_timerfds[id].used = 0;
        break;
    case SSFL_VK_EPOLL:
        if (id >= 0 && id < kMaxEpoll && g_epolls[id].used &&
            --g_epolls[id].refs <= 0) g_epolls[id].used = 0;
        break;
    case SSFL_VK_SIGNALFD: ssfl_signalfd_close(id); break;
    case SSFL_VK_INOTIFY:
        if (id >= 0 && id < kMaxInotify && g_inotifys[id].used &&
            --g_inotifys[id].refs <= 0) g_inotifys[id].used = 0;
        break;
    case SSFL_VK_MQ:
        if (id >= 0 && id < kMaxMqueue && g_mqueues[id].used &&
            --g_mqueues[id].refs <= 0) {
            g_mqueues[id].used = 0;
            g_mqueues[id].named = 0;
        }
        break;
    default: break;
    }
}

void ssfl_extra_ref(uint8_t kind, int32_t id, int32_t delta)
{
    /* 调用方持有 g_ssfl_lock。 */
    switch (kind) {
    case SSFL_VK_MEMFD: ssfl_memfd_ref(id, delta); break;
    case SSFL_VK_SOCKET: ssfl_sock_ref(id, delta); break;
    case SSFL_VK_EVENTFD:
        if (id >= 0 && id < kMaxEventfd && g_eventfds[id].used)
            g_eventfds[id].refs += delta;
        break;
    case SSFL_VK_TIMERFD:
        if (id >= 0 && id < kMaxTimerfd && g_timerfds[id].used)
            g_timerfds[id].refs += delta;
        break;
    case SSFL_VK_EPOLL:
        if (id >= 0 && id < kMaxEpoll && g_epolls[id].used)
            g_epolls[id].refs += delta;
        break;
    case SSFL_VK_SIGNALFD: ssfl_signalfd_ref(id, delta); break;
    case SSFL_VK_INOTIFY:
        if (id >= 0 && id < kMaxInotify && g_inotifys[id].used)
            g_inotifys[id].refs += delta;
        break;
    case SSFL_VK_MQ:
        if (id >= 0 && id < kMaxMqueue && g_mqueues[id].used)
            g_mqueues[id].refs += delta;
        break;
    default: break;
    }
}

uint32_t ssfl_extra_poll(const ssfl_fd_meta *m, uint32_t events)
{
    return (uint32_t)ssfl_fd_ready(m, events);
}

uint64_t ssfl_extra_ioctl(const ssfl_fd_meta *m, uint64_t req, uint64_t arg, bool *handled)
{
    (void)req; (void)arg;
    *handled = false;
    if (m->kind == SSFL_VK_SOCKET) {
        uint64_t r = ssfl_sock_ioctl(m, req, arg, handled);
        return r;
    }
    return 0;
}