// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 进程族扩展状态与分发入口：ptrace、vhangup、acct、unshare/setns，
 * 以及不适合塞进 ssfl_proc_state 的每进程附加状态（rlimit、命名空间标志、
 * 等待事件暂存、记账记录）。扩展状态全部按 pid 保存在本文件静态表内，
 * 进程退出/回收时由 ssfl_exit_common 经 ssfl_ext_proc_on_exit 清理。 */
#include "ssfl_internal.h"

namespace {

constexpr uint32_t kRlimitMax = 16u;
constexpr uint32_t kWaitRingCap = 8u;

/* ---- ptrace 请求号（Linux x86_64） ---- */
constexpr uint32_t kPtraceTraceMe = 0u;
constexpr uint32_t kPtracePeekText = 3u;
constexpr uint32_t kPtracePeekData = 2u;
constexpr uint32_t kPtracePokeText = 4u;
constexpr uint32_t kPtracePokeData = 5u;
constexpr uint32_t kPtraceCont = 7u;
constexpr uint32_t kPtraceAttach = 16u;
constexpr uint32_t kPtraceDetach = 17u;
constexpr uint32_t kPtraceGetRegs = 12u;
constexpr uint32_t kPtraceSetRegs = 13u;
constexpr uint32_t kPtraceSyscall = 24u;

/* ---- unshare 命名空间标志位（与 Linux clone flags 对齐） ---- */
constexpr uint64_t kCloneNewNs     = 0x00020000ull;
constexpr uint64_t kCloneNewCgroup = 0x02000000ull;
constexpr uint64_t kCloneNewUts     = 0x04000000ull;
constexpr uint64_t kCloneNewIpc     = 0x08000000ull;
constexpr uint64_t kCloneNewUser   = 0x10000000ull;
constexpr uint64_t kCloneNewPid     = 0x20000000ull;
constexpr uint64_t kCloneNewNet    = 0x40000000ull;
constexpr uint64_t kUnshareKnown = kCloneNewNs | kCloneNewCgroup | kCloneNewUts |
                                   kCloneNewIpc | kCloneNewUser | kCloneNewPid |
                                   kCloneNewNet;

struct ext_slot {
    int32_t used;
    int32_t pid;
    /* ptrace 跟踪关系：tracer_pid 为 0 表示未被跟踪。 */
    int32_t tracer_pid;
    uint8_t stopped;
    uint8_t traced_by_parent;
    /* 命名空间隔离标志位（见上方 kCloneNew*）。 */
    uint32_t ns_flags;
    uint8_t uts_set;
    char uts_host[65];
    char uts_domain[65];
    /* 进程记账：起始时间戳与退出码。 */
    uint64_t start_ms;
    int32_t exit_code;
    /* rlimit 本地副本；lim_set 标记哪些项已被显式设置。 */
    uint32_t lim_set;
    ssfl_rlimit lim[kRlimitMax];
    /* vhangup：本进程的控制终端已被挂断。 */
    uint8_t hung;
};

ext_slot g_ext[kMaxProc];

/* 全局记账状态：-1 表示未启用或无 backing fd。 */
int32_t g_acct_fd = -1;
uint8_t g_acct_enabled = 0;

/* 退出事件暂存：内核 child_ev ring 只能整体弹出，wait4/waitid 需要按
 * pid/进程组过滤，先弹到本模块暂存环再匹配。 */
struct ext_wait_event {
    int32_t pid;
    int32_t code;
    uint8_t used;
};
ext_wait_event g_wait_ring[kWaitRingCap];
uint32_t g_wait_head = 0u;

/* 调用方必须持有 g_lock。 */
ext_slot *ext_find(int32_t pid, bool create)
{
    if (pid < 0) return nullptr;
    ext_slot *free_slot = nullptr;
    for (int32_t i = 0; i < kMaxProc; i++) {
        if (g_ext[i].used && g_ext[i].pid == pid) return &g_ext[i];
        if (!g_ext[i].used && !free_slot) free_slot = &g_ext[i];
    }
    if (!create || !free_slot) return nullptr;
    ssfl_memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    free_slot->pid = pid;
    free_slot->start_ms = ssfl_now_ms();
    return free_slot;
}

bool ext_is_root(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return false;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    bool root = p && p->euid == 0u;
    ssfl_unlock(fl);
    return root;
}

int32_t ext_pgid_of(int32_t pid)
{
    int32_t pgid = pid;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (p) pgid = p->pgid ? p->pgid : p->pid;
    ssfl_unlock(fl);
    return pgid;
}

void ext_default_rlimit(uint32_t res, ssfl_rlimit *rl)
{
    const uint64_t kInf = 0x7fffffffffffffffull;
    ssfl_memset(rl, 0, sizeof(*rl));
    rl->rlim_max = kInf;
    rl->rlim_cur = kInf;
    if (res == 7u) { rl->rlim_cur = 64u; rl->rlim_max = 64u; }
    else if (res == 3u) {
        rl->rlim_cur = 256u * 1024u * 1024u;
        rl->rlim_max = rl->rlim_cur;
    }
}

/* BSD 风格最小记账记录（128 字节），仅落盘关键字段。 */
struct ext_acct_record {
    uint32_t pid;
    uint32_t code;
    uint64_t start_ms;
    uint64_t end_ms;
    char comm[16];
    uint8_t pad[96];
};

void ext_write_account_record(int32_t pid, int32_t code, const ext_slot *e)
{
    if (!g_acct_enabled || g_acct_fd < 0 || !ssfl_vfs) return;
    ext_acct_record rec;
    ssfl_memset(&rec, 0, sizeof(rec));
    rec.pid = (uint32_t)pid;
    rec.code = (uint32_t)(code & 0xff);
    rec.start_ms = e ? e->start_ms : 0u;
    rec.end_ms = ssfl_now_ms();
    if (e) ssfl_strcpy_cap(rec.comm, sizeof(rec.comm), "ssfl-task");
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (p) ssfl_strcpy_cap(rec.comm, sizeof(rec.comm), p->comm);
    uint64_t out = 0;
    (void)ssfl_vfs->write(g_acct_fd, &rec, sizeof(rec), &out);
}

/* ---- ptrace 内部实现 ---- */

/* 检查 pid 是否为 me 正在跟踪的 tracee；返回其扩展槽（持 g_lock 语境）。 */
ext_slot *ext_ptrace_target(int32_t me, int32_t pid, bool require_tracer)
{
    ext_slot *e = ext_find(pid, false);
    if (!e) return nullptr;
    if (require_tracer && e->tracer_pid != me) return nullptr;
    return e;
}

proc_t *ext_find_proc_ref(int32_t pid)
{
    return Schedule::FindProcById((uint64_t)(uint32_t)pid);
}

uint64_t ext_ptrace(uint64_t req, uint64_t pid_raw, uint64_t addr,
                    uint64_t data)
{
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    int32_t pid = (int32_t)pid_raw;

    switch ((uint32_t)req) {
    case kPtraceTraceMe: {
        /* 标记父进程将跟踪本进程；真实跟踪关系在父进程 ATTACH 后建立。 */
        uint64_t fl = ssfl_lock();
        ext_slot *e = ext_find(me, true);
        if (e) {
            e->traced_by_parent = 1u;
            proc_t *self = Schedule::this_proc();
            if (self && self->parent) e->tracer_pid = (int32_t)self->parent->id;
        }
        ssfl_unlock(fl);
        return 0;
    }
    case kPtraceAttach: {
        if (pid <= 0) return (uint64_t)(int64_t)-EINVAL;
        if (!ext_is_root()) return (uint64_t)(int64_t)-EPERM;
        proc_t *target = ext_find_proc_ref(pid);
        if (!target) return (uint64_t)(int64_t)-ESRCH;
        proc_put(target);
        uint64_t fl = ssfl_lock();
        ext_slot *e = ext_find(pid, true);
        if (!e) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOMEM; }
        e->tracer_pid = me;
        e->stopped = 1u;
        ssfl_unlock(fl);
        /* 兼容层无确定性停止态调度钩子，这里只记录跟踪关系与停止标志；
         * 不向目标投递 SIGSTOP，避免默认终止动作误删被跟踪进程。 */
        return 0;
    }
    case kPtraceDetach: {
        uint64_t fl = ssfl_lock();
        ext_slot *e = ext_ptrace_target(me, pid, true);
        if (!e) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM; }
        e->tracer_pid = 0;
        e->stopped = 0;
        ssfl_unlock(fl);
        return 0;
    }
    case kPtracePeekText:
    case kPtracePeekData: {
        if (!ext_is_root()) return (uint64_t)(int64_t)-EPERM;
        uint64_t fl = ssfl_lock();
        ext_slot *e = ext_ptrace_target(me, pid, true);
        ssfl_unlock(fl);
        if (!e) return (uint64_t)(int64_t)-EPERM;
        proc_t *target = ext_find_proc_ref(pid);
        if (!target || !target->pagemap) {
            if (target) proc_put(target);
            return (uint64_t)(int64_t)-ESRCH;
        }
        uint64_t val = 0;
        bool ok = VMM::UserAccess::CopyFromUser(target->pagemap, &val,
                                                (const void *)addr, sizeof(val));
        proc_put(target);
        if (!ok) return (uint64_t)(int64_t)-EIO;
        return val;
    }
    case kPtracePokeText:
    case kPtracePokeData: {
        if (!ext_is_root()) return (uint64_t)(int64_t)-EPERM;
        uint64_t fl = ssfl_lock();
        ext_slot *e = ext_ptrace_target(me, pid, true);
        ssfl_unlock(fl);
        if (!e) return (uint64_t)(int64_t)-EPERM;
        proc_t *target = ext_find_proc_ref(pid);
        if (!target || !target->pagemap) {
            if (target) proc_put(target);
            return (uint64_t)(int64_t)-ESRCH;
        }
        bool ok = VMM::UserAccess::CopyToUser(target->pagemap, addr, &data,
                                              sizeof(data));
        proc_put(target);
        if (!ok) return (uint64_t)(int64_t)-EIO;
        return 0;
    }
    case kPtraceGetRegs: {
        if (!ext_is_root()) return (uint64_t)(int64_t)-EPERM;
        uint64_t fl = ssfl_lock();
        ext_slot *e = ext_ptrace_target(me, pid, true);
        ssfl_unlock(fl);
        if (!e) return (uint64_t)(int64_t)-EPERM;
        proc_t *target = ext_find_proc_ref(pid);
        if (!target || !target->threads) {
            if (target) proc_put(target);
            return (uint64_t)(int64_t)-ESRCH;
        }
        const context_t *c = &target->threads->ctx;
        /* Linux x86_64 pt_regs 顺序：r15 r14 r13 r12 rbp rbx r11 r10 r9 r8
         * rdi rsi rdx rcx rax orig_rax rip cs rflags rsp ss。 */
        uint64_t regs[21];
        ssfl_memset(regs, 0, sizeof(regs));
        regs[0] = c->r15; regs[1] = c->r14; regs[2] = c->r13; regs[3] = c->r12;
        regs[4] = c->rbp; regs[5] = c->rbx; regs[6] = c->r11; regs[7] = c->r10;
        regs[8] = c->r9; regs[9] = c->r8; regs[10] = c->rdi; regs[11] = c->rsi;
        regs[12] = c->rdx; regs[13] = c->rcx; regs[14] = c->rax;
        regs[15] = c->rax; regs[16] = c->rip; regs[17] = c->cs;
        regs[18] = c->rflags; regs[19] = c->rsp; regs[20] = c->ss;
        proc_put(target);
        if (!ssfl_copy_to_user(data, regs, sizeof(regs)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    case kPtraceSetRegs: {
        if (!ext_is_root()) return (uint64_t)(int64_t)-EPERM;
        uint64_t fl = ssfl_lock();
        ext_slot *e = ext_ptrace_target(me, pid, true);
        ssfl_unlock(fl);
        if (!e) return (uint64_t)(int64_t)-EPERM;
        proc_t *target = ext_find_proc_ref(pid);
        if (!target || !target->threads) {
            if (target) proc_put(target);
            return (uint64_t)(int64_t)-ESRCH;
        }
        uint64_t regs[21];
        if (!ssfl_copy_from_user(regs, data, sizeof(regs))) {
            proc_put(target);
            return (uint64_t)(int64_t)-EFAULT;
        }
        context_t *c = &target->threads->ctx;
        c->r15 = regs[0]; c->r14 = regs[1]; c->r13 = regs[2]; c->r12 = regs[3];
        c->rbp = regs[4]; c->rbx = regs[5]; c->r11 = regs[6]; c->r10 = regs[7];
        c->r9 = regs[8]; c->r8 = regs[9]; c->rdi = regs[10]; c->rsi = regs[11];
        c->rdx = regs[12]; c->rcx = regs[13]; c->rax = regs[14];
        c->rip = regs[16]; c->cs = regs[17]; c->rflags = regs[18];
        c->rsp = regs[19]; c->ss = regs[20];
        proc_put(target);
        return 0;
    }
    case kPtraceCont: {
        uint64_t fl = ssfl_lock();
        ext_slot *e = ext_ptrace_target(me, pid, true);
        if (!e) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EPERM; }
        e->stopped = 0;
        ssfl_unlock(fl);
        return 0;
    }
    case kPtraceSyscall:
        /* 模块内没有内核级系统调用停止钩子，无法在 entry/exit 停下并回报。 */
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    default:
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    }
}

uint64_t ext_vhangup(void)
{
    if (!ext_is_root()) return (uint64_t)(int64_t)-EPERM;
    int32_t me = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    ext_slot *e = ext_find(me, true);
    if (e) e->hung = 1u;
    ssfl_unlock(fl);
    /* SSFL 没有控制终端抽象：挂断状态记入本地表，无真实 tty 可关闭。 */
    return 0;
}

uint64_t ext_acct(uint64_t path_ptr)
{
    if (!ext_is_root()) return (uint64_t)(int64_t)-EPERM;
    if (path_ptr == 0) {
        if (g_acct_enabled && g_acct_fd >= 0 && ssfl_vfs)
            (void)ssfl_vfs->close(g_acct_fd);
        g_acct_fd = -1;
        g_acct_enabled = 0;
        return 0;
    }
    if (!ssfl_vfs) return (uint64_t)(int64_t)-ENOSYS;
    char vpath[kPathMax];
    if (ssfl_user_cstr(vpath, sizeof(vpath), path_ptr) < 0)
        return (uint64_t)(int64_t)-EFAULT;
    char rpath[kPathMax];
    if (ssfl_vpath_to_rpath(vpath, rpath, sizeof(rpath)) < 0)
        return (uint64_t)(int64_t)-EINVAL;
    int32_t fd = -1;
    int32_t rc = ssfl_vfs->open(rpath,
                                KMOD_VFS_O_WRONLY | KMOD_VFS_O_CREAT,
                                &fd);
    if (rc != 0) return (uint64_t)(int64_t)-EACCES;
    if (g_acct_enabled && g_acct_fd >= 0)
        (void)ssfl_vfs->close(g_acct_fd);
    g_acct_fd = fd;
    g_acct_enabled = 1u;
    return 0;
}

uint64_t ext_unshare(uint64_t flags)
{
    if (flags & ~kUnshareKnown) return (uint64_t)(int64_t)-EINVAL;
    if (flags & (kCloneNewIpc | kCloneNewUser | kCloneNewPid | kCloneNewNet |
                 kCloneNewCgroup))
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ext_slot *e = ext_find(me, true);
    if (!e) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOMEM; }
    if (flags & kCloneNewNs) e->ns_flags |= (uint32_t)kCloneNewNs;
    if (flags & kCloneNewUts) {
        e->ns_flags |= (uint32_t)kCloneNewUts;
        e->uts_set = 1u;
        ssfl_memset(e->uts_host, 0, sizeof(e->uts_host));
        ssfl_memset(e->uts_domain, 0, sizeof(e->uts_domain));
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t ext_setns(uint64_t fd_raw, uint64_t nstype)
{
    if (nstype & ~kUnshareKnown) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd_raw, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    /* SSFL fd 表没有命名空间对象类型；pidfd 只描述进程，不是命名空间句柄，
     * 因此合法 fd 也无法把当前进程并入另一进程的命名空间。 */
    (void)m;
    return (uint64_t)(int64_t)-EOPNOTSUPP;
}

} // namespace

/* ---- 供 ssfl_proc.cpp 调用的跨文件辅助 ---- */

extern "C" void ssfl_ext_proc_on_exit(int32_t pid, int32_t code)
{
    if (pid < 0) return;
    uint64_t fl = ssfl_lock();
    ext_slot *e = ext_find(pid, false);
    if (e) {
        e->exit_code = code;
        ext_write_account_record(pid, code, e);
        ssfl_memset(e, 0, sizeof(*e));
    }
    ssfl_unlock(fl);
}

extern "C" void ssfl_ext_proc_on_fork(int32_t child, int32_t parent)
{
    if (child < 0 || parent < 0) return;
    uint64_t fl = ssfl_lock();
    ext_slot *dst = ext_find(child, true);
    ext_slot *src = ext_find(parent, false);
    if (!dst) { ssfl_unlock(fl); return; }
    if (src) {
        dst->ns_flags = src->ns_flags;
        dst->uts_set = src->uts_set;
        ssfl_strcpy_cap(dst->uts_host, sizeof(dst->uts_host), src->uts_host);
        ssfl_strcpy_cap(dst->uts_domain, sizeof(dst->uts_domain), src->uts_domain);
        dst->lim_set = src->lim_set;
        for (uint32_t i = 0; i < kRlimitMax; i++) dst->lim[i] = src->lim[i];
    }
    /* 子进程不继承跟踪关系、停止态与记账归属。 */
    dst->tracer_pid = 0;
    dst->stopped = 0;
    dst->traced_by_parent = 0;
    ssfl_unlock(fl);
}

extern "C" int32_t ssfl_ext_proc_get_rlimit(int32_t pid, uint32_t res,
                                            ssfl_rlimit *out)
{
    if (!out) return -EINVAL;
    if (res >= kRlimitMax) return -EINVAL;
    uint64_t fl = ssfl_lock();
    ext_slot *e = ext_find(pid, false);
    int32_t rc = 0;
    if (e && (e->lim_set & (1u << res))) {
        *out = e->lim[res];
    } else {
        ext_default_rlimit(res, out);
    }
    ssfl_unlock(fl);
    return rc;
}

extern "C" int32_t ssfl_ext_proc_set_rlimit(int32_t pid, uint32_t res,
                                            const ssfl_rlimit *in)
{
    if (!in) return -EFAULT;
    if (res >= kRlimitMax) return -EINVAL;
    if (in->rlim_cur > in->rlim_max) return -EINVAL;
    uint64_t fl = ssfl_lock();
    ext_slot *e = ext_find(pid, true);
    if (!e) { ssfl_unlock(fl); return -ENOMEM; }
    e->lim[res] = *in;
    e->lim_set |= (1u << res);
    ssfl_unlock(fl);
    return 0;
}

/* 从内核退出事件环弹出一条，记入本模块暂存环。 */
extern "C" int32_t ssfl_ext_wait_collect(void)
{
    int32_t cpid = 0, code = 0;
    if (!Schedule::ConsumeChildExitEvent(&cpid, &code)) return 0;
    uint32_t slot = g_wait_head % kWaitRingCap;
    g_wait_ring[slot].pid = cpid;
    g_wait_ring[slot].code = code;
    g_wait_ring[slot].used = 1u;
    g_wait_head++;
    return 1;
}

/* 在暂存环中按 wait4 规则匹配一条；命中后从环中摘除。 */
extern "C" bool ssfl_ext_wait_match(int32_t want, int32_t self,
                                    int32_t *cpid_out, int32_t *code_out)
{
    for (uint32_t i = 0; i < kWaitRingCap; i++) {
        ext_wait_event *w = &g_wait_ring[i];
        if (!w->used) continue;
        bool hit = false;
        if (want == -1) hit = true;
        else if (want == 0) hit = ext_pgid_of(w->pid) == ext_pgid_of(self);
        else if (want > 0) hit = w->pid == want;
        else hit = ext_pgid_of(w->pid) == -want;
        if (hit) {
            *cpid_out = w->pid;
            *code_out = w->code;
            w->used = 0u;
            return true;
        }
    }
    return false;
}

/* ---- 统一分发入口：由 entries.cpp 路由到本模块接管的调用号 ---- */
extern "C" uint64_t ssfl_ext_proc_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                           uint64_t a2, uint64_t a3, uint64_t a4,
                                           uint64_t a5)
{
    switch (nr) {
    case 101u: return ext_ptrace(a0, a1, a2, a3);
    case 153u: return ext_vhangup();
    case 163u: return ext_acct(a0);
    case 272u: return ext_unshare(a0);
    case 308u: return ext_setns(a0, a1);
    default:   return (uint64_t)(int64_t)-ENOSYS;
    }
}
