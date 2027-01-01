// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 模块核心：导入项、全局状态、锁、用户内存拷贝、进程/FD 表辅助、
 * 模块生命周期与原生 Linux 进程启动入口。 */
#include "ssfl_internal.h"

KMOD_IMPORT_FN(kprintf_, int, (const char *, ...), "kernel", "kprintf_",
               "kernel.log.v1");
KMOD_IMPORT_FN(KmodEcoRegisterTable, int32_t,
               (uint32_t, const char *, const kmod_syscall_fn *, uint32_t),
               "kernel", "KmodEcoRegisterTable", KMOD_CONTRACT_KERNEL_ECO);
KMOD_IMPORT_SYNC(ssfl_sync_i);
KMOD_IMPORT_EX(ssfl_vfs_i, const kmod_vfs_ops_t *, "kernel.fs.vfs",
               KMOD_CONTRACT_VFS_V1, KMOD_CONTRACT_VFS_V1, 1u, 0u,
               (uint32_t)sizeof(kmod_vfs_ops_t));
KMOD_IMPORT_EX(ssfl_time_i, const kmod_time_ops_t *, "kernel.time.pit",
               KMOD_CONTRACT_TIME_V1, KMOD_CONTRACT_TIME_V1, 1u, 0u,
               (uint32_t)sizeof(kmod_time_ops_t));
KMOD_IMPORT_EX(ssfl_rtc_i, const kmod_rtc_ops_t *, "kernel.time.rtc",
               KMOD_CONTRACT_RTC_V1, KMOD_CONTRACT_RTC_V1, 1u, 0u,
               (uint32_t)sizeof(kmod_rtc_ops_t));
/* 内核凭据桥接：可选导入，内核侧尚未导出时槽保持 NULL，兼容层退回本地 root。 */
KMOD_IMPORT_OPTIONAL(KmodCredGetCurrent, ssfl_cred_get_fn,
                     "kernel", "KmodCredGetCurrent", SSFL_KMOD_CONTRACT_CRED);
KMOD_IMPORT_OPTIONAL(KmodCredSetCurrent, ssfl_cred_set_fn,
                     "kernel", "KmodCredSetCurrent", SSFL_KMOD_CONTRACT_CRED);

KMOD_DEPENDS("kernel.fs.vfs", dep_fs_vfs);
KMOD_DEPENDS("kernel.time.pit", dep_time_pit);
KMOD_DEPENDS("kernel.time.rtc", dep_time_rtc);
KMOD_DEPENDS("kernel.fs.ext4", dep_fs_ext4);
KMOD_DEPENDS("kernel.fs.fatfs", dep_fs_fatfs);
KMOD_DEPENDS("kernel.syscall.proc", dep_syscall_proc);

const kmod_vfs_ops_t *ssfl_vfs_ptr(void) { return ssfl_vfs_i; }
const kmod_time_ops_t *ssfl_time_ptr(void) { return ssfl_time_i; }
const kmod_rtc_ops_t *ssfl_rtc_ptr(void) { return ssfl_rtc_i; }
const kmod_sync_ops_t *ssfl_sync_ptr(void) { return ssfl_sync_i; }

/* ---- 内核凭据桥接 ---- */
bool ssfl_cred_kernel_available(void)
{
    return KmodCredGetCurrent != 0 && KmodCredSetCurrent != 0;
}

int32_t ssfl_cred_kernel_get(ssfl_cred_t *out)
{
    if (!out) return -EINVAL;
    if (!KmodCredGetCurrent) return -ENOSYS;
    KmodCredGetCurrent(out);
    return 0;
}

int32_t ssfl_cred_kernel_set(const ssfl_cred_t *in)
{
    if (!in) return -EINVAL;
    if (!KmodCredSetCurrent) return -ENOSYS;
    return KmodCredSetCurrent(in);
}

void ssfl_cred_sync_from_kernel(ssfl_proc_state *p)
{
    if (!p) return;
    ssfl_cred_t cr;
    if (ssfl_cred_kernel_get(&cr) != 0) return;
    p->uid = cr.uid; p->euid = cr.euid; p->suid = cr.suid; p->fsuid = cr.fsuid;
    p->gid = cr.gid; p->egid = cr.egid; p->sgid = cr.sgid; p->fsgid = cr.fsgid;
    p->ngroups = cr.ngroups > kSsflCredMaxGroups ? kSsflCredMaxGroups : cr.ngroups;
    for (uint32_t i = 0; i < kSsflCredMaxGroups; i++) p->groups[i] = cr.groups[i];
    p->session_id = cr.session_id;
}

void ssfl_cred_commit(ssfl_proc_state *p)
{
    if (!p) return;
    ssfl_cred_t cr;
    ssfl_memset(&cr, 0, sizeof(cr));
    cr.uid = p->uid; cr.euid = p->euid; cr.suid = p->suid; cr.fsuid = p->fsuid;
    cr.gid = p->gid; cr.egid = p->egid; cr.sgid = p->sgid; cr.fsgid = p->fsgid;
    cr.ngroups = p->ngroups;
    for (uint32_t i = 0; i < kSsflCredMaxGroups; i++) cr.groups[i] = p->groups[i];
    cr.session_id = p->session_id;
    if (ssfl_cred_kernel_set(&cr) != 0) {
        /* 内核拒绝或不可用：回读内核当前状态刷新本地，避免两侧漂移。 */
        ssfl_cred_sync_from_kernel(p);
    }
}

bool ssfl_cred_in_group(const ssfl_proc_state *p, uint32_t gid)
{
    if (!p) return false;
    for (uint32_t i = 0; i < p->ngroups && i < kSsflCredMaxGroups; i++) {
        if (p->groups[i] == gid) return true;
    }
    return false;
}

/* want 为 kSsflAccessR/W/X 位组合；root 对 R/W 放行，执行位仍需任一 x 位。 */
int32_t ssfl_perm_check(const ssfl_proc_state *p, uint32_t mode,
                        uint32_t uid, uint32_t gid, uint32_t want)
{
    if (!p) return -EACCES;
    uint32_t reg = mode & 0777u;
    if (p->fsuid == 0u) {
        if ((want & kSsflAccessXOk) && (reg & 0111u) == 0) return -EACCES;
        return 0;
    }
    uint32_t bits;
    if (p->fsuid == uid) bits = (reg >> 6u) & 07u;
    else if (p->fsgid == gid || ssfl_cred_in_group(p, gid))
        bits = (reg >> 3u) & 07u;
    else bits = reg & 07u;
    if ((want & kSsflAccessROk) && !(bits & 04u)) return -EACCES;
    if ((want & kSsflAccessWOk) && !(bits & 02u)) return -EACCES;
    if ((want & kSsflAccessXOk) && !(bits & 01u)) return -EACCES;
    return 0;
}

bool ssfl_perm_chmod_allowed(const ssfl_proc_state *p, uint32_t file_uid)
{
    if (!p) return false;
    return p->euid == 0u || p->fsuid == file_uid;
}

bool ssfl_perm_chown_allowed(const ssfl_proc_state *p)
{
    return p && p->euid == 0u;
}

bool ssfl_parent_rpath(const char *rpath, char *out, uint32_t cap)
{
    if (!rpath || !out || cap == 0) return false;
    size_t len = ssfl_strlen(rpath);
    if (len == 0 || rpath[0] != '/') {
        ssfl_strcpy_cap(out, cap, "/");
        return true;
    }
    size_t last = len;
    while (last > 1 && rpath[last - 1] == '/') last--;
    size_t slash = last;
    while (slash > 1 && rpath[slash - 1] != '/') slash--;
    if (slash <= 1) {
        ssfl_strcpy_cap(out, cap, "/");
        return true;
    }
    ssfl_memcpy(out, rpath, slash - 1);
    out[slash - 1] = '\0';
    return true;
}

ssfl_proc_state g_procs[kMaxProc];
ssfl_pipe g_pipes[kMaxPipes];
int32_t g_lock = 0;
bool g_ready = false;

void ssfl_log_int(const char *tag, int32_t v)
{
    if (kprintf_) kprintf_("%s%d\n", tag, (int)v);
}

void ssfl_log_str(const char *tag, const char *s)
{
    if (kprintf_) kprintf_("%s%s\n", tag, s ? s : "(null)");
}

uint64_t ssfl_lock(void)
{
    uint64_t flags = sync ? sync->irq_save() : 0;
    if (sync) sync->spinlock_lock(&g_lock);
    return flags;
}

void ssfl_unlock(uint64_t flags)
{
    if (sync) sync->spinlock_unlock(&g_lock);
    if (sync) sync->irq_restore(flags);
}

bool ssfl_ready(void)
{
    return g_ready && ssfl_vfs && ssfl_time && ssfl_rtc && sync;
}

int32_t ssfl_proc_exe_copy(int32_t pid, char *out, uint32_t cap)
{
    if (!out || cap == 0) return -EINVAL;
    out[0] = '\0';
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    int32_t rc = -ENOENT;
    if (p && p->exe_path[0]) {
        ssfl_strcpy_cap(out, cap, p->exe_path);
        rc = 0;
    }
    ssfl_unlock(fl);
    return rc;
}

void ssfl_pipe_ref_locked(int32_t id, int32_t end, int32_t delta)
{
    if (id < 0 || id >= kMaxPipes) return;
    ssfl_pipe *pp = &g_pipes[id];
    if (!pp->used) return;
    if (end == 0) pp->readers += delta;
    else pp->writers += delta;
    if (pp->readers <= 0 && pp->writers <= 0) {
        ssfl_memset(pp, 0, sizeof(*pp));
    }
}

pagemap_t *ssfl_pagemap(void)
{
    thread_t *t = Schedule::this_thread();
    if (t && t->pagemap) return t->pagemap;
    proc_t *p = Schedule::this_proc();
    return p ? p->pagemap : nullptr;
}

bool ssfl_copy_from_user(void *dst, uint64_t src, uint64_t len)
{
    if (len == 0) return true;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm || src == 0) return false;
    return VMM::UserAccess::CopyFromUser(pm, dst, (const void *)src, len);
}

bool ssfl_copy_to_user(uint64_t dst, const void *src, uint64_t len)
{
    if (len == 0) return true;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm || dst == 0) return false;
    return VMM::UserAccess::CopyToUser(pm, dst, src, len);
}

int32_t ssfl_user_cstr(char *dst, uint32_t cap, uint64_t uptr)
{
    if (!dst || cap == 0) return -EINVAL;
    if (uptr == 0) return -EFAULT;
    for (uint32_t i = 0; i < cap; i++) {
        char c = 0;
        if (!ssfl_copy_from_user(&c, uptr + i, 1)) return -EFAULT;
        dst[i] = c;
        if (c == '\0') return (int32_t)i;
    }
    dst[cap - 1] = '\0';
    return -ENAMETOOLONG;
}

uint64_t ssfl_now_ms(void)
{
    return (ssfl_time && ssfl_time->monotonic_ms) ? ssfl_time->monotonic_ms() : 0;
}

uint64_t ssfl_rtc_unix(void)
{
    return (ssfl_rtc && ssfl_rtc->to_unix_time) ? (uint64_t)ssfl_rtc->to_unix_time() : 0;
}

int32_t ssfl_cur_pid(void)
{
    proc_t *p = Schedule::this_proc();
    if (!p) return -1;
    return (int32_t)p->id;
}

/* 调用方必须持有 g_lock。 */
ssfl_proc_state *ssfl_proc_find_locked(int32_t pid, bool create)
{
    if (pid < 0) return nullptr;
    ssfl_proc_state *free_slot = nullptr;
    for (int32_t i = 0; i < kMaxProc; i++) {
        if (g_procs[i].used && g_procs[i].pid == pid) return &g_procs[i];
        if (!g_procs[i].used && !free_slot) free_slot = &g_procs[i];
    }
    if (!create || !free_slot) return nullptr;
    ssfl_memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    free_slot->pid = pid;
    free_slot->umask = 022u;
    free_slot->pgid = pid;
    free_slot->sid = pid;
    free_slot->dumpable = 1u;
    free_slot->ioprio = (2u << 13) | 4u; /* IOPRIO_CLASS_BE，优先级 4 */
    /* 缺省本地 root 凭据；内核 cred 可用时以内核当前身份回填。 */
    free_slot->uid = free_slot->euid = free_slot->suid = free_slot->fsuid = 0u;
    free_slot->gid = free_slot->egid = free_slot->sgid = free_slot->fsgid = 0u;
    ssfl_strcpy_cap(free_slot->comm, sizeof(free_slot->comm), "ssfl-task");
    free_slot->cap_eff = free_slot->cap_prm = free_slot->cap_inh =
        free_slot->cap_bnd = 0xffffffffu;
    ssfl_cred_sync_from_kernel(free_slot);
    ssfl_strcpy_cap(free_slot->cwd, sizeof(free_slot->cwd), "/mp");
    free_slot->cwd_len = (uint32_t)ssfl_strlen(free_slot->cwd);
    return free_slot;
}

ssfl_fd_entry *ssfl_fd_locked(ssfl_proc_state *p, int32_t lfd)
{
    if (!p || lfd < 0 || lfd >= kMaxFd) return nullptr;
    ssfl_fd_entry *e = &p->fds[lfd];
    return e->used ? e : nullptr;
}

int32_t ssfl_fd_alloc_locked(ssfl_proc_state *p, int32_t min_fd)
{
    int32_t start = min_fd < 3 ? 3 : min_fd;
    for (int32_t i = start; i < kMaxFd; i++) {
        if (!p->fds[i].used) return i;
    }
    return -1;
}

void ssfl_get_cwd_copy(int32_t pid, char *out, uint32_t cap)
{
    if (!out || cap == 0) return;
    ssfl_strcpy_cap(out, cap, "/mp");
    if (pid < 0) return;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (p && p->cwd_len > 0 && p->cwd_len < cap) {
        ssfl_memcpy(out, p->cwd, p->cwd_len + 1u);
    }
    ssfl_unlock(fl);
}

void ssfl_meta_from_entry(const ssfl_fd_entry *e, ssfl_fd_meta *m)
{
    ssfl_memset(m, 0, sizeof(*m));
    m->is_dir = e->is_dir;
    m->sky_fd = e->sky_fd;
    m->flags = e->flags;
    m->dir_pos = e->dir_pos;
    m->pipe_id = e->pipe_id;
    m->pipe_end = e->pipe_end;
    m->obj_id = e->obj_id;
    m->mq_flags = e->mq_flags;
    m->kind = e->kind;
    m->vdir = e->vdir;
    ssfl_strcpy_cap(m->vpath, sizeof(m->vpath), e->path);
}

/* 取 fd 快照；虚拟设备与虚拟目录 sky_fd=-1 也算有效 fd。 */
int32_t ssfl_fd_snapshot(int32_t lfd, ssfl_fd_meta *out)
{
    if (!out || lfd < 0 || lfd >= kMaxFd) return -EBADF;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return -ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_fd_entry *e = ssfl_fd_locked(p, lfd);
    if (!e) {
        ssfl_unlock(fl);
        return -EBADF;
    }
    ssfl_meta_from_entry(e, out);
    ssfl_unlock(fl);
    return 0;
}

int32_t ssfl_fd_lookup(int32_t lfd, int32_t *sky_fd_out, bool *is_dir_out)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return rc;
    if (sky_fd_out) *sky_fd_out = m.sky_fd;
    if (is_dir_out) *is_dir_out = m.is_dir != 0;
    return 0;
}

int32_t ssfl_proc_fd_meta(int32_t target_fd, ssfl_fd_meta *out)
{
    if (!out || target_fd < 3 || target_fd >= kMaxFd) return -ENOENT;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return -ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_fd_entry *e = ssfl_fd_locked(p, target_fd);
    if (!e) {
        ssfl_unlock(fl);
        return -ENOENT;
    }
    ssfl_meta_from_entry(e, out);
    ssfl_unlock(fl);
    return 0;
}

int32_t ssfl_alloc_fd_meta(const ssfl_fd_meta *m, uint32_t flags, int32_t *out_fd)
{
    if (!m || !out_fd) return -EINVAL;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return -ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return -ENFILE;
    }
    int32_t lfd = ssfl_fd_alloc_locked(p, 3);
    if (lfd < 0) {
        ssfl_unlock(fl);
        return -EMFILE;
    }
    ssfl_fd_entry *e = &p->fds[lfd];
    ssfl_memset(e, 0, sizeof(*e));
    e->used = 1;
    e->is_dir = m->is_dir;
    e->sky_fd = m->sky_fd;
    e->flags = flags;
    e->dir_pos = 0;
    e->pipe_id = m->pipe_id;
    e->pipe_end = m->pipe_end;
    e->obj_id = m->obj_id;
    e->mq_flags = m->mq_flags;
    e->kind = m->kind;
    e->vdir = m->vdir;
    e->fd_cloexec = (flags & kLinuxO_CLOEXEC) ? 1u : 0u;
    ssfl_strcpy_cap(e->path, sizeof(e->path), m->vpath);
    e->path_len = (uint32_t)ssfl_strlen(e->path);
    ssfl_unlock(fl);
    *out_fd = lfd;
    return 0;
}

uint64_t ssfl_close_common(uint64_t fd_raw);

uint64_t ssfl_pipe_common(uint64_t pipefd_uptr, uint64_t flags_raw)
{
    uint32_t flags = (uint32_t)flags_raw;
    if (flags & ~(kLinuxO_CLOEXEC | kLinuxO_NONBLOCK))
        return (uint64_t)(int64_t)-EINVAL;
    if (pipefd_uptr == 0) return (uint64_t)(int64_t)-EFAULT;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    int32_t fds[2] = {-1, -1};
    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (int32_t i = 0; i < kMaxPipes; i++) {
        if (!g_pipes[i].used) { id = i; break; }
    }
    if (id < 0) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EMFILE;
    }
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENFILE;
    }
    fds[0] = ssfl_fd_alloc_locked(p, 3);
    if (fds[0] < 0) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EMFILE;
    }
    /* 临时占位防止第二次分配拿到同一个槽 */
    p->fds[fds[0]].used = 1;
    fds[1] = ssfl_fd_alloc_locked(p, 3);
    if (fds[1] < 0) {
        p->fds[fds[0]].used = 0;
        if (flags & kLinuxO_CLOEXEC) {}
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EMFILE;
    }
    ssfl_pipe *pp = &g_pipes[id];
    ssfl_memset(pp, 0, sizeof(*pp));
    pp->used = 1;
    pp->readers = 1;
    pp->writers = 1;
    for (int32_t k = 0; k < 2; k++) {
        ssfl_fd_entry *e = &p->fds[fds[k]];
        ssfl_memset(e, 0, sizeof(*e));
        e->used = 1;
        e->is_dir = 0;
        e->sky_fd = -1;
        e->flags = flags;
        e->pipe_id = id;
        e->pipe_end = k;
        e->kind = SSFL_VK_PIPE;
        e->vdir = SSFL_VD_NONE;
    }
    ssfl_unlock(fl);
    if (!ssfl_copy_to_user(pipefd_uptr, fds, sizeof(fds))) {
        ssfl_close_common((uint64_t)fds[0]);
        ssfl_close_common((uint64_t)fds[1]);
        return (uint64_t)(int64_t)-EFAULT;
    }
    return 0;
}


/* 原生行 400：桌面用它按 Linux ABI 加载 ELF（静态程序或经 /mp/linux_ld.so
 * 拉起的动态程序）。调用期间借用 eco=1 让 sys_load 创建的子进程继承 Linux
 * 行，返回前恢复调用者自己的 eco；子进程从首次系统调用起全程走 eco=1。 */
extern "C" uint64_t ssfl_spawn_linux_entry(uint64_t upath, uint64_t uargv,
                                            uint64_t uenvp, uint64_t a3,
                                            uint64_t a4, uint64_t a5,
                                            void *frame)
{
    (void)a3; (void)a4; (void)a5; (void)frame;
    if (!ssfl_ready()) return (uint64_t)(int64_t)-ENOSYS;
    if (upath == 0) return (uint64_t)(int64_t)-EFAULT;
    proc_t *caller = Schedule::this_proc();
    if (!caller) return (uint64_t)(int64_t)-ESRCH;
    uint32_t saved_eco = caller->eco;
    /* 借用外部行(eco=1)只作用于本线程（线程级覆盖），绝不改写 proc->eco：
       否则同进程其它线程在加载窗口内发出的原生系统调用（如 mmap=14）会被
       路由到 Linux 行（14=rt_sigprocmask）而返回 -EINVAL(-22)。 */
    thread_t *self = Schedule::this_thread();
    uint32_t saved_ov = self ? self->eco_override : 0u;
    if (self) self->eco_override = KMOD_ECO_EXTERNAL + 1u;
    uint64_t loaded = sys_load(upath, uargv, uenvp, 0, 0, 0, nullptr);
    if (self) self->eco_override = saved_ov;
    (void)saved_eco;
    if ((int64_t)loaded < 0) return loaded;
    int32_t child = (int32_t)loaded;
    /* 子进程首次系统调用前先把可执行路径记进 SSFL 进程表，供 /proc/self/exe。 */
    char vpath[kPathMax];
    if (ssfl_user_cstr(vpath, sizeof(vpath), upath) >= 0) {
        ssfl_auxv_finalize_child(child, vpath);
        ssfl_proc_state *cp = nullptr;
        uint64_t fl = ssfl_lock();
        cp = ssfl_proc_find_locked(child, true);
        if (cp) {
            ssfl_strcpy_cap(cp->exe_path, sizeof(cp->exe_path), vpath);
            cp->exe_len = (uint32_t)ssfl_strlen(cp->exe_path);
        }
        ssfl_unlock(fl);
    }
    uint64_t launched = sys_launch((uint64_t)child, 0, 0, 0, 0, 0, nullptr);
    if ((int64_t)launched < 0) return launched;
    return (uint64_t)child;
}

/* 原生行 401：供原生测试宿主等待一个 Linux 子进程退出。 */
extern "C" uint64_t ssfl_wait_child_entry(uint64_t upid, uint64_t ustatus,
                                           uint64_t options, uint64_t a3,
                                           uint64_t a4, uint64_t a5,
                                           void *frame)
{
    (void)a4; (void)a5; (void)frame;
    if (!ssfl_ready()) return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_wait4_common(upid, ustatus, options, a3);
}

namespace {
int32_t ssfl_mod_init(void)
{
    if (!ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync) return KMOD_ERR_UNRESOLVED;
    g_ready = true;
    if (!ssfl_cred_kernel_available())
        kprintf_("[ssfl] kernel.cred.v1 unavailable: local root credential fallback\n");
    int32_t erc = KmodEcoRegisterTable(KMOD_ECO_EXTERNAL, "kernel.ssfl.linux",
                                       g_ssfl_eco_table,
                                       KMOD_ECO_SYSCALL_MAX);
    if (erc != KMOD_OK) {
        g_ready = false;
        kprintf_("[ssfl] eco[1] table register failed rc=%d\n", (int)erc);
        return erc;
    }
    kprintf_("[ssfl] kernel.ssfl.linux ready: eco=1 table=%u entries=%u "
             "implemented=%u\n",
             (unsigned)KMOD_ECO_SYSCALL_MAX, (unsigned)g_ssfl_eco_count,
             (unsigned)g_supported_count);
    return KMOD_OK;
}

void ssfl_mod_exit(void)
{
    g_ready = false;
    kprintf_("[ssfl] exit\n");
}
} /* namespace */

KMOD_EXPORT_NAMESPACE("ssfl.linux", ssfl_ns);
KMOD_EXPORT_SYSCALL(400u, ssfl_spawn_linux_entry);
KMOD_EXPORT_SYSCALL(401u, ssfl_wait_child_entry);
KMOD_EXPORT_SYSCALL(402u, ssfl_launch_tool_entry);
KMOD_EXPORT_SYSCALL(403u, ssfl_gui_bridge_entry);

KMOD_MANIFEST_FULL("kernel.ssfl.linux", "1.0.0", KMOD_TIER_IMPL,
                   (uint32_t)KMOD_MF_BOOT,
                   (uint64_t)(KMOD_CAP_SYSCALL_IMPL | KMOD_CAP_LOG |
                              KMOD_CAP_MEM_ALLOC | KMOD_CAP_FS),
                   0,
                   "SSFL pure-module Linux syscall compatibility layer",
                   ssfl_mod_init, ssfl_mod_exit, 0, 0, 5000u, 200u);
