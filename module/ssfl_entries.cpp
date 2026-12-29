// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL eco=1 系统调用入口表：覆盖 Linux x86_64 调用号 0..334 与 424..461。
 * 每个入口统一做就绪检查、定时器推进与信号投递；实现委托给各 SSFL 模块。 */
#include "ssfl_internal.h"

namespace {

inline uint64_t ssfl_errc(int64_t rc)
{
    return (uint64_t)rc;
}

/* 当前进程是否 root（euid==0）；凭据桥接不可用时退回本地状态。 */
static bool entry_cur_root(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return false;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    bool root = p && p->euid == 0u;
    ssfl_unlock(fl);
    return root;
}

/* 校验 fd 对应真实常规文件：返回 0 放行，否则负 errno。
 * v1 VFS 直通后端、无页缓存，契约也未导出 journal/元数据冲刷接口。 */
static int32_t entry_sync_fd(uint64_t fd_raw)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd_raw, &m);
    if (rc < 0) return rc;
    if (m.kind != SSFL_VK_REAL) return -EINVAL;
    return 0;
}

uint64_t entry_msync(uint64_t addr, uint64_t len, uint64_t flags)
{
    if (addr & 4095ull) return ssfl_errc(-EINVAL);
    /* MS_ASYNC=1 MS_INVALIDATE=2 MS_SYNC=4 */
    if (flags & ~7ull) return ssfl_errc(-EINVAL);
    (void)len;
    return 0;
}

uint64_t entry_madvise(uint64_t addr, uint64_t len, uint64_t advice)
{
    if (addr & 4095ull) return ssfl_errc(-EINVAL);
    if (advice > 25u) return ssfl_errc(-EINVAL);
    (void)len;
    return 0;
}

uint64_t entry_mlock_range(uint64_t addr, uint64_t len, uint64_t flags)
{
    if (len && (addr & 4095ull)) return ssfl_errc(-EINVAL);
    if (flags & ~1ull) return ssfl_errc(-EINVAL);
    return 0;
}

uint64_t entry_mlockall(uint64_t flags)
{
    if (flags & ~7ull) return ssfl_errc(-EINVAL);
    return 0;
}

uint64_t entry_pkey_mprotect(uint64_t addr, uint64_t len, uint64_t prot,
                             uint64_t pkey)
{
    if (pkey != 0) return ssfl_errc(-EOPNOTSUPP);
    return ssfl_mprotect_common(addr, len, prot);
}

uint64_t entry_set_tid_address(uint64_t addr)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return ssfl_errc(-ESRCH);
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (p) p->set_tid_addr = addr;
    ssfl_unlock(fl);
    if (!p) return ssfl_errc(-ESRCH);
    thread_t *t = Schedule::this_thread();
    return t ? (uint64_t)t->id : (uint64_t)pid;
}

uint64_t entry_set_robust_list(uint64_t head, uint64_t len)
{
    if (len != 24u) return ssfl_errc(-EINVAL);
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return ssfl_errc(-ESRCH);
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    if (p) {
        p->robust_head = head;
        p->robust_len = (uint32_t)len;
    }
    ssfl_unlock(fl);
    return p ? 0 : ssfl_errc(-ESRCH);
}

uint64_t entry_get_robust_list(uint64_t pid_raw, uint64_t head_ptr,
                               uint64_t len_ptr)
{
    int32_t me = ssfl_cur_pid();
    if (me < 0) return ssfl_errc(-ESRCH);
    int32_t want = pid_raw ? (int32_t)pid_raw : me;
    if (want != me) return ssfl_errc(-EPERM);
    if (!head_ptr || !len_ptr) return ssfl_errc(-EFAULT);
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(me, false);
    uint64_t head = p ? p->robust_head : 0;
    uint64_t len = p ? (uint64_t)p->robust_len : 0;
    ssfl_unlock(fl);
    if (!ssfl_copy_to_user(head_ptr, &head, sizeof(head)) ||
        !ssfl_copy_to_user(len_ptr, &len, sizeof(len)))
        return ssfl_errc(-EFAULT);
    return 0;
}

uint64_t entry_ioprio_set(uint64_t which, uint64_t who, uint64_t ioprio)
{
    (void)who;
    if (which < 1u || which > 3u) return ssfl_errc(-EINVAL);
    uint64_t cls = (ioprio >> 13) & 7u;
    uint64_t data = ioprio & 0x1fffu;
    if (cls == 0) {
        if (data != 0) return ssfl_errc(-EINVAL);
    } else if (cls <= 3u) {
        if (data > 7u) return ssfl_errc(-EINVAL);
    } else {
        return ssfl_errc(-EINVAL);
    }
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return ssfl_errc(-ESRCH);
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (p) p->ioprio = (uint32_t)ioprio;
    ssfl_unlock(fl);
    return p ? 0 : ssfl_errc(-ENFILE);
}

uint64_t entry_ioprio_get(uint64_t which, uint64_t who)
{
    (void)who;
    if (which < 1u || which > 3u) return ssfl_errc(-EINVAL);
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return ssfl_errc(-ESRCH);
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    uint32_t prio = p ? p->ioprio : ((2u << 13) | 4u);
    ssfl_unlock(fl);
    return prio;
}

uint64_t entry_preadv_impl(uint64_t fd, uint64_t iov_ptr, uint64_t iovcnt,
                           int64_t off, uint64_t flags, bool has_flags)
{
    if (has_flags && flags != 0) return ssfl_errc(-EOPNOTSUPP);
    if (iovcnt > 1024u) return ssfl_errc(-EINVAL);
    if (iovcnt > 0 && !iov_ptr) return ssfl_errc(-EFAULT);
    bool use_cur = (off == -1);
    uint64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; i++) {
        ssfl_iovec iov;
        if (!ssfl_copy_from_user(&iov, iov_ptr + i * sizeof(iov), sizeof(iov)))
            return total > 0 ? total : ssfl_errc(-EFAULT);
        if (iov.iov_len == 0) continue;
        uint64_t r = use_cur
            ? ssfl_read_common(fd, iov.iov_base, iov.iov_len)
            : ssfl_pread_common(fd, iov.iov_base, iov.iov_len, (uint64_t)off);
        if ((int64_t)r < 0) return total > 0 ? total : r;
        total += r;
        if (!use_cur) off += (int64_t)r;
        if (r < iov.iov_len) break;
    }
    return total;
}

uint64_t entry_pwritev_impl(uint64_t fd, uint64_t iov_ptr, uint64_t iovcnt,
                            int64_t off, uint64_t flags, bool has_flags)
{
    if (has_flags && flags != 0) return ssfl_errc(-EOPNOTSUPP);
    if (iovcnt > 1024u) return ssfl_errc(-EINVAL);
    if (iovcnt > 0 && !iov_ptr) return ssfl_errc(-EFAULT);
    bool use_cur = (off == -1);
    uint64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; i++) {
        ssfl_iovec iov;
        if (!ssfl_copy_from_user(&iov, iov_ptr + i * sizeof(iov), sizeof(iov)))
            return total > 0 ? total : ssfl_errc(-EFAULT);
        if (iov.iov_len == 0) continue;
        uint64_t r = use_cur
            ? ssfl_write_common(fd, iov.iov_base, iov.iov_len)
            : ssfl_pwrite_common(fd, iov.iov_base, iov.iov_len, (uint64_t)off);
        if ((int64_t)r < 0) return total > 0 ? total : r;
        total += r;
        if (!use_cur) off += (int64_t)r;
        if (r < iov.iov_len) break;
    }
    return total;
}

uint64_t entry_seccomp(uint64_t op, uint64_t flags, uint64_t args)
{
    (void)args;
    switch (op) {
    case 0u: /* SECCOMP_SET_MODE_STRICT：兼容层无过滤模式，空操作放行 */
        if (flags != 0) return ssfl_errc(-EINVAL);
        return 0;
    case 1u: /* SECCOMP_SET_MODE_FILTER：无 BPF 过滤挂载子系统 */
        return ssfl_errc(-EOPNOTSUPP);
    case 2u: /* SECCOMP_GET_ACTION_AVAIL：探测动作可用性，空操作成功 */
        return 0;
    case 3u: /* SECCOMP_GET_NOTIF_SIZES：通知尺寸探测，空操作成功 */
        return 0;
    default:
        return ssfl_errc(-EINVAL);
    }
}

uint64_t entry_futex_wake(uint64_t uaddr, uint64_t nr_wake, uint64_t flags,
                          uint64_t mask)
{
    (void)flags; (void)mask;
    return ssfl_futex_common(uaddr, 1, nr_wake, 0, 0, 0);
}

uint64_t entry_futex_wait(uint64_t uaddr, uint64_t val, uint64_t mask,
                          uint64_t flags, uint64_t timeout, uint64_t clockid)
{
    (void)mask; (void)flags; (void)clockid;
    return ssfl_futex_common(uaddr, 0, val, timeout, 0, 0);
}

uint64_t entry_futex_requeue(uint64_t uaddr, uint64_t val, uint64_t nr_wake,
                             uint64_t nr_requeue, uint64_t cmpval,
                             uint64_t flags)
{
    (void)cmpval; (void)flags;
    return ssfl_futex_common(uaddr, 3, val, nr_wake, uaddr, nr_requeue);
}

} // namespace

#define SSFL_ENTRY(NR, ...) \
extern "C" uint64_t ssfl_eco_entry_##NR(uint64_t a0, uint64_t a1, \
                                         uint64_t a2, uint64_t a3, \
                                         uint64_t a4, uint64_t a5, \
                                         void *frame) \
{ \
    (void)frame; \
    if (!ssfl_ready()) return ssfl_errc(-ENOSYS); \
    ssfl_misc_itimers_tick(); \
    uint64_t _ret = [&]() -> uint64_t { \
        int64_t _sec = ssfl_ext_sec_check(NR, a0, a1, a2, a3, a4, a5); \
        if (_sec < 0) return ssfl_errc(_sec); \
        __VA_ARGS__ \
    }(); \
    return ssfl_signal_post(_ret, frame); \
}

SSFL_ENTRY(0, return ssfl_read_common(a0, a1, a2);)
SSFL_ENTRY(1, return ssfl_write_common(a0, a1, a2);)
SSFL_ENTRY(2, return (uint64_t)(int64_t)ssfl_open_common(a0, kAT_FDCWD, a1, a2);)
SSFL_ENTRY(3, return ssfl_close_common(a0);)
SSFL_ENTRY(4, return ssfl_stat_common(a0, kAT_FDCWD, a1, true);)
SSFL_ENTRY(5, return ssfl_fstat_common(a0, a1);)
SSFL_ENTRY(6, return ssfl_stat_common(a0, kAT_FDCWD, a1, false);)
SSFL_ENTRY(7, return ssfl_poll_common(a0, a1, a2);)
SSFL_ENTRY(8, return ssfl_lseek_common(a0, (int64_t)a1, a2);)
SSFL_ENTRY(9, return ssfl_mmap_common(a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(10, return ssfl_mprotect_common(a0, a1, a2);)
SSFL_ENTRY(11, return ssfl_munmap_common(a0, a1);)
SSFL_ENTRY(12, return ssfl_brk_common(a0);)
SSFL_ENTRY(13, return ssfl_rt_sigaction_common(a0, a1, a2, a3);)
SSFL_ENTRY(14, return ssfl_rt_sigprocmask_common(a0, a1, a2, a3);)
SSFL_ENTRY(15, return ssfl_rt_sigreturn_common(frame);)
SSFL_ENTRY(16, return ssfl_ioctl_common2(a0, a1, a2);)
SSFL_ENTRY(17, return ssfl_pread_common(a0, a1, a2, a3);)
SSFL_ENTRY(18, return ssfl_pwrite_common(a0, a1, a2, a3);)
SSFL_ENTRY(19, return ssfl_readv_common(a0, a1, a2);)
SSFL_ENTRY(20, return ssfl_writev_common(a0, a1, a2);)
SSFL_ENTRY(21, return ssfl_access_common(a0, kAT_FDCWD, a1);)
SSFL_ENTRY(22, return ssfl_pipe_sys_common(a0, 0, false);)
SSFL_ENTRY(23, return ssfl_select_common(a0, a1, a2, a3, a4, 0, false);)
SSFL_ENTRY(24, Schedule::Yield(); return 0;)
SSFL_ENTRY(25, return ssfl_mremap_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(26, return ssfl_ext_io_dispatch(26, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(27, return ssfl_mincore_common(a0, a1, a2);)
SSFL_ENTRY(28, return ssfl_ext_io_dispatch(28, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(29, return ssfl_shmget_common(a0, a1, a2);)
SSFL_ENTRY(30, return ssfl_shmat_common(a0, a1, a2);)
SSFL_ENTRY(31, return ssfl_shmctl_common(a0, a1, a2);)
SSFL_ENTRY(32, return ssfl_dup_common(a0, false, 3);)
SSFL_ENTRY(33, return ssfl_dup2_common(a0, a1);)
SSFL_ENTRY(34, return ssfl_pause_common();)
SSFL_ENTRY(35, return ssfl_nanosleep_common(a0, a1);)
SSFL_ENTRY(36, return ssfl_getitimer_common(a0, a1);)
SSFL_ENTRY(37, return ssfl_alarm_common(a0);)
SSFL_ENTRY(38, return ssfl_setitimer_common(a0, a1, a2);)
SSFL_ENTRY(39, return (uint64_t)(int64_t)ssfl_cur_pid();)
SSFL_ENTRY(40, return ssfl_sendfile_common(a0, a1, a2, a3);)
SSFL_ENTRY(41, return ssfl_socket_common(a0, a1, a2);)
SSFL_ENTRY(42, return ssfl_connect_common(a0, a1, a2);)
SSFL_ENTRY(43, return ssfl_accept_common(a0, a1, a2, 0, false);)
SSFL_ENTRY(44, return ssfl_sendto_common(a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(45, return ssfl_recvfrom_common(a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(46, return ssfl_sendmsg_common(a0, a1, a2);)
SSFL_ENTRY(47, return ssfl_recvmsg_common(a0, a1, a2);)
SSFL_ENTRY(48, return ssfl_shutdown_common(a0, a1);)
SSFL_ENTRY(49, return ssfl_bind_common(a0, a1, a2);)
SSFL_ENTRY(50, return ssfl_listen_common(a0, a1);)
SSFL_ENTRY(51, return ssfl_getsockname_common(a0, a1, a2);)
SSFL_ENTRY(52, return ssfl_getpeername_common(a0, a1, a2);)
SSFL_ENTRY(53, return ssfl_socketpair_common(a0, a1, a2, a3);)
SSFL_ENTRY(54, return ssfl_setsockopt_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(55, return ssfl_getsockopt_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(56, return ssfl_clone_common(a0, a1, a2, a3, a4, frame);)
SSFL_ENTRY(57, return ssfl_fork_common(frame);)
SSFL_ENTRY(58, return ssfl_fork_common(frame);)
SSFL_ENTRY(59, return ssfl_execve_common(a0, a1, a2);)
SSFL_ENTRY(60, return ssfl_exit_common(a0);)
SSFL_ENTRY(61, return ssfl_wait4_common(a0, a1, a2, a3);)
SSFL_ENTRY(62, return ssfl_kill_common(a0, a1);)
SSFL_ENTRY(63, return ssfl_uname_common(a0);)
SSFL_ENTRY(64, return ssfl_semget_common(a0, a1, a2);)
SSFL_ENTRY(65, return ssfl_semop_common(a0, a1, a2);)
SSFL_ENTRY(66, return ssfl_semctl_common(a0, a1, a2, a3);)
SSFL_ENTRY(67, return ssfl_shmdt_common(a0);)
SSFL_ENTRY(68, return ssfl_msgget_common(a0, a1);)
SSFL_ENTRY(69, return ssfl_msgsnd_common(a0, a1, a2, a3);)
SSFL_ENTRY(70, return ssfl_msgrcv_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(71, return ssfl_msgctl_common(a0, a1, a2);)
SSFL_ENTRY(72, return ssfl_fcntl_common(a0, a1, a2);)
SSFL_ENTRY(73, return ssfl_flock_common(a0, a1);)
SSFL_ENTRY(74, return ssfl_ext_io_dispatch(74, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(75, return ssfl_ext_io_dispatch(75, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(76, return ssfl_truncate_common(a0, kAT_FDCWD, (int64_t)a1);)
SSFL_ENTRY(77, return ssfl_ftruncate_common(a0, (int64_t)a1);)
SSFL_ENTRY(78, return ssfl_getdents_old_common(a0, a1, a2);)
SSFL_ENTRY(79, return ssfl_getcwd_common(a0, a1);)
SSFL_ENTRY(80, return ssfl_chdir_common(a0);)
SSFL_ENTRY(81, return ssfl_fchdir_common(a0);)
SSFL_ENTRY(82, return ssfl_rename_common(kAT_FDCWD, a0, kAT_FDCWD, a1, 0);)
SSFL_ENTRY(83, return ssfl_dir_mk_common(a0, a1);)
SSFL_ENTRY(84, return ssfl_unlink_common(a0, kAT_FDCWD, true);)
SSFL_ENTRY(85, return (uint64_t)(int64_t)ssfl_open_common(a0, kAT_FDCWD, kLinuxO_WRONLY | kLinuxO_CREAT | kLinuxO_TRUNC, a1);)
SSFL_ENTRY(86, return ssfl_link_common(a0, a1, kAT_FDCWD, false, 0);)
SSFL_ENTRY(87, return ssfl_unlink_common(a0, kAT_FDCWD, false);)
SSFL_ENTRY(88, return ssfl_link_common(0, a1, kAT_FDCWD, true, a0);)
SSFL_ENTRY(89, return ssfl_readlink_common(a0, kAT_FDCWD, a1, a2);)
SSFL_ENTRY(90, return ssfl_chmod_common(a0, kAT_FDCWD, a1, 0, false);)
SSFL_ENTRY(91, return ssfl_chmod_common(0, kAT_FDCWD, a1, a0, true);)
SSFL_ENTRY(92, return ssfl_chown_common(a0, kAT_FDCWD, a1, a2, 0, false);)
SSFL_ENTRY(93, return ssfl_chown_common(0, kAT_FDCWD, a1, a2, a0, true);)
SSFL_ENTRY(94, return ssfl_chown_common(a0, kAT_FDCWD, a1, a2, 0, false);)
SSFL_ENTRY(95, return ssfl_umask_common(a0);)
SSFL_ENTRY(96, return ssfl_gettimeofday_common(a0, a1);)
SSFL_ENTRY(97, return ssfl_getrlimit_common(a0, a1);)
SSFL_ENTRY(98, return ssfl_getrusage_common(a0, a1);)
SSFL_ENTRY(99, return ssfl_sysinfo_common(a0);)
SSFL_ENTRY(100, return ssfl_times_common(a0);)
SSFL_ENTRY(101, return ssfl_ext_proc_dispatch(101, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(102, return ssfl_getuid_common();)
SSFL_ENTRY(103, return ssfl_ext_ctrl_dispatch(103, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(104, return ssfl_getgid_common();)
SSFL_ENTRY(105, return ssfl_setuid_common(a0);)
SSFL_ENTRY(106, return ssfl_setgid_common(a0);)
SSFL_ENTRY(107, return ssfl_geteuid_common();)
SSFL_ENTRY(108, return ssfl_getegid_common();)
SSFL_ENTRY(109, return ssfl_setpgid_common(a0, a1);)
SSFL_ENTRY(110, { proc_t *p = Schedule::this_proc(); return (p && p->parent) ? p->parent->id : 0u; })
SSFL_ENTRY(111, return ssfl_getpgid_common(0);)
SSFL_ENTRY(112, return ssfl_setsid_common();)
SSFL_ENTRY(113, return ssfl_setreuid_common(a0, a1);)
SSFL_ENTRY(114, return ssfl_setregid_common(a0, a1);)
SSFL_ENTRY(115, return ssfl_getgroups_common2(a0, a1);)
SSFL_ENTRY(116, return ssfl_setgroups_common(a0, a1);)
SSFL_ENTRY(117, return ssfl_setresuid_common(a0, a1, a2);)
SSFL_ENTRY(118, return ssfl_getresuid_common(a0, a1, a2);)
SSFL_ENTRY(119, return ssfl_setresgid_common(a0, a1, a2);)
SSFL_ENTRY(120, return ssfl_getresgid_common(a0, a1, a2);)
SSFL_ENTRY(121, return ssfl_getpgid_common(a0);)
SSFL_ENTRY(122, return ssfl_setfsuid_common(a0);)
SSFL_ENTRY(123, return ssfl_setfsgid_common(a0);)
SSFL_ENTRY(124, return ssfl_getsid_common(a0);)
SSFL_ENTRY(125, return ssfl_capget_common(a0, a1);)
SSFL_ENTRY(126, return ssfl_capset_common(a0, a1);)
SSFL_ENTRY(127, return ssfl_rt_sigpending_common(a0, a1);)
SSFL_ENTRY(128, return ssfl_rt_sigtimedwait_common(a0, a1, a2, a3);)
SSFL_ENTRY(129, return ssfl_rt_sigqueueinfo_common(a0, a1, a2);)
SSFL_ENTRY(130, return ssfl_rt_sigsuspend_common(a0, a1);)
SSFL_ENTRY(131, return ssfl_sigaltstack_common2(a0, a1);)
SSFL_ENTRY(132, return ssfl_utime_common(a0, a1);)
SSFL_ENTRY(133, return ssfl_mknod_common(a0, kAT_FDCWD, a1, a2);)
SSFL_ENTRY(134, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(135, return ssfl_personality_common(a0);)
SSFL_ENTRY(136, return ssfl_ustat_common(a0, a1);)
SSFL_ENTRY(137, return ssfl_statfs_common(a0, a1, 0, false);)
SSFL_ENTRY(138, return ssfl_statfs_common(a0, a1, 0, true);)
SSFL_ENTRY(139, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(140, return ssfl_getpriority_common(a0, a1);)
SSFL_ENTRY(141, return ssfl_setpriority_common(a0, a1, a2);)
SSFL_ENTRY(142, return ssfl_sched_setparam_common(a0, a1);)
SSFL_ENTRY(143, return ssfl_sched_getparam_common(a0, a1);)
SSFL_ENTRY(144, return ssfl_sched_setscheduler_common(a0, a1, a2);)
SSFL_ENTRY(145, return ssfl_sched_getscheduler_common(a0);)
SSFL_ENTRY(146, return ssfl_sched_priority_max_common(a0);)
SSFL_ENTRY(147, return ssfl_sched_priority_min_common(a0);)
SSFL_ENTRY(148, return ssfl_sched_rr_interval_common(a0, a1);)
SSFL_ENTRY(149, return ssfl_ext_io_dispatch(149, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(150, return ssfl_ext_io_dispatch(150, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(151, return ssfl_ext_io_dispatch(151, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(152, return ssfl_ext_io_dispatch(152, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(153, return ssfl_ext_proc_dispatch(153, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(154, return ssfl_ext_ctrl_dispatch(154, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(155, return ssfl_ext_ctrl_dispatch(155, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(156, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(157, return ssfl_prctl_common2(a0, a1, a2, a3, a4);)
SSFL_ENTRY(158, return ssfl_arch_prctl_common(a0, a1);)
SSFL_ENTRY(159, return ssfl_adjtimex_common(a0);)
SSFL_ENTRY(160, return ssfl_setrlimit_common(a0, a1);)
SSFL_ENTRY(161, return ssfl_ext_ctrl_dispatch(161, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(162, return ssfl_ext_io_dispatch(162, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(163, return ssfl_ext_proc_dispatch(163, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(164, return ssfl_settimeofday_common(a0, a1);)
SSFL_ENTRY(165, return ssfl_ext_ctrl_dispatch(165, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(166, return ssfl_ext_ctrl_dispatch(166, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(167, return ssfl_ext_ctrl_dispatch(167, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(168, return ssfl_ext_ctrl_dispatch(168, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(169, return ssfl_ext_ctrl_dispatch(169, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(170, return ssfl_sethostname_common(a0, a1, false);)
SSFL_ENTRY(171, return ssfl_sethostname_common(a0, a1, true);)
SSFL_ENTRY(172, return ssfl_ext_ctrl_dispatch(172, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(173, return ssfl_ext_ctrl_dispatch(173, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(174, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(175, return ssfl_ext_ctrl_dispatch(175, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(176, return ssfl_ext_ctrl_dispatch(176, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(177, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(178, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(179, return ssfl_ext_ctrl_dispatch(179, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(180, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(181, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(182, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(183, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(184, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(185, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(186, return Schedule::this_thread() ? Schedule::this_thread()->id : 0u;)
SSFL_ENTRY(187, return ssfl_ext_io_dispatch(187, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(188, return ssfl_xattr_common(kAT_FDCWD, a0, a1, a2, a3, a4, 1, false);)
SSFL_ENTRY(189, return ssfl_xattr_common(kAT_FDCWD, a0, a1, a2, a3, a4, 1, false);)
SSFL_ENTRY(190, return ssfl_xattr_common(0, 0, a1, a2, a3, a4, 1, true);)
SSFL_ENTRY(191, return ssfl_xattr_common(kAT_FDCWD, a0, a1, a2, a3, 0, 2, false);)
SSFL_ENTRY(192, return ssfl_xattr_common(kAT_FDCWD, a0, a1, a2, a3, 0, 2, false);)
SSFL_ENTRY(193, return ssfl_xattr_common(0, 0, a1, a2, a3, 0, 2, true);)
SSFL_ENTRY(194, return ssfl_xattr_common(kAT_FDCWD, a0, 0, a1, a2, 0, 3, false);)
SSFL_ENTRY(195, return ssfl_xattr_common(kAT_FDCWD, a0, 0, a1, a2, 0, 3, false);)
SSFL_ENTRY(196, return ssfl_xattr_common(0, 0, 0, a1, a2, 0, 3, true);)
SSFL_ENTRY(197, return ssfl_xattr_common(kAT_FDCWD, a0, a1, 0, 0, 0, 4, false);)
SSFL_ENTRY(198, return ssfl_xattr_common(kAT_FDCWD, a0, a1, 0, 0, 0, 4, false);)
SSFL_ENTRY(199, return ssfl_xattr_common(0, 0, a1, 0, 0, 0, 4, true);)
SSFL_ENTRY(200, return ssfl_tkill_common(a0, a1);)
SSFL_ENTRY(201, return ssfl_time_common(a0);)
SSFL_ENTRY(202, return ssfl_futex_common(a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(203, return ssfl_sched_setaffinity_common(a0, a1, a2);)
SSFL_ENTRY(204, return ssfl_sched_getaffinity_common(a0, a1, a2);)
SSFL_ENTRY(205, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(206, return ssfl_ext_async_dispatch(206, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(207, return ssfl_ext_async_dispatch(207, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(208, return ssfl_ext_async_dispatch(208, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(209, return ssfl_ext_async_dispatch(209, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(210, return ssfl_ext_async_dispatch(210, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(211, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(212, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(213, return ssfl_epoll_create_common(a0, 0, false);)
SSFL_ENTRY(214, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(215, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(216, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(217, return ssfl_getdent_common(a0, a1, a2);)
SSFL_ENTRY(218, return entry_set_tid_address(a0);)
SSFL_ENTRY(219, return ssfl_ext_ctrl_dispatch(219, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(220, return ssfl_semtimedop_common(a0, a1, a2, a3);)
SSFL_ENTRY(221, return ssfl_fadvise_common(a0, a1, a2, a3);)
SSFL_ENTRY(222, return ssfl_timer_create_common(a0, a1, a2);)
SSFL_ENTRY(223, return ssfl_timer_settime_common(a0, a1, a2, a3);)
SSFL_ENTRY(224, return ssfl_timer_gettime_common(a0, a1);)
SSFL_ENTRY(225, return ssfl_timer_getoverrun_common(a0);)
SSFL_ENTRY(226, return ssfl_timer_delete_common(a0);)
SSFL_ENTRY(227, return ssfl_clock_settime_common(a0, a1);)
SSFL_ENTRY(228, return ssfl_clock_gettime_common(a0, a1);)
SSFL_ENTRY(229, return ssfl_clock_getres_common(a0, a1);)
SSFL_ENTRY(230, return ssfl_clock_nanosleep_common(a0, a1, a2, a3);)
SSFL_ENTRY(231, return ssfl_exit_common(a0);)
SSFL_ENTRY(232, return ssfl_epoll_wait_common(a0, a1, a2, a3, 0, 0, false, false);)
SSFL_ENTRY(233, return ssfl_epoll_ctl_common(a0, a1, a2, a3);)
SSFL_ENTRY(234, return ssfl_tgkill_common(a0, a1, a2);)
SSFL_ENTRY(235, return ssfl_utimes_common(a0, a1);)
SSFL_ENTRY(236, return ssfl_errc(-ENOSYS);)
SSFL_ENTRY(237, return ssfl_ext_async_dispatch(237, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(238, return ssfl_ext_async_dispatch(238, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(239, return ssfl_ext_async_dispatch(239, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(240, return ssfl_mq_open_common(a0, a1, a2, a3);)
SSFL_ENTRY(241, return ssfl_mq_unlink_common(a0);)
SSFL_ENTRY(242, return ssfl_mq_timedsend_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(243, return ssfl_mq_timedreceive_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(244, return ssfl_mq_notify_common(a0, a1);)
SSFL_ENTRY(245, return ssfl_mq_getsetattr_common(a0, a1, a2);)
SSFL_ENTRY(246, return ssfl_ext_ctrl_dispatch(246, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(247, return ssfl_waitid_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(248, return ssfl_add_key_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(249, return ssfl_request_key_common(a0, a1, a2, a3);)
SSFL_ENTRY(250, return ssfl_keyctl_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(251, return ssfl_ext_io_dispatch(251, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(252, return ssfl_ext_io_dispatch(252, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(253, return ssfl_inotify_init_common(0, false);)
SSFL_ENTRY(254, return ssfl_inotify_add_common(a0, a1, a2);)
SSFL_ENTRY(255, return ssfl_inotify_rm_common(a0, a1);)
SSFL_ENTRY(256, return ssfl_ext_async_dispatch(256, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(257, return (uint64_t)(int64_t)ssfl_open_common(a1, (int32_t)a0, a2, a3);)
SSFL_ENTRY(258, return ssfl_mkdir_common(a1, (int32_t)a0, a2);)
SSFL_ENTRY(259, return ssfl_mknod_common(a1, (int32_t)a0, a2, a3);)
SSFL_ENTRY(260, return ssfl_fchownat_common((int32_t)a0, a1, a2, a3, a4);)
SSFL_ENTRY(261, return ssfl_futimesat_common((int32_t)a0, a1, a2);)
SSFL_ENTRY(262, return ssfl_stat_common(a1, (int32_t)a0, a2, (((uint32_t)a3 & kAT_SYMLINK_NOFOLLOW) == 0));)
SSFL_ENTRY(263, return ssfl_unlink_common(a1, (int32_t)a0, ((uint32_t)a2 & 0x200u) != 0);)
SSFL_ENTRY(264, return ssfl_rename_common((uint64_t)(int64_t)(int32_t)a0, a1, (uint64_t)(int64_t)(int32_t)a2, a3, 0);)
SSFL_ENTRY(265, return ssfl_link_common(a1, a3, (int32_t)a2, false, 0);)
SSFL_ENTRY(266, return ssfl_link_common(0, a2, (int32_t)a1, true, a0);)
SSFL_ENTRY(267, return ssfl_readlink_common(a1, (int32_t)a0, a2, a3);)
SSFL_ENTRY(268, return ssfl_fchmodat_common((int32_t)a0, a1, a2, 0);)
SSFL_ENTRY(269, return ssfl_faccessat2_common((int32_t)a0, a1, a2, 0);)
SSFL_ENTRY(270, return ssfl_select_common(a0, a1, a2, a3, a4, a5, true);)
SSFL_ENTRY(271, return ssfl_ppoll_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(272, return ssfl_ext_proc_dispatch(272, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(273, return entry_set_robust_list(a0, a1);)
SSFL_ENTRY(274, return entry_get_robust_list(a0, a1, a2);)
SSFL_ENTRY(275, return ssfl_splice_common(a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(276, return ssfl_tee_common(a0, a1, a2, a3);)
SSFL_ENTRY(277, return ssfl_ext_io_dispatch(277, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(278, return ssfl_vmsplice_common(a0, a1, a2, a3);)
SSFL_ENTRY(279, return ssfl_ext_async_dispatch(279, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(280, return ssfl_utimens_common(a1, (int32_t)a0, a2);)
SSFL_ENTRY(281, return ssfl_epoll_wait_common(a0, a1, a2, a3, a4, a5, true, false);)
SSFL_ENTRY(282, return ssfl_signalfd_common(a0, a1, a2, a3, false);)
SSFL_ENTRY(283, return ssfl_timerfd_create_common(a0, a1);)
SSFL_ENTRY(284, return ssfl_eventfd_common(a0, 0, false);)
SSFL_ENTRY(285, return ssfl_ext_io_dispatch(285, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(286, return ssfl_timerfd_settime_common(a0, a1, a2, a3);)
SSFL_ENTRY(287, return ssfl_timerfd_gettime_common(a0, a1);)
SSFL_ENTRY(288, return ssfl_accept_common(a0, a1, a2, a3, true);)
SSFL_ENTRY(289, return ssfl_signalfd_common(a0, a1, a2, a3, true);)
SSFL_ENTRY(290, return ssfl_eventfd_common(a0, a1, true);)
SSFL_ENTRY(291, return ssfl_epoll_create_common(0, a0, true);)
SSFL_ENTRY(292, return ssfl_dup3_common(a0, a1, a2);)
SSFL_ENTRY(293, return ssfl_pipe_sys_common(a0, a1, true);)
SSFL_ENTRY(294, return ssfl_inotify_init_common(a0, true);)
SSFL_ENTRY(295, return entry_preadv_impl(a0, a1, a2, (int64_t)a3, 0, false);)
SSFL_ENTRY(296, return entry_pwritev_impl(a0, a1, a2, (int64_t)a3, 0, false);)
SSFL_ENTRY(297, return ssfl_rt_tgsigqueueinfo_common(a0, a1, a2, a3);)
SSFL_ENTRY(298, return ssfl_ext_sec_dispatch(298, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(299, return ssfl_recvmmsg_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(300, return ssfl_ext_sec_dispatch(300, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(301, return ssfl_ext_sec_dispatch(301, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(302, return ssfl_prlimit64_common(a0, a1, a2, a3);)
SSFL_ENTRY(303, return ssfl_ext_sec_dispatch(303, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(304, return ssfl_ext_sec_dispatch(304, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(305, return ssfl_clock_adjtime_common(a0, a1);)
SSFL_ENTRY(306, return ssfl_ext_io_dispatch(306, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(307, return ssfl_sendmmsg_common(a0, a1, a2, a3);)
SSFL_ENTRY(308, return ssfl_ext_proc_dispatch(308, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(309, { uint32_t cpu = 0; thread_t *t = Schedule::this_thread(); if (t) cpu = t->cpu_num; if (a0 && !ssfl_copy_to_user(a0, &cpu, sizeof(cpu))) return ssfl_errc(-EFAULT); if (a1) { uint32_t node = 0; if (!ssfl_copy_to_user(a1, &node, sizeof(node))) return ssfl_errc(-EFAULT); } return 0; })
SSFL_ENTRY(310, return ssfl_process_vm_common(a0, a1, a2, a3, a4, a5, false);)
SSFL_ENTRY(311, return ssfl_process_vm_common(a0, a1, a2, a3, a4, a5, true);)
SSFL_ENTRY(312, return ssfl_kcmp_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(313, return ssfl_ext_ctrl_dispatch(313, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(314, return ssfl_sched_attr_common(a0, a1, a2, true);)
SSFL_ENTRY(315, return ssfl_sched_attr_common(a0, a1, a2, false);)
SSFL_ENTRY(316, return ssfl_renameat2_common((int32_t)a0, a1, (int32_t)a2, a3, a4);)
SSFL_ENTRY(317, return ssfl_ext_sec_dispatch(317, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(318, return ssfl_getrandom_common(a0, a1, a2);)
SSFL_ENTRY(319, return ssfl_memfd_create_common(a0, a1);)
SSFL_ENTRY(320, return ssfl_ext_ctrl_dispatch(320, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(321, return ssfl_ext_sec_dispatch(321, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(322, return ssfl_execveat_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(323, return ssfl_ext_async_dispatch(323, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(324, return ssfl_membarrier_common(a0, a1, a2);)
SSFL_ENTRY(325, return ssfl_ext_io_dispatch(325, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(326, return ssfl_ext_io_dispatch(326, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(327, return entry_preadv_impl(a0, a1, a2, (int64_t)a3, a4, true);)
SSFL_ENTRY(328, return entry_pwritev_impl(a0, a1, a2, (int64_t)a3, a4, true);)
SSFL_ENTRY(329, return ssfl_ext_async_dispatch(329, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(330, return ssfl_ext_async_dispatch(330, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(331, return ssfl_ext_async_dispatch(331, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(332, return ssfl_statx_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(333, return ssfl_ext_async_dispatch(333, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(334, return ssfl_ext_async_dispatch(334, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(335, return ssfl_gui_client_entry(a0, a1, a2, a3, a4, a5, frame);)
SSFL_ENTRY(424, return ssfl_pidfd_send_signal_common(a0, a1, a2, a3);)
SSFL_ENTRY(425, return ssfl_ext_async_dispatch(425, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(426, return ssfl_ext_async_dispatch(426, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(427, return ssfl_ext_async_dispatch(427, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(428, return ssfl_ext_ctrl_dispatch(428, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(429, return ssfl_ext_ctrl_dispatch(429, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(430, return ssfl_fsopen_like(a0, a1, a2, a3, a4);)
SSFL_ENTRY(431, return ssfl_fsopen_like(a0, a1, a2, a3, a4);)
SSFL_ENTRY(432, return ssfl_fsopen_like(a0, a1, a2, a3, a4);)
SSFL_ENTRY(433, return ssfl_fsopen_like(a0, a1, a2, a3, a4);)
SSFL_ENTRY(434, return ssfl_pidfd_open_common(a0, a1);)
SSFL_ENTRY(435, return ssfl_clone3_common(a0, a1, frame);)
SSFL_ENTRY(436, return ssfl_close_range_common(a0, a1, a2);)
SSFL_ENTRY(437, return ssfl_openat2_common(a0, a1, a2, a3);)
SSFL_ENTRY(438, return ssfl_pidfd_getfd_common(a0, a1, a2);)
SSFL_ENTRY(439, return ssfl_faccessat2_common((int32_t)a0, a1, a2, a3);)
SSFL_ENTRY(440, return ssfl_process_madvise_common(a0, a1, a2, a3, a4);)
SSFL_ENTRY(441, return ssfl_epoll_wait_common(a0, a1, a2, a3, a4, a5, true, true);)
SSFL_ENTRY(442, return ssfl_ext_ctrl_dispatch(442, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(443, return ssfl_ext_ctrl_dispatch(443, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(444, return ssfl_ext_sec_dispatch(444, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(445, return ssfl_ext_sec_dispatch(445, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(446, return ssfl_ext_sec_dispatch(446, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(447, return ssfl_memfd_secret_common(a0);)
SSFL_ENTRY(448, return ssfl_ext_async_dispatch(448, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(449, return ssfl_ext_ipc_dispatch(449, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(450, return ssfl_ext_async_dispatch(450, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(451, return ssfl_cachestat_common(a0, a1, a2, a3);)
SSFL_ENTRY(452, return ssfl_fchmodat_common((int32_t)a0, a1, a2, a3);)
SSFL_ENTRY(453, return ssfl_map_shadow_stack_common(a0, a1, a2);)
SSFL_ENTRY(454, return entry_futex_wake(a0, a1, a2, a3);)
SSFL_ENTRY(455, return entry_futex_wait(a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(456, return entry_futex_requeue(a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(457, return ssfl_ext_ctrl_dispatch(457, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(458, return ssfl_ext_ctrl_dispatch(458, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(459, return ssfl_ext_sec_dispatch(459, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(460, return ssfl_ext_sec_dispatch(460, a0, a1, a2, a3, a4, a5);)
SSFL_ENTRY(461, return ssfl_ext_sec_dispatch(461, a0, a1, a2, a3, a4, a5);)

#undef SSFL_ENTRY

extern const uint32_t g_supported_count = 355u;