// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 描述符复制与文件元数据操作：dup/fcntl/readv/writev、statx/openat2、删除/重命名/链接/截断/权限/时间。 */
#include "ssfl_internal.h"

uint64_t ssfl_dup_common(uint64_t oldfd_raw, bool exact, int32_t target_fd)
{
    int32_t oldfd = (int32_t)oldfd_raw;
    if (oldfd < 3 || oldfd >= kMaxFd) return (uint64_t)(int64_t)-EBADF;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;

    if (exact) {
        if (target_fd < 3 || target_fd >= kMaxFd)
            return (uint64_t)(int64_t)-EBADF;
        if (target_fd == oldfd) return (uint64_t)oldfd;
    }

    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_fd_entry *oe = ssfl_fd_locked(p, oldfd);
    if (!oe) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EBADF;
    }
    if (exact && p->fds[target_fd].used) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EBUSY;
    }
    int32_t newfd;
    if (exact) {
        newfd = target_fd;
    } else {
        newfd = ssfl_fd_alloc_locked(p, target_fd);
        if (newfd < 0) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EMFILE;
        }
    }
    ssfl_fd_entry *ne = &p->fds[newfd];
    ssfl_memset(ne, 0, sizeof(*ne));
    ne->used = 1;
    ne->is_dir = oe->is_dir;
    ne->sky_fd = oe->is_dir ? -1 : oe->sky_fd;
    ne->flags = oe->flags;
    ne->path_len = oe->path_len;
    ne->dir_pos = oe->dir_pos;
    ne->pipe_id = oe->pipe_id;
    ne->pipe_end = oe->pipe_end;
    ne->obj_id = oe->obj_id;
    ne->mq_flags = oe->mq_flags;
    ne->kind = oe->kind;
    ne->vdir = oe->vdir;
    ssfl_memcpy(ne->path, oe->path, sizeof(ne->path));
    if (ne->kind == SSFL_VK_PIPE)
        ssfl_pipe_ref_locked(ne->pipe_id, ne->pipe_end, 1);
    else if (ne->kind == SSFL_VK_MEMFD || ne->kind == SSFL_VK_EVENTFD ||
             ne->kind == SSFL_VK_TIMERFD || ne->kind == SSFL_VK_EPOLL ||
             ne->kind == SSFL_VK_SIGNALFD || ne->kind == SSFL_VK_INOTIFY ||
             ne->kind == SSFL_VK_SOCKET || ne->kind == SSFL_VK_MQ)
        ssfl_extra_ref(ne->kind, ne->obj_id, 1);
    ssfl_unlock(fl);
    return (uint64_t)newfd;
}

uint64_t ssfl_dup2_common(uint64_t oldfd_raw, uint64_t newfd_raw)
{
    int32_t oldfd = (int32_t)oldfd_raw;
    int32_t newfd = (int32_t)newfd_raw;
    if (newfd < 3 || newfd >= kMaxFd) return (uint64_t)(int64_t)-EBADF;
    if (oldfd == newfd) {
        int32_t sky = -1;
        bool dir = false;
        int32_t rc = ssfl_fd_lookup(oldfd, &sky, &dir);
        return rc < 0 ? (uint64_t)(int64_t)-EBADF : (uint64_t)newfd;
    }
    /* 先验证 oldfd 再关 newfd，避免 oldfd 非法时误关目标。 */
    int32_t sky = -1;
    bool dir = false;
    int32_t rc = ssfl_fd_lookup(oldfd, &sky, &dir);
    if (rc < 0) return (uint64_t)(int64_t)-EBADF;
    ssfl_close_common((uint64_t)newfd);
    return ssfl_dup_common(oldfd_raw, true, newfd);
}

uint64_t ssfl_fcntl_common(uint64_t fd_raw, uint64_t cmd, uint64_t arg)
{
    int32_t lfd = (int32_t)fd_raw;
    switch ((uint32_t)cmd) {
    case 0u: /* F_DUPFD */
        if ((int32_t)arg >= kMaxFd) return (uint64_t)(int64_t)-EINVAL;
        return ssfl_dup_common(fd_raw, false, (int32_t)arg);
    case 1u: /* F_GETFD */ {
        if (lfd >= 0 && lfd < 3) return 0;
        int32_t pid = ssfl_cur_pid();
        if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        ssfl_fd_entry *e = ssfl_fd_locked(p, lfd);
        uint32_t fdflags = (e && e->fd_cloexec) ? 1u : 0u;
        bool ok = e != nullptr;
        ssfl_unlock(fl);
        return ok ? (uint64_t)fdflags : (uint64_t)(int64_t)-EBADF;
    }
    case 2u: /* F_SETFD */ {
        if (lfd >= 0 && lfd < 3) return 0;
        int32_t pid = ssfl_cur_pid();
        if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        ssfl_fd_entry *e = ssfl_fd_locked(p, lfd);
        if (e) e->fd_cloexec = (arg & 1u) ? 1u : 0u;
        ssfl_unlock(fl);
        return e ? 0 : (uint64_t)(int64_t)-EBADF;
    }
    case 3u: { /* F_GETFL */
        if (lfd >= 0 && lfd < 3) return 1u;
        int32_t pid = ssfl_cur_pid();
        if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        ssfl_fd_entry *e = ssfl_fd_locked(p, lfd);
        uint32_t flags = e ? e->flags : 0u;
        ssfl_unlock(fl);
        return e ? (uint64_t)flags : (uint64_t)(int64_t)-EBADF;
    }
    case 4u: { /* F_SETFL */
        if (lfd < 3 || lfd >= kMaxFd) return (uint64_t)(int64_t)-EBADF;
        int32_t pid = ssfl_cur_pid();
        if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        ssfl_fd_entry *e = ssfl_fd_locked(p, lfd);
        if (!e) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EBADF;
        }
        e->flags = (e->flags & ~kLinuxO_NONBLOCK) |
                   ((uint32_t)arg & kLinuxO_NONBLOCK);
        ssfl_unlock(fl);
        return 0;
    }
    case 1030u: /* F_DUPFD_CLOEXEC */
        if ((int32_t)arg >= kMaxFd) return (uint64_t)(int64_t)-EINVAL;
        return ssfl_dup_common(fd_raw, false, (int32_t)arg);
    case 5u: /* F_GETLK */
    case 6u: /* F_SETLK */
    case 7u: /* F_SETLKW */
        return 0;
    default:
        return (uint64_t)(int64_t)-EINVAL;
    }
}

uint64_t ssfl_readv_common(uint64_t fd_raw, uint64_t iov_ptr,
                                  uint64_t iovcnt)
{
    if (iovcnt > 1024u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; i++) {
        ssfl_iovec iov;
        if (!ssfl_copy_from_user(&iov, iov_ptr + i * sizeof(iov), sizeof(iov)))
            return total > 0 ? total : (uint64_t)(int64_t)-EFAULT;
        if (iov.iov_len == 0) continue;
        uint64_t r = ssfl_read_common(fd_raw, iov.iov_base, iov.iov_len);
        if ((int64_t)r < 0) return total > 0 ? total : r;
        total += r;
        if (r < iov.iov_len) break;
    }
    return total;
}

uint64_t ssfl_writev_common(uint64_t fd_raw, uint64_t iov_ptr,
                                   uint64_t iovcnt)
{
    if (iovcnt > 1024u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; i++) {
        ssfl_iovec iov;
        if (!ssfl_copy_from_user(&iov, iov_ptr + i * sizeof(iov), sizeof(iov)))
            return total > 0 ? total : (uint64_t)(int64_t)-EFAULT;
        if (iov.iov_len == 0) continue;
        uint64_t r = ssfl_write_common(fd_raw, iov.iov_base, iov.iov_len);
        if ((int64_t)r < 0) return total > 0 ? total : r;
        total += r;
        if (r < iov.iov_len) break;
    }
    return total;
}
int32_t ssfl_real_path_of(uint64_t upath, int32_t dirfd, char *out,
                                 uint32_t cap)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return rc;
    if (pi.kind != SSFL_VK_REAL) return -ENOENT;
    ssfl_strcpy_cap(out, cap, pi.rpath);
    return 0;
}

int32_t ssfl_real_path_of_meta(const ssfl_fd_meta *m, char *out,
                                      uint32_t cap)
{
    if (!m || m->kind != SSFL_VK_REAL || m->sky_fd < 0) return -EBADF;
    return ssfl_vpath_to_rpath(m->vpath, out, cap);
}

uint64_t ssfl_statx_common(uint64_t dirfd_raw, uint64_t upath_raw,
                                  uint64_t flags, uint64_t mask, uint64_t ubuf)
{
    (void)mask;
    if (ubuf == 0) return (uint64_t)(int64_t)-EFAULT;
    ssfl_stat st;
    ssfl_memset(&st, 0, sizeof(st));
    char path[kPathMax];
    path[0] = '\0';
    int32_t rc;
    uint32_t uflags = (uint32_t)flags;
    bool empty_path = false;
    if (upath_raw != 0) {
        rc = ssfl_user_cstr(path, sizeof(path), upath_raw);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        empty_path = (path[0] == '\0');
    } else {
        empty_path = true;
    }
    if (empty_path) {
        if (!(uflags & 0x1000u)) return (uint64_t)(int64_t)-ENOENT; /* AT_EMPTY_PATH */
        int32_t dfd = (int32_t)dirfd_raw;
        if (dfd < 3) return (uint64_t)(int64_t)-EBADF;
        ssfl_fd_meta m;
        rc = ssfl_fd_snapshot(dfd, &m);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        rc = ssfl_stat_from_meta(&m, &st);
        if (rc < 0) return (uint64_t)(int64_t)rc;
    } else {
        bool follow = (uflags & 0x100u) == 0; /* AT_SYMLINK_NOFOLLOW */
        rc = ssfl_stat_path_internal(upath_raw, (int32_t)dirfd_raw, follow, &st);
        if (rc < 0) return (uint64_t)(int64_t)rc;
    }
    ssfl_statx sx;
    ssfl_memset(&sx, 0, sizeof(sx));
    sx.stx_mask = 0x7ffu;
    sx.stx_blksize = (uint32_t)st.st_blksize;
    sx.stx_nlink = (uint32_t)st.st_nlink;
    sx.stx_uid = st.st_uid;
    sx.stx_gid = st.st_gid;
    sx.stx_mode = (uint16_t)st.st_mode;
    sx.stx_ino = st.st_ino;
    sx.stx_size = (uint64_t)st.st_size;
    sx.stx_blocks = st.st_blocks;
    sx.stx_atime.tv_sec = st.st_atime;
    sx.stx_mtime.tv_sec = st.st_mtime;
    sx.stx_ctime.tv_sec = st.st_ctime;
    sx.stx_btime.tv_sec = st.st_ctime;
    sx.stx_rdev_major = (uint32_t)((st.st_rdev >> 8) & 0xffu);
    sx.stx_rdev_minor = (uint32_t)(st.st_rdev & 0xffu);
    if (!ssfl_copy_to_user(ubuf, &sx, sizeof(sx)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_openat2_common(uint64_t dirfd_raw, uint64_t upath_raw,
                                    uint64_t how_ptr, uint64_t how_size)
{
    if (how_size < 24u) return (uint64_t)(int64_t)-EINVAL;
    if (how_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    uint64_t how[3];
    if (!ssfl_copy_from_user(how, how_ptr, sizeof(how)))
        return (uint64_t)(int64_t)-EFAULT;
    if (how_size > 24u) {
        uint8_t extra[8];
        for (uint64_t off = 24u; off < how_size; off += sizeof(extra)) {
            uint64_t chunk = how_size - off;
            if (chunk > sizeof(extra)) chunk = sizeof(extra);
            if (!ssfl_copy_from_user(extra, how_ptr + off, chunk))
                return (uint64_t)(int64_t)-EFAULT;
            for (uint64_t i = 0; i < chunk; i++) {
                if (extra[i] != 0) return (uint64_t)(int64_t)-EINVAL;
            }
        }
    }
    if (how[2] != 0) return (uint64_t)(int64_t)-EINVAL;
    return (uint64_t)(int64_t)ssfl_open_common(upath_raw, (int32_t)dirfd_raw,
                                               how[0], how[1]);
}

/* 删除/重命名要求对父目录有 W|X；这里只校验父目录，sticky 位留待后续。 */
static int32_t ssfl_check_parent_wx(const char *rpath)
{
    char par[kPathMax];
    ssfl_parent_rpath(rpath, par, sizeof(par));
    ssfl_stat stp;
    if (ssfl_fs_stat_rpath(par, true, &stp) != 0) return 0;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(ssfl_cur_pid(), true);
    ssfl_cred_sync_from_kernel(p);
    int32_t rc = ssfl_perm_check(p, stp.st_mode, stp.st_uid, stp.st_gid,
                                 kSsflAccessWOk | kSsflAccessXOk);
    ssfl_unlock(fl);
    return rc;
}

uint64_t ssfl_unlink_common(uint64_t upath, int32_t dirfd, bool is_dir)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (pi.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-ENOENT;
    if (ssfl_check_parent_wx(pi.rpath) != 0)
        return (uint64_t)(int64_t)-EACCES;
    char *rp = pi.rpath;
    uint32_t fst = ssfl_fs_fstype(rp);
    if (fst == KMOD_VFS_FST_FATFS)
        rc = is_dir ? fatfs_rmdir(rp) : fatfs_unlink(rp);
    else
        rc = is_dir ? ext4_rmdir(rp) : ext4_unlink(rp);
    rc = ssfl_norm_rc(rc);
    if (rc == 0) {
        const char *bname = pi.vpath;
        for (const char *q = pi.vpath; *q; q++) if (*q == '/') bname = q + 1;
        ssfl_inotify_emit(pi.vpath, 0x200u, bname);      /* IN_DELETE */
        ssfl_inotify_emit(pi.vpath, 0x400u, nullptr);    /* IN_DELETE_SELF */
    }
    return (uint64_t)(int64_t)rc;
}

uint64_t ssfl_rename_common(uint64_t olddir_raw, uint64_t oldpath,
                                   uint64_t newdir_raw, uint64_t newpath,
                                   uint64_t flags)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    ssfl_path_info opi, npi;
    int32_t rc = ssfl_resolve_info(oldpath, (int32_t)olddir_raw, &opi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_resolve_info(newpath, (int32_t)newdir_raw, &npi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (opi.kind != SSFL_VK_REAL || npi.kind != SSFL_VK_REAL)
        return (uint64_t)(int64_t)-ENOENT;
    if (ssfl_check_parent_wx(opi.rpath) != 0 ||
        ssfl_check_parent_wx(npi.rpath) != 0)
        return (uint64_t)(int64_t)-EACCES;
    uint32_t fst = ssfl_fs_fstype(opi.rpath);
    if (fst != ssfl_fs_fstype(npi.rpath)) return (uint64_t)(int64_t)-EXDEV;
    if (fst == KMOD_VFS_FST_FATFS) rc = fatfs_rename(opi.rpath, npi.rpath);
    else rc = ext4_rename(opi.rpath, npi.rpath);
    rc = ssfl_norm_rc(rc);
    if (rc == 0) {
        const char *ob = opi.vpath;
        for (const char *q = opi.vpath; *q; q++) if (*q == '/') ob = q + 1;
        const char *nb = npi.vpath;
        for (const char *q = npi.vpath; *q; q++) if (*q == '/') nb = q + 1;
        ssfl_inotify_emit(opi.vpath, 0x40u, ob); /* IN_MOVED_FROM */
        ssfl_inotify_emit(npi.vpath, 0x80u, nb); /* IN_MOVED_TO */
    }
    return (uint64_t)(int64_t)rc;
}

uint64_t ssfl_link_common(uint64_t oldpath, uint64_t newpath,
                                 int32_t newdir, bool symlink, uint64_t target)
{
    char np[kPathMax];
    int32_t rc = ssfl_real_path_of(newpath, newdir, np, sizeof(np));
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (ssfl_fs_fstype(np) == KMOD_VFS_FST_FATFS)
        return (uint64_t)(int64_t)-ENOSYS;
    if (symlink) {
        char tgt[kPathMax];
        rc = ssfl_user_cstr(tgt, sizeof(tgt), target);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        rc = ext4_symlink(tgt, np);
    } else {
        char op[kPathMax];
        rc = ssfl_real_path_of(oldpath, kAT_FDCWD, op, sizeof(op));
        if (rc < 0) return (uint64_t)(int64_t)rc;
        rc = ext4_link(op, np);
    }
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

uint64_t ssfl_truncate_common(uint64_t upath, int32_t dirfd, int64_t len)
{
    if (len < 0) return (uint64_t)(int64_t)-EINVAL;
    char rp[kPathMax];
    int32_t rc = ssfl_real_path_of(upath, dirfd, rp, sizeof(rp));
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (ssfl_fs_fstype(rp) == KMOD_VFS_FST_FATFS) {
        if ((uint64_t)len > 0xffffffffull) return (uint64_t)(int64_t)-EFBIG;
        rc = fatfs_truncate(rp, (uint32_t)len);
    } else {
        rc = ext4_truncate(rp, (uint64_t)len);
    }
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

uint64_t ssfl_ftruncate_common(uint64_t fd_raw, int64_t len)
{
    if (len < 0) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd_raw, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EISDIR;
    {
        bool handled = false;
        uint64_t erc = 0;
        if (ssfl_extra_truncate(&m, len, &handled, &erc) && handled) return erc;
    }
    char rp[kPathMax];
    rc = ssfl_real_path_of_meta(&m, rp, sizeof(rp));
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (ssfl_fs_fstype(rp) == KMOD_VFS_FST_FATFS) {
        if ((uint64_t)len > 0xffffffffull) return (uint64_t)(int64_t)-EFBIG;
        rc = fatfs_truncate(rp, (uint32_t)len);
    } else {
        rc = ext4_truncate(rp, (uint64_t)len);
    }
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

uint64_t ssfl_chmod_common(uint64_t upath, int32_t dirfd, uint64_t mode,
                                  uint64_t fd_raw, bool by_fd)
{
    char rp[kPathMax];
    int32_t rc;
    if (by_fd) {
        ssfl_fd_meta m;
        rc = ssfl_fd_snapshot((int32_t)fd_raw, &m);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        rc = ssfl_real_path_of_meta(&m, rp, sizeof(rp));
    } else {
        rc = ssfl_real_path_of(upath, dirfd, rp, sizeof(rp));
    }
    if (rc < 0) return (uint64_t)(int64_t)rc;
    ssfl_stat st;
    if (ssfl_fs_stat_rpath(rp, true, &st) == 0) {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(ssfl_cur_pid(), true);
        ssfl_cred_sync_from_kernel(p);
        bool ok = ssfl_perm_chmod_allowed(p, st.st_uid);
        ssfl_unlock(fl);
        if (!ok) return (uint64_t)(int64_t)-EPERM;
    }
    if (ssfl_fs_fstype(rp) == KMOD_VFS_FST_FATFS) return 0;
    rc = ext4_chmod(rp, (uint32_t)mode & 07777u);
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

uint64_t ssfl_chown_common(uint64_t upath, int32_t dirfd, uint64_t uid,
                                  uint64_t gid, uint64_t fd_raw, bool by_fd)
{
    char rp[kPathMax];
    int32_t rc;
    if (by_fd) {
        ssfl_fd_meta m;
        rc = ssfl_fd_snapshot((int32_t)fd_raw, &m);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        rc = ssfl_real_path_of_meta(&m, rp, sizeof(rp));
    } else {
        rc = ssfl_real_path_of(upath, dirfd, rp, sizeof(rp));
    }
    if (rc < 0) return (uint64_t)(int64_t)rc;
    {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(ssfl_cur_pid(), true);
        ssfl_cred_sync_from_kernel(p);
        bool ok = ssfl_perm_chown_allowed(p);
        ssfl_unlock(fl);
        if (!ok) return (uint64_t)(int64_t)-EPERM;
    }
    if (ssfl_fs_fstype(rp) == KMOD_VFS_FST_FATFS) return 0;
    /* -1(0xFFFFFFFF) 表示该项不变；属主/属组实际变化后清除 suid/sgid。 */
    ssfl_stat st;
    uint32_t new_uid = (uint32_t)uid;
    uint32_t new_gid = (uint32_t)gid;
    bool changed = false;
    if (ssfl_fs_stat_rpath(rp, true, &st) == 0) {
        if (new_uid == kSsflCredInvalidId) new_uid = st.st_uid;
        if (new_gid == kSsflCredInvalidId) new_gid = st.st_gid;
        changed = (new_uid != st.st_uid || new_gid != st.st_gid);
    }
    rc = ext4_chown(rp, new_uid, new_gid);
    if (rc == 0 && changed)
        ext4_chmod(rp, st.st_mode & ~04111u);
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

uint64_t ssfl_utime_apply_common(uint64_t upath, int32_t dirfd,
                                  uint64_t atime, uint64_t mtime)
{
    char rp[kPathMax];
    int32_t rc = ssfl_real_path_of(upath, dirfd, rp, sizeof(rp));
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (ssfl_fs_fstype(rp) == KMOD_VFS_FST_FATFS)
        rc = fatfs_utime(rp, atime, mtime);
    else
        rc = ext4_utimens(rp, atime, mtime);
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

uint64_t ssfl_utimens_common(uint64_t upath, int32_t dirfd,
                                    uint64_t times_ptr)
{
    uint64_t atime = ssfl_now_ms() / 1000u;
    uint64_t mtime = atime;
    if (times_ptr) {
        int64_t ts[4];
        if (!ssfl_copy_from_user(ts, times_ptr, sizeof(ts)))
            return (uint64_t)(int64_t)-EFAULT;
        if (ts[0] >= 0) atime = (uint64_t)(ts[0] / 1000000000ll);
        if (ts[2] >= 0) mtime = (uint64_t)(ts[2] / 1000000000ll);
    }
    return ssfl_utime_apply_common(upath, dirfd, atime, mtime);
}

/* utime(132)：struct utimbuf { time_t actime; time_t modtime; } */
uint64_t ssfl_utime_common(uint64_t upath, uint64_t ubuf)
{
    if (!ubuf) return ssfl_utime_apply_common(upath, kAT_FDCWD,
                                               ssfl_now_ms() / 1000u,
                                               ssfl_now_ms() / 1000u);
    int64_t tb[2];
    if (!ssfl_copy_from_user(tb, ubuf, sizeof(tb)))
        return (uint64_t)(int64_t)-EFAULT;
    return ssfl_utime_apply_common(upath, kAT_FDCWD,
                                   tb[0] < 0 ? 0u : (uint64_t)tb[0],
                                   tb[1] < 0 ? 0u : (uint64_t)tb[1]);
}

/* utimes(235)：struct timeval times[2]，每项 {tv_sec, tv_usec}。 */
uint64_t ssfl_utimes_common(uint64_t upath, uint64_t utv)
{
    if (!utv) return ssfl_utime_apply_common(upath, kAT_FDCWD,
                                              ssfl_now_ms() / 1000u,
                                              ssfl_now_ms() / 1000u);
    struct ssfl_timeval tv[2];
    if (!ssfl_copy_from_user(tv, utv, sizeof(tv)))
        return (uint64_t)(int64_t)-EFAULT;
    return ssfl_utime_apply_common(upath, kAT_FDCWD,
                                   tv[0].tv_sec < 0 ? 0u : (uint64_t)tv[0].tv_sec,
                                   tv[1].tv_sec < 0 ? 0u : (uint64_t)tv[1].tv_sec);
}

uint64_t ssfl_pipe_sys_common(uint64_t a0, uint64_t flags, bool pipe2)
{
    return ssfl_pipe_common(a0, pipe2 ? flags : 0);
}

