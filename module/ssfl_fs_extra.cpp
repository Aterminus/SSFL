// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 文件系统扩展：旧式 getdents、statfs、mknodat、扩展属性、renameat2、
 * fallocate/copy_file_range/sendfile/splice/tee/vmsplice，以及 memfd。 */
#include "ssfl_internal.h"
#include <mem/pmm.h>

namespace {

constexpr uint32_t kS_IFIFO = 0010000u;
constexpr uint32_t kS_IFBLK = 0060000u;
constexpr uint32_t kS_IFSOCK = 0140000u;
constexpr uint32_t kRenameNoReplace = 1u;
constexpr uint32_t kRenameExchange = 2u;
constexpr uint32_t kRenameWhiteout = 4u;
constexpr uint32_t kAT_EMPTY_PATH = 0x1000u;
constexpr uint32_t kAT_EACCESS = 0x200u;
constexpr uint32_t kFallKeepSize = 1u;
constexpr uint32_t kFallPunchHole = 2u;
constexpr uint32_t kFallZeroRange = 0x10u;
constexpr uint32_t kFallUnshare = 0x4000u;
constexpr uint32_t kSpliceNonblock = 2u;

constexpr int32_t kMaxXattr = 64;
constexpr int32_t kMaxXattrName = 64;
constexpr int32_t kMaxXattrValue = 256;
constexpr int32_t kMaxMemfd = 16;
constexpr uint32_t kMemfdMaxSize = 1024u * 1024u;
constexpr uint32_t kMemfdMaxPages = kMemfdMaxSize / 4096u;
constexpr uint32_t kMFDCloexec = 1u;
constexpr uint32_t kMFDAllowSealing = 2u;
constexpr uint32_t kMFDHugeTLB = 4u;
constexpr uint32_t kMFDNoSealOnExec = 8u;
constexpr size_t kDirStoreSize =
    sizeof(ext4_dir) > sizeof(SkyFatDir) ? sizeof(ext4_dir) : sizeof(SkyFatDir);

struct ssfl_xattr_entry {
    int32_t used;
    char path[kPathMax];
    char name[kMaxXattrName];
    uint32_t size;
    uint8_t value[kMaxXattrValue];
};

/* memfd 以 PPM 物理页为后备：同一 memfd 的多次/跨进程 mmap 映射同一批
 * 物理帧，写入对所有映射实时可见。phys[p]==0 表示该页尚未分配。
 * 物理帧引用计数挂在内核共享物理页树（RefSharedPhys/UnrefSharedPhys）：
 *   - 首次 mmap 注册（count=2：对象主人 1 + 映射 1）；后续 mmap 递增；
 *   - 对象销毁释放主人份额；映射在 munmap/进程退出 CleanPM 时递减，归零释放。
 */
struct ssfl_memfd_obj {
    int32_t used;
    int32_t refs;
    uint32_t flags;
    uint64_t pos;
    uint32_t size;
    uint32_t pages;
    uint64_t phys[kMemfdMaxPages];
    char name[64];
};

ssfl_xattr_entry g_xattrs[kMaxXattr];
ssfl_memfd_obj g_memfds[kMaxMemfd];

static inline uint8_t *memfd_kern(const ssfl_memfd_obj *o, uint32_t off);
static bool memfd_ensure_page_locked(ssfl_memfd_obj *o, uint32_t pg);
static bool memfd_ensure_bytes_locked(ssfl_memfd_obj *o, uint32_t need);

/* ---- 内核缓冲区的跨 fd 读写，不经过用户地址拷贝 ---- */
bool is_ext_kind(uint8_t k)
{
    return k == SSFL_VK_MEMFD || k == SSFL_VK_EVENTFD || k == SSFL_VK_TIMERFD ||
           k == SSFL_VK_EPOLL || k == SSFL_VK_SIGNALFD || k == SSFL_VK_INOTIFY ||
           k == SSFL_VK_SOCKET || k == SSFL_VK_MQ;
}

int64_t pipe_kread(const ssfl_fd_meta *m, uint8_t *buf, uint64_t want,
                   bool nonblock)
{
    if (m->pipe_end != 0) return -EBADF;
    if (want == 0) return 0;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_pipe *pp = (m->pipe_id >= 0 && m->pipe_id < kMaxPipes)
                        ? &g_pipes[m->pipe_id] : nullptr;
        if (!pp || !pp->used) { ssfl_unlock(fl); return -EBADF; }
        if (pp->count > 0) {
            uint64_t n = want < pp->count ? want : pp->count;
            for (uint64_t i = 0; i < n; i++) {
                buf[i] = pp->data[pp->head];
                pp->head = (pp->head + 1u) % kPipeBufSize;
                pp->count--;
            }
            ssfl_unlock(fl);
            return (int64_t)n;
        }
        bool eof = pp->writers <= 0;
        ssfl_unlock(fl);
        if (eof) return 0;
        if (nonblock) return -EAGAIN;
        Schedule::Yield();
    }
}

int64_t pipe_kwrite(const ssfl_fd_meta *m, const uint8_t *buf, uint64_t len,
                    bool nonblock)
{
    if (m->pipe_end != 1) return -EBADF;
    if (len == 0) return 0;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_pipe *pp = (m->pipe_id >= 0 && m->pipe_id < kMaxPipes)
                        ? &g_pipes[m->pipe_id] : nullptr;
        if (!pp || !pp->used || pp->readers <= 0) {
            ssfl_unlock(fl);
            return -EPIPE;
        }
        uint64_t space = kPipeBufSize - pp->count;
        if (space > 0) {
            uint64_t n = len < space ? len : space;
            for (uint64_t i = 0; i < n; i++) {
                pp->data[pp->tail] = buf[i];
                pp->tail = (pp->tail + 1u) % kPipeBufSize;
                pp->count++;
            }
            ssfl_unlock(fl);
            return (int64_t)n;
        }
        ssfl_unlock(fl);
        if (nonblock) return -EAGAIN;
        Schedule::Yield();
    }
}

int64_t k_read_fd(const ssfl_fd_meta *m, uint8_t *buf, uint64_t n,
                  bool use_off, uint64_t off)
{
    if (n == 0) return 0;
    if (m->is_dir) return -EISDIR;
    if (m->kind == SSFL_VK_REAL) {
        if (m->sky_fd < 0) return -EBADF;
        uint64_t restore_pos = 0;
        int32_t rc = 0;
        if (use_off) {
            rc = ssfl_vfs->seek(m->sky_fd, 0, KMOD_VFS_SEEK_CUR, &restore_pos);
            if (rc < 0) return rc;
            uint64_t tmp = 0;
            rc = ssfl_vfs->seek(m->sky_fd, off, KMOD_VFS_SEEK_SET, &tmp);
            if (rc < 0) return rc;
        }
        uint64_t done = 0;
        while (done < n) {
            uint64_t want = n - done;
            uint64_t got = 0;
            rc = ssfl_vfs->read(m->sky_fd, buf + done, want, &got);
            if (rc < 0) {
                if (use_off) {
                    uint64_t tmp = 0;
                    (void)ssfl_vfs->seek(m->sky_fd, restore_pos, KMOD_VFS_SEEK_SET, &tmp);
                }
                return done > 0 ? (int64_t)done : (int64_t)rc;
            }
            if (rc > 0) {
                if (use_off) {
                    uint64_t tmp = 0;
                    (void)ssfl_vfs->seek(m->sky_fd, restore_pos, KMOD_VFS_SEEK_SET, &tmp);
                }
                return done > 0 ? (int64_t)done : (int64_t)(-rc);
            }
            if (got == 0) break;
            done += got;
            if (got < want) break;
        }
        if (use_off) {
            uint64_t tmp = 0;
            (void)ssfl_vfs->seek(m->sky_fd, restore_pos, KMOD_VFS_SEEK_SET, &tmp);
        }
        return (int64_t)done;
    }
    if (m->kind == SSFL_VK_MEMFD) {
        if (m->obj_id < 0 || m->obj_id >= kMaxMemfd) return -EBADF;
        uint64_t fl = ssfl_lock();
        ssfl_memfd_obj *o = &g_memfds[m->obj_id];
        if (!o->used) { ssfl_unlock(fl); return -EBADF; }
        uint64_t pos = use_off ? off : o->pos;
        if (pos >= o->size) {
            if (!use_off) o->pos = o->size;
            ssfl_unlock(fl);
            return 0;
        }
        uint64_t take = o->size - pos;
        if (take > n) take = n;
        if (!memfd_ensure_page_locked(o, (uint32_t)(pos >> 12))) {
            ssfl_unlock(fl); return -ENOMEM;
        }
        ssfl_memcpy(buf, memfd_kern(o, (uint32_t)pos), take);
        if (!use_off) o->pos = pos + take;
        ssfl_unlock(fl);
        return (int64_t)take;
    }
    if (m->kind == SSFL_VK_DEV_NULL) return 0;
    if (m->kind == SSFL_VK_DEV_ZERO || m->kind == SSFL_VK_DEV_FULL) {
        ssfl_memset(buf, 0, n);
        return (int64_t)n;
    }
    if (m->kind == SSFL_VK_DEV_URANDOM) {
        KmodSeatRandomFill(buf, n);
        return (int64_t)n;
    }
    return -EINVAL;
}

int64_t k_write_fd(const ssfl_fd_meta *m, const uint8_t *buf, uint64_t n,
                   bool use_off, uint64_t off)
{
    if (n == 0) return 0;
    if (m->is_dir) return -EBADF;
    if (m->kind == SSFL_VK_REAL) {
        if (m->sky_fd < 0) return -EBADF;
        uint64_t restore_pos = 0;
        int32_t rc = 0;
        if (use_off) {
            rc = ssfl_vfs->seek(m->sky_fd, 0, KMOD_VFS_SEEK_CUR, &restore_pos);
            if (rc < 0) return rc;
            uint64_t tmp = 0;
            rc = ssfl_vfs->seek(m->sky_fd, off, KMOD_VFS_SEEK_SET, &tmp);
            if (rc < 0) return rc;
        }
        uint64_t done = 0;
        while (done < n) {
            uint64_t want = n - done;
            uint64_t wrote = 0;
            rc = ssfl_vfs->write(m->sky_fd, buf + done, want, &wrote);
            if (rc < 0) {
                if (use_off) {
                    uint64_t tmp = 0;
                    (void)ssfl_vfs->seek(m->sky_fd, restore_pos, KMOD_VFS_SEEK_SET, &tmp);
                }
                return done > 0 ? (int64_t)done : (int64_t)rc;
            }
            if (rc > 0) {
                if (use_off) {
                    uint64_t tmp = 0;
                    (void)ssfl_vfs->seek(m->sky_fd, restore_pos, KMOD_VFS_SEEK_SET, &tmp);
                }
                return done > 0 ? (int64_t)done : (int64_t)(-rc);
            }
            done += wrote;
            if (wrote < want) break;
        }
        if (use_off) {
            uint64_t tmp = 0;
            (void)ssfl_vfs->seek(m->sky_fd, restore_pos, KMOD_VFS_SEEK_SET, &tmp);
        }
        return (int64_t)done;
    }
    if (m->kind == SSFL_VK_MEMFD) {
        if (m->obj_id < 0 || m->obj_id >= kMaxMemfd) return -EBADF;
        uint64_t fl = ssfl_lock();
        ssfl_memfd_obj *o = &g_memfds[m->obj_id];
        if (!o->used) { ssfl_unlock(fl); return -EBADF; }
        uint64_t pos = use_off ? off : o->pos;
        if (pos + n < pos || pos + n > kMemfdMaxSize) {
            ssfl_unlock(fl);
            return -EFBIG;
        }
        if (!memfd_ensure_bytes_locked(o, (uint32_t)(pos + n))) {
            ssfl_unlock(fl);
            return -ENOMEM;
        }
        ssfl_memcpy(memfd_kern(o, (uint32_t)pos), buf, n);
        if (pos + n > o->size) o->size = (uint32_t)(pos + n);
        if (!use_off) o->pos = pos + n;
        ssfl_unlock(fl);
        return (int64_t)n;
    }
    if (m->kind == SSFL_VK_DEV_NULL || m->kind == SSFL_VK_DEV_ZERO ||
        m->kind == SSFL_VK_DEV_URANDOM)
        return (int64_t)n;
    if (m->kind == SSFL_VK_DEV_FULL) return -ENOSPC;
    if (m->kind == SSFL_VK_PIPE)
        return pipe_kwrite(m, buf, n, (m->flags & kLinuxO_NONBLOCK) != 0);
    return -EINVAL;
}

int32_t read_user_u64(uint64_t uptr, uint64_t *out)
{
    return ssfl_copy_from_user(out, uptr, 8u) ? 0 : -EFAULT;
}

int32_t xattr_key_of(int32_t dirfd, uint64_t path, bool by_fd, char *key,
                     uint32_t cap)
{
    if (by_fd) {
        ssfl_fd_meta m;
        int32_t rc = ssfl_fd_snapshot(dirfd, &m);
        if (rc < 0) return -EBADF;
        ssfl_strcpy_cap(key, cap, m.vpath);
        if (!key[0]) {
            char tmp[32];
            ssfl_strcpy_cap(tmp, sizeof(tmp), "/fd/");
            char num[16];
            ssfl_uint_name((uint32_t)dirfd, num, sizeof(num));
            ssfl_strcpy_cap(tmp + 4, sizeof(tmp) - 4, num);
            ssfl_strcpy_cap(key, cap, tmp);
        }
        return 0;
    }
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(path, dirfd, &pi);
    if (rc < 0) return rc;
    ssfl_strcpy_cap(key, cap, pi.vpath);
    return 0;
}

int32_t xattr_find_locked(const char *path, const char *name)
{
    for (int32_t i = 0; i < kMaxXattr; i++) {
        if (g_xattrs[i].used && ssfl_streq(g_xattrs[i].path, path) &&
            ssfl_streq(g_xattrs[i].name, name))
            return i;
    }
    return -1;
}

int32_t xattr_alloc_locked()
{
    for (int32_t i = 0; i < kMaxXattr; i++)
        if (!g_xattrs[i].used) {
            ssfl_memset(&g_xattrs[i], 0, sizeof(g_xattrs[i]));
            g_xattrs[i].used = 1;
            return i;
        }
    return -1;
}

/* 偏移 off 在内核直接映射区的可读可写指针；调用方须保证 phys[off>>12] 已分配。 */
static inline uint8_t *memfd_kern(const ssfl_memfd_obj *o, uint32_t off)
{
    uint32_t pg = off >> 12;
    return (uint8_t *)(o->phys[pg] + hhdm_offset) + (off & 4095u);
}

/* 确保第 pg 页已分配并清零；调用方持锁。失败返回 false。 */
static bool memfd_ensure_page_locked(ssfl_memfd_obj *o, uint32_t pg)
{
    if (pg >= kMemfdMaxPages) return false;
    if (o->phys[pg]) return true;
    void *frame = PMM::Request();
    if (!frame) return false;
    ssfl_memset((void *)((uint64_t)frame + hhdm_offset), 0, 4096u);
    o->phys[pg] = (uint64_t)frame;
    if (pg + 1u > o->pages) o->pages = pg + 1u;
    return true;
}

/* 确保覆盖 need 字节所需页面全部存在；调用方持锁。失败返回 false。 */
static bool memfd_ensure_bytes_locked(ssfl_memfd_obj *o, uint32_t need)
{
    if (need > kMemfdMaxSize) return false;
    uint32_t np = (need + 4095u) >> 12;
    for (uint32_t i = 0; i < np; i++)
        if (!memfd_ensure_page_locked(o, i)) return false;
    return true;
}

void memfd_zero_locked(ssfl_memfd_obj *o, uint64_t start, uint64_t len)
{
    if (start >= o->size) return;
    uint64_t end = start + len;
    if (end < start || end > o->size) end = o->size;
    if (end <= start) return;
    uint64_t off = start;
    while (off < end) {
        uint32_t pg = off >> 12;
        uint32_t pg_end = (uint32_t)((off + 4095u) & ~4095ULL);
        if (pg_end > end) pg_end = end;
        if (!memfd_ensure_page_locked(o, pg)) return;
        uint32_t n = (uint32_t)(pg_end - off);
        ssfl_memset(memfd_kern(o, (uint32_t)off), 0, n);
        off = pg_end;
    }
}

} // namespace

/* ---- 旧式 getdents ---- */
uint64_t ssfl_getdents_old_common(uint64_t fd_raw, uint64_t dirp, uint64_t count)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return (uint64_t)(int64_t)-EINVAL;
    if (lfd >= kMaxFd) return (uint64_t)(int64_t)-EBADF;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!m.is_dir) return (uint64_t)(int64_t)-ENOTDIR;

    uint8_t out[4096];
    uint64_t cap = count;
    if (cap > sizeof(out)) cap = sizeof(out);
    uint64_t used = 0;
    uint32_t pos = m.dir_pos;

    auto append = [&](uint64_t ino, int64_t next_off, const char *name,
                      size_t nlen, uint8_t dtype) -> bool {
        uint32_t reclen = (uint32_t)((8u + 8u + 2u + nlen + 1u + 1u + 7u) & ~7u);
        if (used + reclen > cap) return false;
        uint8_t *d = out + used;
        ssfl_memset(d, 0, reclen);
        ssfl_wr64(d, ino);
        ssfl_wr64(d + 8, (uint64_t)next_off);
        ssfl_wr16(d + 16, (uint16_t)reclen);
        for (size_t i = 0; i < nlen; i++) d[18 + i] = (uint8_t)name[i];
        d[18 + nlen] = 0;
        d[reclen - 1] = dtype;
        used += reclen;
        return true;
    };

    if (m.kind == SSFL_VK_VDIR) {
        for (;;) {
            char name[32];
            uint8_t dtype = 0;
            uint64_t ino = 0;
            if (!ssfl_vdir_entry_at(m.vdir, pos, name, sizeof(name), &dtype, &ino))
                break;
            size_t nlen = ssfl_strlen(name);
            if (!append(ino, (int64_t)pos + 1, name, nlen, dtype)) break;
            pos++;
        }
    } else if (m.kind == SSFL_VK_REAL) {
        char rpath[kPathMax];
        rc = ssfl_vpath_to_rpath(m.vpath, rpath, sizeof(rpath));
        if (rc < 0) return (uint64_t)(int64_t)rc;
        uint8_t *store = (uint8_t *)kmalloc(kDirStoreSize);
        if (!store) return (uint64_t)(int64_t)-ENOMEM;
        ssfl_memset(store, 0, kDirStoreSize);
        uint32_t fst = KMOD_VFS_FST_EXT4;
        rc = ssfl_fs_dir_open_raw(store, rpath, &fst);
        if (rc != 0) {
            kfree(store);
            return (uint64_t)(int64_t)rc;
        }
        uint32_t epos = 0;
        for (;;) {
            char name[256];
            size_t nlen = 0;
            uint64_t ino = 0;
            uint8_t dtype = 0;
            if (!ssfl_fs_dir_next_raw(store, fst, name, sizeof(name),
                                      &nlen, &ino, &dtype))
                break;
            if (epos < m.dir_pos) { epos++; continue; }
            if (ino == 0 || nlen == 0) { epos++; continue; }
            if (!append(ino, (int64_t)epos + 1, name, nlen, dtype)) break;
            epos++;
        }
        ssfl_fs_dir_close_raw(store, fst);
        kfree(store);
        pos = epos;
    } else {
        return (uint64_t)(int64_t)-ENOTDIR;
    }

    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_fd_entry *e = ssfl_fd_locked(p, lfd);
    if (e && e->used && e->is_dir) e->dir_pos = pos;
    ssfl_unlock(fl);
    if (used == 0) return 0;
    if (!ssfl_copy_to_user(dirp, out, used))
        return (uint64_t)(int64_t)-EFAULT;
    return used;
}

/* ---- statfs / fstatfs ---- */
uint64_t ssfl_statfs_common(uint64_t path, uint64_t buf, uint64_t size,
                            bool by_fd)
{
    (void)size;
    if (!buf) return (uint64_t)(int64_t)-EFAULT;
    int64_t f_type = 0xEF53;
    uint64_t f_bsize = 4096u;
    if (by_fd) {
        ssfl_fd_meta m;
        int32_t rc = ssfl_fd_snapshot((int32_t)path, &m);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (m.kind == SSFL_VK_MEMFD) f_type = 0x01021994;
        else if (m.kind != SSFL_VK_REAL) f_type = 0x62656572; /* 虚拟节点 */
        else {
            char rp[kPathMax];
            if (ssfl_real_path_of_meta(&m, rp, sizeof(rp)) == 0 &&
                ssfl_fs_fstype(rp) == KMOD_VFS_FST_FATFS) {
                f_type = 0x4d44;
                f_bsize = 512u;
            }
        }
    } else {
        ssfl_path_info pi;
        int32_t rc = ssfl_resolve_info(path, kAT_FDCWD, &pi);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (pi.kind == SSFL_VK_REAL &&
            ssfl_fs_fstype(pi.rpath) == KMOD_VFS_FST_FATFS) {
            f_type = 0x4d44;
            f_bsize = 512u;
        }
    }
    uint8_t st[120];
    ssfl_memset(st, 0, sizeof(st));
    const uint64_t blocks = (256ull * 1024ull * 1024ull) / f_bsize;
    const uint64_t bfree = (176ull * 1024ull * 1024ull) / f_bsize;
    ssfl_wr64(st + 0, (uint64_t)f_type);
    ssfl_wr64(st + 8, f_bsize);
    ssfl_wr64(st + 16, blocks);
    ssfl_wr64(st + 24, bfree);
    ssfl_wr64(st + 32, bfree);
    ssfl_wr64(st + 40, 65536u);
    ssfl_wr64(st + 48, 60000u);
    ssfl_wr32(st + 56, 0x5a4c4e31u);
    ssfl_wr32(st + 60, 0u);
    ssfl_wr64(st + 64, 255u);
    ssfl_wr64(st + 72, f_bsize);
    ssfl_wr64(st + 80, 0u);
    if (!ssfl_copy_to_user(buf, st, sizeof(st)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

/* ---- mknod / mknodat ---- */
uint64_t ssfl_mknod_common(uint64_t path, int32_t dirfd, uint64_t mode, uint64_t dev)
{
    (void)dev;
    uint32_t fmt = (uint32_t)mode & 0170000u;
    if (fmt != 0 && fmt != kS_IFREG && fmt != kS_IFIFO &&
        fmt != kS_IFCHR && fmt != kS_IFBLK && fmt != kS_IFSOCK)
        return (uint64_t)(int64_t)-EINVAL;
    if (fmt == kS_IFIFO || fmt == kS_IFCHR || fmt == kS_IFBLK || fmt == kS_IFSOCK)
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(path, dirfd, &pi);
    if (rc == 0) return (uint64_t)(int64_t)-EEXIST;
    if (rc != -ENOENT) return (uint64_t)(int64_t)rc;
    char vp[kPathMax];
    if (ssfl_real_path_of(path, dirfd, vp, sizeof(vp)) < 0) {
        /* 仍然交给 open_common 决定是否落在虚拟目录上 */
    }
    ssfl_fd_meta m;
    (void)m;
    uint64_t r = (uint64_t)(int64_t)ssfl_open_common(
        path, dirfd, kLinuxO_CREAT | kLinuxO_EXCL | kLinuxO_WRONLY,
        mode & 07777u);
    if ((int64_t)r < 0) return r;
    (void)ssfl_close_common(r);
    return 0;
}

uint64_t ssfl_fchownat_common(int32_t dirfd, uint64_t path, uint64_t uid,
                              uint64_t gid, uint64_t flags)
{
    if (flags & ~(uint64_t)(kAT_SYMLINK_NOFOLLOW | kAT_EMPTY_PATH))
        return (uint64_t)(int64_t)-EINVAL;
    if (!path) return (uint64_t)(int64_t)-EFAULT;
    if ((flags & kAT_EMPTY_PATH) && path) {
        char tmp[2];
        if (ssfl_user_cstr(tmp, sizeof(tmp), path) == 0 && tmp[0] == '\0') {
            if (dirfd < 0) return (uint64_t)(int64_t)-EBADF;
            return ssfl_chown_common(0, 0, uid, gid, (uint64_t)(int64_t)dirfd, true);
        }
    }
    return ssfl_chown_common(path, dirfd, uid, gid, 0, false);
}

uint64_t ssfl_fchmodat_common(int32_t dirfd, uint64_t path, uint64_t mode,
                              uint64_t flags)
{
    if (flags & ~(uint64_t)kAT_EMPTY_PATH) return (uint64_t)(int64_t)-EINVAL;
    if (!path) return (uint64_t)(int64_t)-EFAULT;
    if ((flags & kAT_EMPTY_PATH) && path) {
        char tmp[2];
        if (ssfl_user_cstr(tmp, sizeof(tmp), path) == 0 && tmp[0] == '\0') {
            if (dirfd < 0) return (uint64_t)(int64_t)-EBADF;
            return ssfl_chmod_common(0, 0, mode, (uint64_t)(int64_t)dirfd, true);
        }
    }
    return ssfl_chmod_common(path, dirfd, mode, 0, false);
}

uint64_t ssfl_faccessat2_common(int32_t dirfd, uint64_t path, uint64_t mode,
                                uint64_t flags)
{
    if (mode & ~7ull) return (uint64_t)(int64_t)-EINVAL;
    if (flags & ~(uint64_t)(kAT_EACCESS | kAT_SYMLINK_NOFOLLOW | kAT_EMPTY_PATH))
        return (uint64_t)(int64_t)-EINVAL;
    if (!path) return (uint64_t)(int64_t)-EFAULT;
    if ((flags & kAT_EMPTY_PATH) && path) {
        char tmp[2];
        if (ssfl_user_cstr(tmp, sizeof(tmp), path) == 0 && tmp[0] == '\0') {
            ssfl_fd_meta m;
            int32_t rc = ssfl_fd_snapshot(dirfd, &m);
            if (rc < 0) return (uint64_t)(int64_t)rc;
            return 0;
        }
    }
    uint64_t r = ssfl_access_common(path, dirfd);
    if ((int64_t)r < 0) return r;
    if (mode == 0) return 0;
    ssfl_stat st;
    int32_t rc = ssfl_stat_path_internal(path, dirfd, true, &st);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    bool is_dir = (st.st_mode & 0170000u) == kS_IFDIR;
    if ((mode & 1u) && !is_dir) return (uint64_t)(int64_t)-EACCES;
    bool can_r = (st.st_mode & 0444u) != 0 || st.st_uid == 0;
    bool can_w = (st.st_mode & 0222u) != 0 || st.st_uid == 0;
    bool can_x = (st.st_mode & 0111u) != 0 || st.st_uid == 0;
    if ((mode & 4u) && !can_r) return (uint64_t)(int64_t)-EACCES;
    if ((mode & 2u) && !can_w) return (uint64_t)(int64_t)-EACCES;
    if ((mode & 1u) && !can_x) return (uint64_t)(int64_t)-EACCES;
    return 0;
}

uint64_t ssfl_renameat2_common(int32_t od, uint64_t op, int32_t nd,
                               uint64_t np, uint64_t flags)
{
    if (flags & ~(uint64_t)(kRenameNoReplace | kRenameExchange | kRenameWhiteout))
        return (uint64_t)(int64_t)-EINVAL;
    if (flags & kRenameWhiteout) return (uint64_t)(int64_t)-EOPNOTSUPP;
    if (flags & kRenameExchange) return (uint64_t)(int64_t)-EOPNOTSUPP;
    if (flags & kRenameNoReplace) {
        ssfl_path_info pi;
        int32_t rc = ssfl_resolve_info(np, nd, &pi);
        if (rc == 0) return (uint64_t)(int64_t)-EEXIST;
        if (rc != -ENOENT) return (uint64_t)(int64_t)rc;
    }
    return ssfl_rename_common((uint64_t)(int64_t)od, op, (uint64_t)(int64_t)nd, np, 0);
}

uint64_t ssfl_futimesat_common(int32_t dirfd, uint64_t path, uint64_t times)
{
    uint64_t atime = ssfl_now_ms() / 1000u;
    uint64_t mtime = atime;
    if (times) {
        struct ssfl_timeval tv[2];
        if (!ssfl_copy_from_user(tv, times, sizeof(tv)))
            return (uint64_t)(int64_t)-EFAULT;
        if (tv[0].tv_sec >= 0) atime = (uint64_t)tv[0].tv_sec;
        if (tv[1].tv_sec >= 0) mtime = (uint64_t)tv[1].tv_sec;
    }
    return ssfl_utime_apply_common(path, dirfd, atime, mtime);
}

/* ---- xattr ---- */
uint64_t ssfl_xattr_common(int32_t dirfd, uint64_t path, uint64_t uname,
                           uint64_t uvalue, uint64_t usize, uint64_t flags,
                           uint64_t op, bool by_fd)
{
    char name[kMaxXattrName];
    if (op != 3) {
        if (!uname) return (uint64_t)(int64_t)-EFAULT;
        int32_t nrc = ssfl_user_cstr(name, sizeof(name), uname);
        if (nrc < 0) return (uint64_t)(int64_t)(nrc == -EFAULT ? -EFAULT : -ERANGE);
        if (!ssfl_has_prefix(name, "user.")) return (uint64_t)(int64_t)-EOPNOTSUPP;
    } else {
        name[0] = '\0';
    }
    char key[kPathMax];
    int32_t krc = xattr_key_of(dirfd, path, by_fd, key, sizeof(key));
    if (krc < 0) return (uint64_t)(int64_t)krc;
    if (op == 1) {
        if (flags & ~3ull) return (uint64_t)(int64_t)-EINVAL;
        if (usize > kMaxXattrValue) return (uint64_t)(int64_t)-ERANGE;
        uint8_t val[kMaxXattrValue];
        if (usize && (!uvalue || !ssfl_copy_from_user(val, uvalue, usize)))
            return (uint64_t)(int64_t)-EFAULT;
        uint64_t fl = ssfl_lock();
        int32_t idx = xattr_find_locked(key, name);
        if (idx < 0) {
            if (flags & 2u) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENODATA; }
            idx = xattr_alloc_locked();
            if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOSPC; }
            ssfl_strcpy_cap(g_xattrs[idx].path, sizeof(g_xattrs[idx].path), key);
            ssfl_strcpy_cap(g_xattrs[idx].name, sizeof(g_xattrs[idx].name), name);
        } else if (flags & 1u) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EEXIST;
        }
        g_xattrs[idx].size = (uint32_t)usize;
        if (usize) ssfl_memcpy(g_xattrs[idx].value, val, (size_t)usize);
        ssfl_unlock(fl);
        return 0;
    }
    if (op == 2) {
        if (!uvalue) return (uint64_t)(int64_t)-EFAULT;
        uint64_t fl = ssfl_lock();
        int32_t idx = xattr_find_locked(key, name);
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENODATA; }
        uint32_t sz = g_xattrs[idx].size;
        uint8_t val[kMaxXattrValue];
        ssfl_memcpy(val, g_xattrs[idx].value, sz);
        ssfl_unlock(fl);
        if (usize == 0) return sz;
        if (usize < sz) return (uint64_t)(int64_t)-ERANGE;
        if (sz && !ssfl_copy_to_user(uvalue, val, sz))
            return (uint64_t)(int64_t)-EFAULT;
        return sz;
    }
    if (op == 3) {
        uint8_t out[4096];
        uint64_t needed = 0;
        uint64_t fl = ssfl_lock();
        for (int32_t i = 0; i < kMaxXattr; i++) {
            if (!g_xattrs[i].used) continue;
            if (!ssfl_streq(g_xattrs[i].path, key)) continue;
            uint64_t n = ssfl_strlen(g_xattrs[i].name) + 1u;
            if (needed + n <= sizeof(out))
                ssfl_memcpy(out + needed, g_xattrs[i].name, (size_t)n);
            needed += n;
        }
        ssfl_unlock(fl);
        if (usize == 0) return needed;
        if (!uvalue) return (uint64_t)(int64_t)-EFAULT;
        if (usize < needed) return (uint64_t)(int64_t)-ERANGE;
        if (needed && !ssfl_copy_to_user(uvalue, out, needed))
            return (uint64_t)(int64_t)-EFAULT;
        return needed;
    }
    if (op == 4) {
        uint64_t fl = ssfl_lock();
        int32_t idx = xattr_find_locked(key, name);
        if (idx < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENODATA; }
        g_xattrs[idx].used = 0;
        ssfl_unlock(fl);
        return 0;
    }
    return (uint64_t)(int64_t)-EINVAL;
}

/* ---- fallocate ---- */
uint64_t ssfl_fallocate_common(uint64_t fd, uint64_t mode, uint64_t off,
                               uint64_t len)
{
    if (len == 0 || off + len < off) return (uint64_t)(int64_t)-EINVAL;
    if (mode & ~(uint64_t)(kFallKeepSize | kFallPunchHole | kFallZeroRange |
                           kFallUnshare))
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    if (mode & kFallUnshare) return 0;
    if ((mode & kFallPunchHole) && !(mode & kFallKeepSize))
        return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EISDIR;
    if (is_ext_kind(m.kind) && m.kind != SSFL_VK_MEMFD)
        return (uint64_t)(int64_t)-ENODEV;
    if (m.kind == SSFL_VK_PIPE) return (uint64_t)(int64_t)-ESPIPE;
    if (m.kind == SSFL_VK_MEMFD) {
        uint64_t end = off + len;
        if (end > kMemfdMaxSize) return (uint64_t)(int64_t)-EFBIG;
        uint64_t fl = ssfl_lock();
        ssfl_memfd_obj *o = (m.obj_id >= 0 && m.obj_id < kMaxMemfd)
                            ? &g_memfds[m.obj_id] : nullptr;
        if (!o || !o->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        if ((mode & kFallPunchHole) || (mode & kFallZeroRange)) {
            memfd_zero_locked(o, off, len);
        }
        if (!(mode & kFallKeepSize) && end > o->size) {
            uint32_t need = (uint32_t)end;
            if (!memfd_ensure_bytes_locked(o, need)) {
                ssfl_unlock(fl);
                return (uint64_t)(int64_t)-ENOMEM;
            }
            if (need > o->size)
                memfd_zero_locked(o, o->size, need - o->size);
            o->size = need;
        }
        ssfl_unlock(fl);
        return 0;
    }
    if (m.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-ENODEV;
    if (mode & kFallPunchHole) return (uint64_t)(int64_t)-EOPNOTSUPP;
    ssfl_stat st;
    if (ssfl_stat_from_meta(&m, &st) != 0) return (uint64_t)(int64_t)-EIO;
    uint64_t end = off + len;
    if (mode & kFallZeroRange) {
        if (m.sky_fd < 0) return 0;
        uint64_t saved = 0, tmp = 0;
        rc = ssfl_vfs->seek(m.sky_fd, 0, KMOD_VFS_SEEK_CUR, &saved);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        rc = ssfl_vfs->seek(m.sky_fd, off, KMOD_VFS_SEEK_SET, &tmp);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        uint8_t zeros[256];
        ssfl_memset(zeros, 0, sizeof(zeros));
        uint64_t left = len;
        while (left > 0) {
            uint64_t n = left > sizeof(zeros) ? sizeof(zeros) : left;
            uint64_t wrote = 0;
            rc = ssfl_vfs->write(m.sky_fd, zeros, n, &wrote);
            if (rc < 0) break;
            if (rc > 0) { rc = -rc; break; }
            left -= wrote;
            if (wrote < n) break;
        }
        (void)ssfl_vfs->seek(m.sky_fd, saved, KMOD_VFS_SEEK_SET, &tmp);
        return (uint64_t)(int64_t)rc;
    }
    if (!(mode & kFallKeepSize) && end > (uint64_t)st.st_size) {
        if (m.sky_fd < 0) return 0;
        /* 通过已打开的 fd 写入末尾零字节：既把文件扩到 end，也同步该句柄缓存
         * 的文件大小，避免随后 write 用旧大小覆盖 inode。 */
        uint64_t saved = 0, tmp = 0;
        rc = ssfl_vfs->seek(m.sky_fd, 0, KMOD_VFS_SEEK_CUR, &saved);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        rc = ssfl_vfs->seek(m.sky_fd, end - 1u, KMOD_VFS_SEEK_SET, &tmp);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        uint8_t z = 0;
        uint64_t wrote = 0;
        rc = ssfl_vfs->write(m.sky_fd, &z, 1, &wrote);
        uint64_t rtmp = 0;
        (void)ssfl_vfs->seek(m.sky_fd, saved, KMOD_VFS_SEEK_SET, &rtmp);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (rc > 0) return (uint64_t)(int64_t)-rc;
        return wrote == 1 ? 0 : (uint64_t)(int64_t)-EIO;
    }
    return 0;
}

/* ---- copy_file_range ---- */
uint64_t ssfl_copy_file_range_common(uint64_t fd_in, uint64_t off_in,
                                     uint64_t fd_out, uint64_t off_out,
                                     uint64_t len, uint64_t flags)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    if (len == 0) return 0;
    ssfl_fd_meta mi, mo;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd_in, &mi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_fd_snapshot((int32_t)fd_out, &mo);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (mi.is_dir || mo.is_dir) return (uint64_t)(int64_t)-EISDIR;
    if (mi.kind == SSFL_VK_PIPE || mo.kind == SSFL_VK_PIPE)
        return (uint64_t)(int64_t)-EINVAL;
    if ((int32_t)fd_in == (int32_t)fd_out) return (uint64_t)(int64_t)-EINVAL;
    uint64_t pos_in = 0, pos_out = 0;
    if (off_in && read_user_u64(off_in, &pos_in) < 0)
        return (uint64_t)(int64_t)-EFAULT;
    if (off_out && read_user_u64(off_out, &pos_out) < 0)
        return (uint64_t)(int64_t)-EFAULT;
    uint8_t buf[1024];
    uint64_t done = 0;
    while (done < len) {
        uint64_t want = len - done;
        if (want > sizeof(buf)) want = sizeof(buf);
        int64_t r = k_read_fd(&mi, buf, want, off_in != 0, pos_in);
        if (r < 0) return done > 0 ? done : (uint64_t)r;
        if (r == 0) break;
        if (off_in) pos_in += (uint64_t)r;
        uint64_t written = 0;
        while (written < (uint64_t)r) {
            int64_t w = k_write_fd(&mo, buf + written, (uint64_t)r - written,
                                   off_out != 0, pos_out + written);
            if (w < 0) {
                if (done == 0 && written == 0) return (uint64_t)w;
                break;
            }
            if (w == 0) break;
            written += (uint64_t)w;
        }
        if (off_out) pos_out += written;
        done += written;
        if (written < (uint64_t)r) break;
    }
    if (off_in && !ssfl_copy_to_user(off_in, &pos_in, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    if (off_out && !ssfl_copy_to_user(off_out, &pos_out, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    return done;
}

/* ---- sendfile ---- */
uint64_t ssfl_sendfile_common(uint64_t fd_out, uint64_t fd_in,
                              uint64_t off_ptr, uint64_t count)
{
    ssfl_fd_meta mi, mo;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd_in, &mi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_fd_snapshot((int32_t)fd_out, &mo);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (mi.is_dir || mi.kind == SSFL_VK_PIPE) return (uint64_t)(int64_t)-EINVAL;
    if (mo.is_dir) return (uint64_t)(int64_t)-EISDIR;
    if (is_ext_kind(mo.kind)) return (uint64_t)(int64_t)-EINVAL;
    uint64_t pos = 0;
    if (off_ptr && read_user_u64(off_ptr, &pos) < 0)
        return (uint64_t)(int64_t)-EFAULT;
    uint8_t buf[1024];
    uint64_t done = 0;
    bool nonblock_out = (mo.flags & kLinuxO_NONBLOCK) != 0;
    while (done < count) {
        uint64_t want = count - done;
        if (want > sizeof(buf)) want = sizeof(buf);
        if (mo.kind == SSFL_VK_PIPE) {
            uint64_t fl = ssfl_lock();
            ssfl_pipe *pp = (mo.pipe_id >= 0 && mo.pipe_id < kMaxPipes)
                            ? &g_pipes[mo.pipe_id] : nullptr;
            if (!pp || !pp->used || pp->readers <= 0) {
                ssfl_unlock(fl);
                return done > 0 ? done : (uint64_t)(int64_t)-EPIPE;
            }
            uint64_t space = kPipeBufSize - pp->count;
            ssfl_unlock(fl);
            if (space == 0) {
                if (nonblock_out || (mi.flags & kLinuxO_NONBLOCK))
                    return done > 0 ? done : (uint64_t)(int64_t)-EAGAIN;
                Schedule::Yield();
                continue;
            }
            if (want > space) want = space;
        }
        int64_t r = k_read_fd(&mi, buf, want, off_ptr != 0, pos);
        if (r < 0) return done > 0 ? done : (uint64_t)r;
        if (r == 0) break;
        if (off_ptr) pos += (uint64_t)r;
        int64_t w = k_write_fd(&mo, buf, (uint64_t)r, false, 0);
        if (w < 0) {
            /* sendfile 要求内核缓冲区已读出的数据不能丢，管道空间已预留 */
            return done > 0 ? done : (uint64_t)w;
        }
        if (w == 0) break;
        done += (uint64_t)w;
        if ((uint64_t)w < (uint64_t)r) break;
    }
    if (off_ptr && !ssfl_copy_to_user(off_ptr, &pos, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    return done;
}

/* ---- splice / tee / vmsplice ---- */
uint64_t ssfl_splice_common(uint64_t fd_in, uint64_t off_in, uint64_t fd_out,
                            uint64_t off_out, uint64_t len, uint64_t flags)
{
    if (flags & ~(uint64_t)7u) return (uint64_t)(int64_t)-EINVAL;
    if (len == 0) return 0;
    ssfl_fd_meta mi, mo;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd_in, &mi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_fd_snapshot((int32_t)fd_out, &mo);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    bool in_pipe = mi.kind == SSFL_VK_PIPE;
    bool out_pipe = mo.kind == SSFL_VK_PIPE;
    if (!in_pipe && !out_pipe) return (uint64_t)(int64_t)-EINVAL;
    if (in_pipe && mi.pipe_end != 0) return (uint64_t)(int64_t)-EBADF;
    if (out_pipe && mo.pipe_end != 1) return (uint64_t)(int64_t)-EBADF;
    if (in_pipe && off_in) return (uint64_t)(int64_t)-ESPIPE;
    if (out_pipe && off_out) return (uint64_t)(int64_t)-ESPIPE;
    uint64_t pos_in = 0, pos_out = 0;
    if (off_in && read_user_u64(off_in, &pos_in) < 0)
        return (uint64_t)(int64_t)-EFAULT;
    if (off_out && read_user_u64(off_out, &pos_out) < 0)
        return (uint64_t)(int64_t)-EFAULT;
    uint8_t buf[1024];
    uint64_t done = 0;
    bool nonblock = (flags & kSpliceNonblock) || (mi.flags & kLinuxO_NONBLOCK) ||
                    (mo.flags & kLinuxO_NONBLOCK);
    while (done < len) {
        uint64_t want = len - done;
        if (want > sizeof(buf)) want = sizeof(buf);
        if (out_pipe) {
            uint64_t space = 0;
            for (;;) {
                uint64_t fl = ssfl_lock();
                ssfl_pipe *pp = (mo.pipe_id >= 0 && mo.pipe_id < kMaxPipes)
                                ? &g_pipes[mo.pipe_id] : nullptr;
                if (!pp || !pp->used || pp->readers <= 0) {
                    ssfl_unlock(fl);
                    return done > 0 ? done : (uint64_t)(int64_t)-EPIPE;
                }
                space = kPipeBufSize - pp->count;
                ssfl_unlock(fl);
                if (space > 0) break;
                if (nonblock)
                    return done > 0 ? done : (uint64_t)(int64_t)-EAGAIN;
                Schedule::Yield();
            }
            if (want > space) want = space;
        }
        int64_t r;
        if (in_pipe) {
            r = pipe_kread(&mi, buf, want, nonblock);
        } else {
            r = k_read_fd(&mi, buf, want, off_in != 0, pos_in);
        }
        if (r < 0) return done > 0 ? done : (uint64_t)r;
        if (r == 0) break;
        if (off_in) pos_in += (uint64_t)r;
        int64_t w;
        if (out_pipe) {
            w = pipe_kwrite(&mo, buf, (uint64_t)r, true);
        } else {
            w = k_write_fd(&mo, buf, (uint64_t)r, off_out != 0, pos_out);
        }
        if (w < 0) return done > 0 ? done : (uint64_t)w;
        if (w == 0) break;
        if (off_out) pos_out += (uint64_t)w;
        done += (uint64_t)w;
        if ((uint64_t)w < (uint64_t)r) break;
    }
    if (off_in && !ssfl_copy_to_user(off_in, &pos_in, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    if (off_out && !ssfl_copy_to_user(off_out, &pos_out, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    return done;
}

uint64_t ssfl_tee_common(uint64_t fd_in, uint64_t fd_out, uint64_t len,
                         uint64_t flags)
{
    if (flags & ~(uint64_t)7u) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta mi, mo;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd_in, &mi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_fd_snapshot((int32_t)fd_out, &mo);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (mi.kind != SSFL_VK_PIPE || mo.kind != SSFL_VK_PIPE)
        return (uint64_t)(int64_t)-EINVAL;
    if (mi.pipe_end != 0 || mo.pipe_end != 1) return (uint64_t)(int64_t)-EBADF;
    if (len == 0) return 0;
    uint64_t fl = ssfl_lock();
    ssfl_pipe *in = (mi.pipe_id >= 0 && mi.pipe_id < kMaxPipes) ? &g_pipes[mi.pipe_id] : nullptr;
    ssfl_pipe *out = (mo.pipe_id >= 0 && mo.pipe_id < kMaxPipes) ? &g_pipes[mo.pipe_id] : nullptr;
    if (!in || !out || !in->used || !out->used || out->readers <= 0) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EPIPE;
    }
    uint64_t n = len;
    if (n > in->count) n = in->count;
    if (n > kPipeBufSize - out->count) n = kPipeBufSize - out->count;
    uint32_t h = in->head;
    for (uint64_t i = 0; i < n; i++) {
        out->data[out->tail] = in->data[h];
        h = (h + 1u) % kPipeBufSize;
        out->tail = (out->tail + 1u) % kPipeBufSize;
        out->count++;
    }
    ssfl_unlock(fl);
    if (n == 0 && (mi.flags & kLinuxO_NONBLOCK))
        return (uint64_t)(int64_t)-EAGAIN;
    return n;
}

uint64_t ssfl_vmsplice_common(uint64_t fd, uint64_t iov_ptr, uint64_t nr,
                              uint64_t flags)
{
    (void)flags;
    if (nr > 1024u) return (uint64_t)(int64_t)-EINVAL;
    if (nr == 0) return 0;
    if (!iov_ptr) return (uint64_t)(int64_t)-EFAULT;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_PIPE || m.pipe_end != 1)
        return (uint64_t)(int64_t)-EBADF;
    uint8_t buf[512];
    uint64_t total = 0;
    bool nonblock = (m.flags & kLinuxO_NONBLOCK) != 0;
    for (uint64_t i = 0; i < nr; i++) {
        ssfl_iovec iov;
        if (!ssfl_copy_from_user(&iov, iov_ptr + i * 16u, 16u))
            return total > 0 ? total : (uint64_t)(int64_t)-EFAULT;
        uint64_t left = iov.iov_len;
        uint64_t off = 0;
        while (left > 0) {
            uint64_t n = left > sizeof(buf) ? sizeof(buf) : left;
            if (!ssfl_copy_from_user(buf, iov.iov_base + off, n))
                return total > 0 ? total : (uint64_t)(int64_t)-EFAULT;
            int64_t w = pipe_kwrite(&m, buf, n, nonblock);
            if (w < 0) return total > 0 ? total : (uint64_t)w;
            if (w == 0) return total;
            total += (uint64_t)w;
            off += (uint64_t)w;
            left -= (uint64_t)w;
            if ((uint64_t)w < n) return total;
        }
    }
    return total;
}

/* ---- memfd ---- */
int32_t memfd_alloc_locked(const char *name, uint32_t flags)
{
    for (int32_t i = 0; i < kMaxMemfd; i++) {
        if (!g_memfds[i].used) {
            ssfl_memset(&g_memfds[i], 0, sizeof(g_memfds[i]));
            g_memfds[i].used = 1;
            g_memfds[i].refs = 1;
            g_memfds[i].flags = flags;
            ssfl_strcpy_cap(g_memfds[i].name, sizeof(g_memfds[i].name), name);
            return i;
        }
    }
    return -1;
}

uint64_t ssfl_memfd_create_common(uint64_t uname, uint64_t flags)
{
    if (flags & ~(uint64_t)(kMFDCloexec | kMFDAllowSealing | kMFDHugeTLB |
                             kMFDNoSealOnExec))
        return (uint64_t)(int64_t)-EINVAL;
    if (flags & kMFDHugeTLB) return (uint64_t)(int64_t)-EOPNOTSUPP;
    char name[64];
    int32_t nrc = ssfl_user_cstr(name, sizeof(name), uname);
    if (nrc < 0) return (uint64_t)(int64_t)(nrc == -EFAULT ? -EFAULT : -EINVAL);
    uint64_t fl = ssfl_lock();
    int32_t id = memfd_alloc_locked(name, (uint32_t)flags);
    ssfl_unlock(fl);
    if (id < 0) return (uint64_t)(int64_t)-EMFILE;
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_MEMFD;
    m.obj_id = id;
    m.flags = kLinuxO_RDWR;
    char vp[kPathMax];
    ssfl_strcpy_cap(vp, sizeof(vp), "/memfd:");
    size_t vl = ssfl_strlen(vp);
    ssfl_strcpy_cap(vp + vl, sizeof(vp) - vl, name);
    vl = ssfl_strlen(vp);
    ssfl_strcpy_cap(vp + vl, sizeof(vp) - vl, " (deleted)");
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), vp);
    uint32_t fdflags = kLinuxO_RDWR;
    if (flags & kMFDCloexec) fdflags |= kLinuxO_CLOEXEC;
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, fdflags, &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        ssfl_memfd_close(id);
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    return (uint64_t)lfd;
}

uint64_t ssfl_memfd_secret_common(uint64_t flags)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    return (uint64_t)(int64_t)-EOPNOTSUPP;
}

bool ssfl_memfd_read(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                     uint64_t offset, bool has_offset, uint64_t *out)
{
    if (!m || m->obj_id < 0 || m->obj_id >= kMaxMemfd) {
        *out = (uint64_t)(int64_t)-EBADF;
        return true;
    }
    uint8_t tmp[512];
    uint64_t done = 0;
    for (;;) {
        if (done >= count) break;
        uint64_t chunk = count - done;
        if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
        uint64_t fl = ssfl_lock();
        ssfl_memfd_obj *o = &g_memfds[m->obj_id];
        if (!o->used) { ssfl_unlock(fl); *out = (uint64_t)(int64_t)-EBADF; return true; }
        uint64_t pos = (has_offset ? offset : o->pos) + done;
        if (pos >= o->size) {
            if (!has_offset) o->pos = pos;
            ssfl_unlock(fl);
            break;
        }
        uint64_t n = o->size - pos;
        if (n > chunk) n = chunk;
        if (!memfd_ensure_page_locked(o, (uint32_t)(pos >> 12))) {
            ssfl_unlock(fl); *out = (uint64_t)(int64_t)-ENOMEM; return true;
        }
        ssfl_memcpy(tmp, memfd_kern(o, (uint32_t)pos), (size_t)n);
        if (!has_offset) o->pos = pos + n;
        ssfl_unlock(fl);
        if (!ssfl_copy_to_user(ubuf + done, tmp, n)) {
            *out = done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
            return true;
        }
        done += n;
        if (n < chunk) break;
    }
    *out = done;
    return true;
}

uint32_t ssfl_memfd_backing_snapshot(const ssfl_fd_meta *m, uint32_t want_bytes,
                                     uint64_t *phys_out)
{
    if (!m || m->obj_id < 0 || m->obj_id >= kMaxMemfd || !phys_out) return 0;
    uint64_t fl = ssfl_lock();
    ssfl_memfd_obj *o = &g_memfds[m->obj_id];
    if (!o->used) { ssfl_unlock(fl); return 0; }
    if (want_bytes > kMemfdMaxSize) { ssfl_unlock(fl); return 0; }
    uint32_t np = (want_bytes + 4095u) >> 12;
    if (np > kMemfdMaxPages) { ssfl_unlock(fl); return 0; }
    if (!memfd_ensure_bytes_locked(o, want_bytes)) {
        ssfl_unlock(fl);
        return 0;
    }
    for (uint32_t i = 0; i < np; i++) phys_out[i] = o->phys[i];
    ssfl_unlock(fl);
    return np;
}

bool ssfl_memfd_write(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                      uint64_t offset, bool has_offset, uint64_t *out)
{
    if (!m || m->obj_id < 0 || m->obj_id >= kMaxMemfd) {
        *out = (uint64_t)(int64_t)-EBADF;
        return true;
    }
    uint8_t tmp[512];
    uint64_t done = 0;
    while (done < count) {
        uint64_t chunk = count - done;
        if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
        if (!ssfl_copy_from_user(tmp, ubuf + done, chunk)) {
            *out = done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
            return true;
        }
        uint64_t fl = ssfl_lock();
        ssfl_memfd_obj *o = &g_memfds[m->obj_id];
        if (!o->used) { ssfl_unlock(fl); *out = (uint64_t)(int64_t)-EBADF; return true; }
        uint64_t pos = (has_offset ? offset : o->pos) + done;
        if (pos + chunk < pos || pos + chunk > kMemfdMaxSize) {
            ssfl_unlock(fl);
            *out = done > 0 ? done : (uint64_t)(int64_t)-EFBIG;
            return true;
        }
        if (!memfd_ensure_bytes_locked(o, (uint32_t)(pos + chunk))) {
            ssfl_unlock(fl);
            *out = done > 0 ? done : (uint64_t)(int64_t)-ENOMEM;
            return true;
        }
        ssfl_memcpy(memfd_kern(o, (uint32_t)pos), tmp, (size_t)chunk);
        if (pos + chunk > o->size) o->size = (uint32_t)(pos + chunk);
        if (!has_offset) o->pos = pos + chunk;
        ssfl_unlock(fl);
        done += chunk;
    }
    *out = done;
    return true;
}

bool ssfl_memfd_lseek(const ssfl_fd_meta *m, int64_t offset, uint64_t whence,
                      uint64_t *out)
{
    if (!m || m->obj_id < 0 || m->obj_id >= kMaxMemfd) {
        *out = (uint64_t)(int64_t)-EBADF;
        return true;
    }
    if (whence > 2u) { *out = (uint64_t)(int64_t)-EINVAL; return true; }
    uint64_t fl = ssfl_lock();
    ssfl_memfd_obj *o = &g_memfds[m->obj_id];
    if (!o->used) { ssfl_unlock(fl); *out = (uint64_t)(int64_t)-EBADF; return true; }
    int64_t target = offset;
    if (whence == 1u) target = (int64_t)o->pos + offset;
    else if (whence == 2u) target = (int64_t)o->size + offset;
    if (target < 0) { ssfl_unlock(fl); *out = (uint64_t)(int64_t)-EINVAL; return true; }
    o->pos = (uint64_t)target;
    ssfl_unlock(fl);
    *out = (uint64_t)target;
    return true;
}

bool ssfl_memfd_stat(const ssfl_fd_meta *m, ssfl_stat *st)
{
    if (!m || m->obj_id < 0 || m->obj_id >= kMaxMemfd) return false;
    uint64_t fl = ssfl_lock();
    if (!g_memfds[m->obj_id].used) { ssfl_unlock(fl); return false; }
    uint32_t size = g_memfds[m->obj_id].size;
    ssfl_unlock(fl);
    uint64_t ino = 0x530000ull + (uint64_t)m->obj_id;
    ssfl_fill_stat_full(st, kS_IFREG | 0777u, (int64_t)size, ino, 1u, 0u);
    st->st_blksize = 4096;
    st->st_blocks = ((int64_t)size + 511) / 512;
    return true;
}

bool ssfl_memfd_truncate(const ssfl_fd_meta *m, int64_t len, uint64_t *rc)
{
    if (!m || m->obj_id < 0 || m->obj_id >= kMaxMemfd) {
        *rc = (uint64_t)(int64_t)-EBADF;
        return true;
    }
    if (len < 0 || (uint64_t)len > kMemfdMaxSize) {
        *rc = (uint64_t)(int64_t)(len < 0 ? -EINVAL : -EFBIG);
        return true;
    }
    uint64_t fl = ssfl_lock();
    ssfl_memfd_obj *o = &g_memfds[m->obj_id];
    if (!o->used) { ssfl_unlock(fl); *rc = (uint64_t)(int64_t)-EBADF; return true; }
    uint32_t need = (uint32_t)len;
    if (need > o->size) {
        if (!memfd_ensure_bytes_locked(o, need)) {
            ssfl_unlock(fl); *rc = (uint64_t)(int64_t)-ENOMEM; return true;
        }
        memfd_zero_locked(o, o->size, need - o->size);
    } else if (need < o->size) {
        memfd_zero_locked(o, need, o->size - need);
    }
    o->size = need;
    if (o->pos > o->size) o->pos = o->size;
    ssfl_unlock(fl);
    *rc = 0;
    return true;
}

void ssfl_memfd_close(int32_t id)
{
    if (id < 0 || id >= kMaxMemfd) return;
    ssfl_memfd_obj *o = &g_memfds[id];
    if (!o->used) return;
    if (--o->refs > 0) return;
    /* 对象销毁：释放每块物理帧的“主人”份额。仍被其它进程映射时份额保留，
     * 待最后一个映射在 munmap/进程退出 CleanPM 时递减到零并释放；从未注册
     * 共享树的帧（未 mmap）由 UnrefSharedPhys 路径直接释放。 */
    for (uint32_t i = 0; i < o->pages; i++) {
        if (o->phys[i] != 0u) {
            UnrefSharedPhys(o->phys[i]);
            o->phys[i] = 0u;
        }
    }
    ssfl_memset(o, 0, sizeof(*o));
}

void ssfl_memfd_ref(int32_t id, int32_t delta)
{
    if (id >= 0 && id < kMaxMemfd && g_memfds[id].used)
        g_memfds[id].refs += delta;
}

uint32_t ssfl_memfd_poll(const ssfl_fd_meta *m, uint32_t events)
{
    (void)events;
    if (!m || m->obj_id < 0 || m->obj_id >= kMaxMemfd) return kPollNval;
    uint64_t fl = ssfl_lock();
    bool ok = g_memfds[m->obj_id].used != 0;
    ssfl_unlock(fl);
    if (!ok) return kPollNval;
    return kPollIn | kPollOut;
}