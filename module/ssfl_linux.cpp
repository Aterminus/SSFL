// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* ============================================================================
 * ssfl_linux.cpp —— SSFL 纯模块 Linux 系统调用兼容层
 * ----------------------------------------------------------------------------
 * 不改内核入口、固定槽表与治理机制，全部通过 kmod 二维 eco 系统调用表完成：
 *   1) 用 KmodEcoRegisterTable 把 373 个 Linux x86_64 调用号整行注册到
 *      全局表第 1 行 g_eco_syscall_table[1][nr]，每个表项直接指向该号的
 *      处理入口；空项返回 -ENOSYS，不再保留旧动态直连槽和 511 网关；
 *   2) 进程切到 eco=1 后，内核入口按 [1][frame->rax] 查表调用；
 *   3) 文件语义落到 kernel.vfs.v1 契约与 SkyExt4/SkyFAT 导出，时间语义
 *      落到 kernel.time.v1 / kernel.rtc.v1，进程与内存落到内核既有导出。
 * ==========================================================================*/
#include <kmod/kmod_module.h>
#include <kmod/contracts/vfs.h>
#include <kmod/contracts/time.h>
#include <kmod/kmod_seats.h>
#include <arch/x86_64/schedule/sched.h>
#include <arch/x86_64/schedule/syscall.h>
#include <arch/x86_64/vmm/vmm.h>
#include <klib/errno.h>
#include <klib/kio.h>
#include <klib/serial.h>
#include <fs/skyext4.h>
#include <fs/skyfat.h>

#include "ssfl_internal.h"
#include "ssfl_linux.h"

extern "C" void *kmalloc(size_t);
extern "C" void kfree(void *);

KMOD_IMPORT_FN(kprintf_, int, (const char *, ...), "kernel", "kprintf_",
               "kernel.log.v1");
KMOD_IMPORT_FN(KmodEcoRegisterTable, int32_t,
               (uint32_t, const char *, const kmod_syscall_fn *, uint32_t),
               "kernel", "KmodEcoRegisterTable", KMOD_CONTRACT_KERNEL_ECO);
KMOD_IMPORT_SYNC(sync);
KMOD_IMPORT_EX(ssfl_vfs, const kmod_vfs_ops_t *, "kernel.fs.vfs",
               KMOD_CONTRACT_VFS_V1, KMOD_CONTRACT_VFS_V1, 1u, 0u,
               (uint32_t)sizeof(kmod_vfs_ops_t));
KMOD_IMPORT_EX(ssfl_time, const kmod_time_ops_t *, "kernel.time.pit",
               KMOD_CONTRACT_TIME_V1, KMOD_CONTRACT_TIME_V1, 1u, 0u,
               (uint32_t)sizeof(kmod_time_ops_t));
KMOD_IMPORT_EX(ssfl_rtc, const kmod_rtc_ops_t *, "kernel.time.rtc",
               KMOD_CONTRACT_RTC_V1, KMOD_CONTRACT_RTC_V1, 1u, 0u,
               (uint32_t)sizeof(kmod_rtc_ops_t));

KMOD_DEPENDS("kernel.fs.vfs", dep_fs_vfs);
KMOD_DEPENDS("kernel.time.pit", dep_time_pit);
KMOD_DEPENDS("kernel.time.rtc", dep_time_rtc);
KMOD_DEPENDS("kernel.fs.ext4", dep_fs_ext4);
KMOD_DEPENDS("kernel.fs.fatfs", dep_fs_fatfs);
KMOD_DEPENDS("kernel.syscall.proc", dep_syscall_proc);

namespace {

constexpr int32_t kAT_FDCWD = -100;
constexpr uint32_t kVfsFlagMask = KMOD_VFS_O_RDONLY | KMOD_VFS_O_WRONLY |
                                  KMOD_VFS_O_RDWR | KMOD_VFS_O_CREAT |
                                  KMOD_VFS_O_TRUNC | KMOD_VFS_O_APPEND;
constexpr uint32_t kLinuxO_DIRECTORY = 0x10000u;
constexpr uint32_t kLinuxO_CREAT = 0100u;
constexpr uint32_t kLinuxO_TRUNC = 01000u;
constexpr uint32_t kLinuxO_WRONLY = 1u;
constexpr uint32_t kMapAnonymous = 0x20u;
constexpr uint32_t kMapFixed = 0x10u;

constexpr int32_t kMaxProc = 16;
constexpr int32_t kMaxFd = 32;
constexpr uint32_t kPathMax = 256u;
constexpr uint32_t kBrkPages = 2048u; /* 8 MiB 进程堆场 */
constexpr int32_t kMaxPipes = 8;
constexpr uint32_t kPipeBufSize = 4096u;

constexpr uint32_t kS_IFREG = 0100000u;
constexpr uint32_t kS_IFDIR = 0040000u;
constexpr uint32_t kS_IFCHR = 0020000u;

/* ============================================================================
 * 虚拟文件地址层：每个进程看到独立的虚拟命名空间
 *   /            虚拟根目录（mp dev proc tmp）
 *   /mp/...      映射真实 VFS 挂载点 /mp/...
 *   /tmp/...     映射真实目录 /mp/.ssfl_tmp/...
 *   /dev         虚拟字符设备目录（null zero urandom random）
 *   /proc/self/fd 与 /proc/self/cwd 动态符号链接
 * ==========================================================================*/
constexpr uint32_t kLinuxO_ACCMODE = 3u;
constexpr uint32_t kS_IFLNK = 0120000u;
constexpr uint32_t kAT_SYMLINK_NOFOLLOW = 0x100u;
constexpr const char *kSsflTmpBacking = "/mp/.ssfl_tmp";

enum ssfl_vkind : uint8_t {
    SSFL_VK_NONE = 0,
    SSFL_VK_REAL = 1,      /* /mp 或 /tmp 下的真实 VFS 对象 */
    SSFL_VK_VDIR = 2,      /* 纯虚拟目录 */
    SSFL_VK_DEV_NULL = 3,
    SSFL_VK_DEV_ZERO = 4,
    SSFL_VK_DEV_URANDOM = 5,
    SSFL_VK_PROC_FD_LINK = 6,
    SSFL_VK_PROC_CWD_LINK = 7,
    SSFL_VK_PIPE = 8,
};

enum ssfl_vdir_id : uint8_t {
    SSFL_VD_NONE = 0,
    SSFL_VD_ROOT = 1,
    SSFL_VD_DEV = 2,
    SSFL_VD_PROC = 3,
    SSFL_VD_PROC_SELF = 4,
    SSFL_VD_PROC_FD = 5,
};

struct ssfl_fd_entry {
    int32_t used;
    int32_t is_dir;
    int32_t sky_fd;
    uint32_t flags;
    uint32_t path_len;
    uint32_t dir_pos; /* 目录 fd 已消费的目录项数，供小缓冲多次 getdents64 续读 */
    int32_t pipe_id;
    int32_t pipe_end; /* 0 = 读端，1 = 写端 */
    uint8_t kind;
    uint8_t vdir;
    uint8_t pad0;
    uint8_t pad1;
    char path[kPathMax]; /* 规范化虚拟路径 vpath */
};

struct ssfl_fd_meta {
    int32_t is_dir;
    int32_t sky_fd;
    uint32_t flags;
    uint32_t dir_pos;
    int32_t pipe_id;
    int32_t pipe_end;
    uint8_t kind;
    uint8_t vdir;
    char vpath[kPathMax];
};

struct ssfl_path_info {
    uint8_t kind;
    uint8_t vdir;
    int32_t proc_fd;
    char vpath[kPathMax];
    char rpath[kPathMax];
};

struct ssfl_proc_state {
    int32_t used;
    int32_t pid;
    uint32_t umask;
    uint32_t brk_pages;
    uint64_t brk_base;
    uint64_t brk_end;
    uint64_t brk_cur;
    uint32_t cwd_len;
    char cwd[kPathMax];
    ssfl_fd_entry fds[kMaxFd];
};

struct ssfl_pipe {
    int32_t used;
    int32_t readers;
    int32_t writers;
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    uint8_t data[kPipeBufSize];
};

static ssfl_proc_state g_procs[kMaxProc];
static ssfl_pipe g_pipes[kMaxPipes];
static int32_t g_lock = 0;
static bool g_ready = false;
constexpr uint32_t kLinuxO_NONBLOCK = 04000u;
constexpr uint32_t kLinuxO_CLOEXEC = 02000000u;

struct ssfl_timeval {
    int64_t tv_sec;
    int64_t tv_usec;
};
struct ssfl_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};
struct ssfl_rlimit {
    uint64_t rlim_cur;
    uint64_t rlim_max;
};
struct ssfl_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};
/* x86_64 Linux struct stat 的线布局（144 字节）。 */
struct ssfl_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t __pad0;
    uint64_t st_rdev;
    int64_t st_size;
    int64_t st_blksize;
    int64_t st_blocks;
    int64_t st_atime;
    int64_t st_atime_nsec;
    int64_t st_mtime;
    int64_t st_mtime_nsec;
    int64_t st_ctime;
    int64_t st_ctime_nsec;
    int64_t __unused[3];
};
static_assert(sizeof(ssfl_stat) == 144u, "Linux x86_64 stat layout");

struct ssfl_statx_timestamp {
    int64_t tv_sec;
    uint32_t tv_nsec;
    int32_t reserved;
};
/* Linux x86_64 struct statx（256 字节）。 */
struct ssfl_statx {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t __spare0;
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    ssfl_statx_timestamp stx_atime;
    ssfl_statx_timestamp stx_btime;
    ssfl_statx_timestamp stx_ctime;
    ssfl_statx_timestamp stx_mtime;
    uint32_t stx_rdev_major;
    uint32_t stx_rdev_minor;
    uint32_t stx_dev_major;
    uint32_t stx_dev_minor;
    uint64_t stx_mnt_id;
    uint32_t stx_dio_mem_align;
    uint32_t stx_dio_offset_align;
    uint64_t __spare3[12];
};
static_assert(sizeof(ssfl_statx) == 256u, "Linux x86_64 statx layout");

struct ssfl_iovec {
    uint64_t iov_base;
    uint64_t iov_len;
};

static inline size_t ssfl_strlen(const char *s)
{
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static inline void ssfl_memcpy(void *d, const void *s, size_t n)
{
    uint8_t *dp = (uint8_t *)d;
    const uint8_t *sp = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
}

static inline void ssfl_memset(void *d, uint8_t v, size_t n)
{
    uint8_t *dp = (uint8_t *)d;
    for (size_t i = 0; i < n; i++) dp[i] = v;
}

static inline void ssfl_strcpy_cap(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    if (!dst || cap == 0) return;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; i++; }
    dst[i] = '\0';
}

static inline bool ssfl_streq(const char *a, const char *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a != *b) return false;
        a++; b++;
    }
    return *a == *b;
}

static inline bool ssfl_has_prefix(const char *s, const char *prefix)
{
    if (!s || !prefix) return false;
    while (*prefix) {
        if (*s != *prefix) return false;
        s++; prefix++;
    }
    return true;
}

static inline void ssfl_wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)(v >> 8);
}
static inline void ssfl_wr32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static inline void ssfl_wr64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static inline uint64_t ssfl_lock(void)
{
    uint64_t flags = sync ? sync->irq_save() : 0;
    if (sync) sync->spinlock_lock(&g_lock);
    return flags;
}

static inline void ssfl_unlock(uint64_t flags)
{
    if (sync) sync->spinlock_unlock(&g_lock);
    if (sync) sync->irq_restore(flags);
}

/* 管道表与进程 FD 表共用 g_lock。调用方需持锁。 */
static void ssfl_pipe_ref_locked(int32_t id, int32_t end, int32_t delta)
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

static pagemap_t *ssfl_pagemap(void)
{
    thread_t *t = Schedule::this_thread();
    if (t && t->pagemap) return t->pagemap;
    proc_t *p = Schedule::this_proc();
    return p ? p->pagemap : nullptr;
}

static bool ssfl_copy_from_user(void *dst, uint64_t src, uint64_t len)
{
    if (len == 0) return true;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm || src == 0) return false;
    return VMM::UserAccess::CopyFromUser(pm, dst, (const void *)src, len);
}

static bool ssfl_copy_to_user(uint64_t dst, const void *src, uint64_t len)
{
    if (len == 0) return true;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm || dst == 0) return false;
    return VMM::UserAccess::CopyToUser(pm, dst, src, len);
}

static int32_t ssfl_user_cstr(char *dst, uint32_t cap, uint64_t uptr)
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

static inline uint64_t ssfl_now_ms(void)
{
    return (ssfl_time && ssfl_time->monotonic_ms) ? ssfl_time->monotonic_ms() : 0;
}

static inline uint64_t ssfl_rtc_unix(void)
{
    return (ssfl_rtc && ssfl_rtc->to_unix_time) ? (uint64_t)ssfl_rtc->to_unix_time() : 0;
}

static int32_t ssfl_cur_pid(void)
{
    proc_t *p = Schedule::this_proc();
    if (!p) return -1;
    return (int32_t)p->id;
}

/* 调用方必须持有 g_lock。 */
static ssfl_proc_state *ssfl_proc_find_locked(int32_t pid, bool create)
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
    ssfl_strcpy_cap(free_slot->cwd, sizeof(free_slot->cwd), "/mp");
    free_slot->cwd_len = (uint32_t)ssfl_strlen(free_slot->cwd);
    return free_slot;
}

static ssfl_fd_entry *ssfl_fd_locked(ssfl_proc_state *p, int32_t lfd)
{
    if (!p || lfd < 0 || lfd >= kMaxFd) return nullptr;
    ssfl_fd_entry *e = &p->fds[lfd];
    return e->used ? e : nullptr;
}

static int32_t ssfl_fd_alloc_locked(ssfl_proc_state *p, int32_t min_fd)
{
    int32_t start = min_fd < 3 ? 3 : min_fd;
    for (int32_t i = start; i < kMaxFd; i++) {
        if (!p->fds[i].used) return i;
    }
    return -1;
}

static void ssfl_get_cwd_copy(int32_t pid, char *out, uint32_t cap)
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

static void ssfl_meta_from_entry(const ssfl_fd_entry *e, ssfl_fd_meta *m)
{
    ssfl_memset(m, 0, sizeof(*m));
    m->is_dir = e->is_dir;
    m->sky_fd = e->sky_fd;
    m->flags = e->flags;
    m->dir_pos = e->dir_pos;
    m->pipe_id = e->pipe_id;
    m->pipe_end = e->pipe_end;
    m->kind = e->kind;
    m->vdir = e->vdir;
    ssfl_strcpy_cap(m->vpath, sizeof(m->vpath), e->path);
}

/* 取 fd 快照；虚拟设备与虚拟目录 sky_fd=-1 也算有效 fd。 */
static int32_t ssfl_fd_snapshot(int32_t lfd, ssfl_fd_meta *out)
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

static int32_t ssfl_fd_lookup(int32_t lfd, int32_t *sky_fd_out, bool *is_dir_out)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return rc;
    if (sky_fd_out) *sky_fd_out = m.sky_fd;
    if (is_dir_out) *is_dir_out = m.is_dir != 0;
    return 0;
}

static int32_t ssfl_proc_fd_meta(int32_t target_fd, ssfl_fd_meta *out)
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

static int32_t ssfl_alloc_fd_meta(const ssfl_fd_meta *m, uint32_t flags, int32_t *out_fd)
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
    e->kind = m->kind;
    e->vdir = m->vdir;
    ssfl_strcpy_cap(e->path, sizeof(e->path), m->vpath);
    e->path_len = (uint32_t)ssfl_strlen(e->path);
    ssfl_unlock(fl);
    *out_fd = lfd;
    return 0;
}

static uint64_t ssfl_close_common(uint64_t fd_raw);

static uint64_t ssfl_pipe_common(uint64_t pipefd_uptr, uint64_t flags_raw)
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

/* "/mp" 本身查挂载表/开目录要补尾斜杠；子路径保持原样。 */
static void ssfl_root_slash(char *path, uint32_t cap)
{
    size_t len = ssfl_strlen(path);
    bool second = false;
    for (size_t i = 1; i < len; i++) {
        if (path[i] == '/') { second = true; break; }
    }
    if (!second && len + 1u < cap) {
        path[len] = '/';
        path[len + 1u] = '\0';
    }
}

static int32_t ssfl_norm_rc(int32_t rc)
{
    if (rc > 0) return -rc;
    return rc;
}

/* VFS 解析路径所属挂载点，按 fstype 自动选择 SkyExt4 / SkyFAT 后端。 */
static uint32_t ssfl_fs_fstype(const char *rpath)
{
    if (!ssfl_vfs || !rpath) return KMOD_VFS_FST_EXT4;
    char p[kPathMax];
    ssfl_strcpy_cap(p, sizeof(p), rpath);
    ssfl_root_slash(p, sizeof(p));
    kmod_vfs_mount_info_t info;
    ssfl_memset(&info, 0, sizeof(info));
    info.version = KMOD_VFS_MOUNT_INFO_VERSION;
    info.size = (uint32_t)sizeof(kmod_vfs_mount_info_t);
    if (ssfl_vfs->resolve(p, &info) == 0 && info.fstype != KMOD_VFS_FST_UNKNOWN)
        return info.fstype;
    return KMOD_VFS_FST_EXT4;
}

constexpr size_t kDirStoreSize =
    sizeof(ext4_dir) > sizeof(SkyFatDir) ? sizeof(ext4_dir) : sizeof(SkyFatDir);

static int32_t ssfl_fs_dir_open_raw(void *store, const char *rpath,
                                    uint32_t *fst_out)
{
    if (!store || !rpath) return -EINVAL;
    char p[kPathMax];
    ssfl_strcpy_cap(p, sizeof(p), rpath);
    ssfl_root_slash(p, sizeof(p));
    uint32_t fst = ssfl_fs_fstype(p);
    if (fst_out) *fst_out = fst;
    int32_t rc;
    if (fst == KMOD_VFS_FST_FATFS)
        rc = fatfs_dir_open((SkyFatDir *)store, p);
    else
        rc = ext4_dir_open((ext4_dir *)store, p);
    return ssfl_norm_rc(rc);
}

static int32_t ssfl_fs_dir_close_raw(void *store, uint32_t fst)
{
    if (!store) return -EINVAL;
    int32_t rc;
    if (fst == KMOD_VFS_FST_FATFS)
        rc = fatfs_dir_close((SkyFatDir *)store);
    else
        rc = ext4_dir_close((ext4_dir *)store);
    return ssfl_norm_rc(rc);
}

/* 读取下一条目录项；name 由调用方提供缓冲区，空项以 nlen==0 返回。 */
static bool ssfl_fs_dir_next_raw(void *store, uint32_t fst, char *name,
                                 size_t cap, size_t *nlen, uint64_t *ino,
                                 uint8_t *dtype)
{
    if (!store || !name || cap == 0 || !nlen || !ino || !dtype) return false;
    *nlen = 0;
    *ino = 0;
    *dtype = 0;
    if (fst == KMOD_VFS_FST_FATFS) {
        const SkyFatDirEntry *de = fatfs_dir_next((SkyFatDir *)store);
        if (!de) return false;
        size_t n = 0;
        while (n < 255u && de->name[n]) n++;
        if (de->name_length > 0 && (size_t)de->name_length < n)
            n = de->name_length;
        if (n + 1u > cap) n = cap - 1u;
        ssfl_memcpy(name, de->name, n);
        name[n] = '\0';
        *nlen = n;
        *ino = de->slot_offset + 1u;
        *dtype = (de->attr & 0x10u) ? 4u : 8u;
        return true;
    }
    const ext4_direntry *de = ext4_dir_entry_next((ext4_dir *)store);
    if (!de) return false;
    *ino = (uint64_t)de->inode;
    if (de->inode == 0 || de->name_length == 0) {
        name[0] = '\0';
        *nlen = 0;
        return true;
    }
    size_t n = 0;
    while (n < (size_t)de->name_length && n < 255u && de->name[n]) n++;
    if (n + 1u > cap) n = cap - 1u;
    ssfl_memcpy(name, de->name, n);
    name[n] = '\0';
    *nlen = n;
    if (de->inode_type == EXT4_DE_DIR) *dtype = 4;
    else if (de->inode_type == EXT4_DE_REG_FILE) *dtype = 8;
    else if (de->inode_type == EXT4_DE_SYMLINK) *dtype = 10;
    return true;
}

static int32_t ssfl_real_dir_exists(const char *rpath)
{
    if (!rpath || rpath[0] != '/') return -ENOENT;
    alignas(16) uint8_t store[kDirStoreSize];
    ssfl_memset(store, 0, sizeof(store));
    uint32_t fst = KMOD_VFS_FST_EXT4;
    int32_t rc = ssfl_fs_dir_open_raw(store, rpath, &fst);
    if (rc != 0) return rc;
    ssfl_fs_dir_close_raw(store, fst);
    return 0;
}

static int32_t ssfl_fs_dir_mk_rpath(const char *rpath)
{
    if (!rpath || rpath[0] != '/') return -ENOENT;
    char p[kPathMax];
    ssfl_strcpy_cap(p, sizeof(p), rpath);
    ssfl_root_slash(p, sizeof(p));
    uint32_t fst = ssfl_fs_fstype(p);
    int32_t rc;
    if (fst == KMOD_VFS_FST_FATFS)
        rc = fatfs_dir_mk(p);
    else
        rc = ext4_dir_mk(p);
    return ssfl_norm_rc(rc);
}

static int32_t ssfl_tmp_ensure(void)
{
    if (ssfl_real_dir_exists(kSsflTmpBacking) == 0) return 0;
    int32_t rc = ssfl_fs_dir_mk_rpath(kSsflTmpBacking);
    if (rc == 0) return 0;
    if (ssfl_real_dir_exists(kSsflTmpBacking) == 0) return 0;
    return rc;
}

/* 虚拟路径 -> 真实 VFS 路径；只有 /mp 与 /tmp 两个挂载映射。 */
static int32_t ssfl_vpath_to_rpath(const char *vpath, char *out, uint32_t cap)
{
    if (!vpath || !out || cap == 0) return -EINVAL;
    if (ssfl_streq(vpath, "/mp") || ssfl_has_prefix(vpath, "/mp/")) {
        size_t len = ssfl_strlen(vpath);
        if (len + 1u > cap) return -ENAMETOOLONG;
        ssfl_memcpy(out, vpath, len + 1u);
        return 0;
    }
    if (ssfl_streq(vpath, "/tmp")) {
        int32_t rc = ssfl_tmp_ensure();
        if (rc < 0) return rc;
        size_t len = ssfl_strlen(kSsflTmpBacking);
        if (len + 1u > cap) return -ENAMETOOLONG;
        ssfl_memcpy(out, kSsflTmpBacking, len + 1u);
        return 0;
    }
    if (ssfl_has_prefix(vpath, "/tmp/")) {
        int32_t rc = ssfl_tmp_ensure();
        if (rc < 0) return rc;
        size_t blen = ssfl_strlen(kSsflTmpBacking);
        size_t slen = ssfl_strlen(vpath + 4); /* vpath+4 以 '/' 开头 */
        if (blen + slen + 1u > cap) return -ENAMETOOLONG;
        ssfl_memcpy(out, kSsflTmpBacking, blen);
        ssfl_memcpy(out + blen, vpath + 4, slen + 1u);
        return 0;
    }
    return -EINVAL;
}

/* 规范化绝对虚拟路径：折叠 //、.、..；越界返回 -ENAMETOOLONG。 */
static int32_t ssfl_normalize_vpath(const char *in, char *out, uint32_t cap)
{
    if (!in || !out || cap == 0) return -EINVAL;
    if (in[0] != '/') return -EINVAL;
    uint16_t seg_off[64];
    uint16_t seg_len[64];
    int32_t nseg = 0;
    uint32_t i = 0;
    while (in[i]) {
        while (in[i] == '/') i++;
        if (!in[i]) break;
        uint32_t j = i;
        while (in[j] && in[j] != '/') j++;
        uint32_t len = j - i;
        if (len == 1u && in[i] == '.') {
            /* 跳过 */
        } else if (len == 2u && in[i] == '.' && in[i + 1u] == '.') {
            if (nseg > 0) nseg--;
        } else {
            if (len > 255u || nseg >= 64) return -ENAMETOOLONG;
            seg_off[nseg] = (uint16_t)i;
            seg_len[nseg] = (uint16_t)len;
            nseg++;
        }
        i = j;
    }
    if (nseg == 0) {
        if (cap < 2u) return -ENAMETOOLONG;
        out[0] = '/';
        out[1] = '\0';
        return 0;
    }
    uint32_t pos = 0;
    for (int32_t k = 0; k < nseg; k++) {
        if (pos + 1u + seg_len[k] + 1u > cap) return -ENAMETOOLONG;
        out[pos++] = '/';
        ssfl_memcpy(out + pos, in + seg_off[k], seg_len[k]);
        pos += seg_len[k];
    }
    out[pos] = '\0';
    return 0;
}

static int32_t ssfl_classify_vpath(const char *vpath, ssfl_path_info *pi)
{
    if (!vpath || !pi) return -EINVAL;
    ssfl_memset(pi, 0, sizeof(*pi));
    ssfl_strcpy_cap(pi->vpath, sizeof(pi->vpath), vpath);
    pi->kind = SSFL_VK_NONE;
    if (ssfl_streq(vpath, "/")) {
        pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_ROOT; return 0;
    }
    if (ssfl_streq(vpath, "/dev")) {
        pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_DEV; return 0;
    }
    if (ssfl_streq(vpath, "/dev/null")) { pi->kind = SSFL_VK_DEV_NULL; return 0; }
    if (ssfl_streq(vpath, "/dev/zero")) { pi->kind = SSFL_VK_DEV_ZERO; return 0; }
    if (ssfl_streq(vpath, "/dev/urandom") || ssfl_streq(vpath, "/dev/random")) {
        pi->kind = SSFL_VK_DEV_URANDOM; return 0;
    }
    if (ssfl_streq(vpath, "/proc") || ssfl_has_prefix(vpath, "/proc/")) {
        if (ssfl_streq(vpath, "/proc")) {
            pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_PROC; return 0;
        }
        if (ssfl_streq(vpath, "/proc/self")) {
            pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_PROC_SELF; return 0;
        }
        if (ssfl_streq(vpath, "/proc/self/fd")) {
            pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_PROC_FD; return 0;
        }
        if (ssfl_streq(vpath, "/proc/self/cwd")) {
            pi->kind = SSFL_VK_PROC_CWD_LINK; return 0;
        }
        if (ssfl_has_prefix(vpath, "/proc/self/fd/")) {
            const char *s = vpath + 14; /* strlen("/proc/self/fd/") */
            int32_t n = 0;
            bool any = false;
            while (*s) {
                if (*s < '0' || *s > '9') return -ENOENT;
                any = true;
                if (n > 100000) return -ENOENT;
                n = n * 10 + (*s - '0');
                s++;
            }
            if (!any) return -ENOENT;
            pi->kind = SSFL_VK_PROC_FD_LINK;
            pi->proc_fd = n;
            return 0;
        }
        return -ENOENT;
    }
    if (ssfl_streq(vpath, "/tmp") || ssfl_has_prefix(vpath, "/tmp/") ||
        ssfl_streq(vpath, "/mp") || ssfl_has_prefix(vpath, "/mp/")) {
        pi->kind = SSFL_VK_REAL;
        return ssfl_vpath_to_rpath(vpath, pi->rpath, sizeof(pi->rpath));
    }
    return -ENOENT;
}

static int32_t ssfl_resolve_info(uint64_t upath, int32_t dirfd, ssfl_path_info *pi)
{
    if (!pi) return -EINVAL;
    char raw[kPathMax];
    int32_t rc = ssfl_user_cstr(raw, sizeof(raw), upath);
    if (rc < 0) return rc;
    if (raw[0] == '\0') return -ENOENT;

    char combined[kPathMax * 2u + 2u];
    if (raw[0] == '/') {
        size_t rlen = ssfl_strlen(raw);
        if (rlen + 1u > sizeof(combined)) return -ENAMETOOLONG;
        ssfl_memcpy(combined, raw, rlen + 1u);
    } else {
        char base[kPathMax];
        if (dirfd == kAT_FDCWD) {
            ssfl_get_cwd_copy(ssfl_cur_pid(), base, sizeof(base));
        } else {
            ssfl_fd_meta dir_meta;
            rc = ssfl_fd_snapshot(dirfd, &dir_meta);
            if (rc < 0) return rc;
            if (!dir_meta.is_dir) return -ENOTDIR;
            ssfl_strcpy_cap(base, sizeof(base), dir_meta.vpath);
        }
        size_t blen = ssfl_strlen(base);
        size_t rlen = ssfl_strlen(raw);
        if (blen + 1u + rlen + 1u > sizeof(combined)) return -ENAMETOOLONG;
        ssfl_memcpy(combined, base, blen);
        size_t pos = blen;
        if (pos == 0 || combined[pos - 1u] != '/') combined[pos++] = '/';
        ssfl_memcpy(combined + pos, raw, rlen + 1u);
    }
    char norm[kPathMax];
    rc = ssfl_normalize_vpath(combined, norm, sizeof(norm));
    if (rc < 0) return rc;
    return ssfl_classify_vpath(norm, pi);
}

static bool ssfl_vinfo_is_dir(const ssfl_path_info *pi)
{
    return pi && pi->kind == SSFL_VK_VDIR;
}

static uint64_t ssfl_hash_path(const char *s)
{
    uint64_t h = 1469598103934665603ull;
    if (!s) s = "";
    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 1099511628211ull;
    }
    return h ? h : 1u;
}

static void ssfl_fill_stat_full(ssfl_stat *st, uint32_t mode, int64_t size,
                                uint64_t ino, uint64_t nlink, uint64_t rdev)
{
    ssfl_memset(st, 0, sizeof(*st));
    st->st_dev = 0x5353464Dull;
    st->st_ino = ino ? ino : 1u;
    st->st_nlink = nlink ? nlink : 1u;
    st->st_mode = mode;
    st->st_uid = 0u;
    st->st_gid = 0u;
    st->st_rdev = rdev;
    st->st_size = size;
    st->st_blksize = 4096;
    st->st_blocks = (size + 511) / 512;
}

static void ssfl_dev_stat(const char *vpath, uint8_t kind, ssfl_stat *st)
{
    uint64_t minor = 3u;
    if (kind == SSFL_VK_DEV_ZERO) minor = 5u;
    else if (kind == SSFL_VK_DEV_URANDOM) minor = 9u;
    ssfl_fill_stat_full(st, kS_IFCHR | 0666u, 0,
                        ssfl_hash_path(vpath), 1u, (1ull << 8) | minor);
}

/* 按挂载点文件系统类型取真实元数据；ext4 与 FAT 字段归一化为 Linux stat。 */
static int32_t ssfl_fs_stat_rpath(const char *rpath, bool follow, ssfl_stat *st)
{
    if (!rpath || rpath[0] != '/') return -ENOENT;
    uint32_t fst = ssfl_fs_fstype(rpath);
    if (fst == KMOD_VFS_FST_FATFS) {
        SkyFatStat fs;
        ssfl_memset(&fs, 0, sizeof(fs));
        int32_t rc = ssfl_norm_rc(fatfs_stat(rpath, &fs));
        if (rc < 0) return rc;
        uint32_t mode = (fs.is_dir ? (kS_IFDIR | 0755u) : (kS_IFREG | 0644u));
        ssfl_fill_stat_full(st, mode, (int64_t)fs.size,
                            ssfl_hash_path(rpath), fs.is_dir ? 2u : 1u, 0);
        st->st_atime = fs.atime;
        st->st_mtime = fs.mtime;
        st->st_ctime = fs.ctime;
        return 0;
    }
    SkyExt4Stat es;
    ssfl_memset(&es, 0, sizeof(es));
    int32_t rc = ssfl_norm_rc(ext4_stat(rpath, &es, follow ? 1 : 0));
    if (rc < 0) return rc;
    ssfl_fill_stat_full(st, es.mode, (int64_t)es.size,
                        es.inode ? (uint64_t)es.inode : 1u,
                        es.links ? (uint64_t)es.links : 1u, 0);
    st->st_uid = es.uid;
    st->st_gid = es.gid;
    st->st_blocks = es.blocks512;
    st->st_atime = es.atime;
    st->st_mtime = es.mtime;
    st->st_ctime = es.ctime;
    return 0;
}

static int32_t ssfl_stat_from_meta(const ssfl_fd_meta *m, ssfl_stat *st)
{
    if (m->kind == SSFL_VK_VDIR) {
        ssfl_fill_stat_full(st, kS_IFDIR | 0755u, 0,
                            ssfl_hash_path(m->vpath), 2u, 0);
        return 0;
    }
    if (m->kind == SSFL_VK_DEV_NULL || m->kind == SSFL_VK_DEV_ZERO ||
        m->kind == SSFL_VK_DEV_URANDOM) {
        ssfl_dev_stat(m->vpath, m->kind, st);
        return 0;
    }
    if (m->kind == SSFL_VK_REAL) {
        char rp[kPathMax];
        if (ssfl_vpath_to_rpath(m->vpath, rp, sizeof(rp)) == 0) {
            int32_t rc = ssfl_fs_stat_rpath(rp, true, st);
            if (rc == 0) return 0;
            if (!m->is_dir && m->sky_fd >= 0) {
                uint64_t sz = 0;
                int32_t sr = ssfl_vfs->file_size(m->sky_fd, &sz);
                if (sr == 0) {
                    ssfl_fill_stat_full(st, kS_IFREG | 0644u, (int64_t)sz,
                                        ssfl_hash_path(m->vpath), 1u, 0);
                    return 0;
                }
            }
            return rc;
        }
        if (m->is_dir) {
            ssfl_fill_stat_full(st, kS_IFDIR | 0755u, 0,
                                ssfl_hash_path(m->vpath), 2u, 0);
            return 0;
        }
        uint64_t sz = 0;
        int32_t rc = ssfl_vfs->file_size(m->sky_fd, &sz);
        if (rc < 0) return rc;
        if (rc > 0) return -rc;
        ssfl_fill_stat_full(st, kS_IFREG | 0644u, (int64_t)sz,
                            ssfl_hash_path(m->vpath), 1u, 0);
        return 0;
    }
    return -EBADF;
}

static int32_t ssfl_stat_from_pathinfo(const ssfl_path_info *pi, bool follow,
                                       ssfl_stat *st)
{
    if (pi->kind == SSFL_VK_VDIR) {
        ssfl_fill_stat_full(st, kS_IFDIR | 0755u, 0,
                            ssfl_hash_path(pi->vpath), 2u, 0);
        return 0;
    }
    if (pi->kind == SSFL_VK_DEV_NULL || pi->kind == SSFL_VK_DEV_ZERO ||
        pi->kind == SSFL_VK_DEV_URANDOM) {
        ssfl_dev_stat(pi->vpath, pi->kind, st);
        return 0;
    }
    if (pi->kind == SSFL_VK_REAL) {
        int32_t rc = ssfl_fs_stat_rpath(pi->rpath, follow, st);
        if (rc == 0) return 0;
        /* 旧挂载适配器若没有元数据接口，退回按目录/文件大小合成。 */
        if (ssfl_real_dir_exists(pi->rpath) == 0) {
            ssfl_fill_stat_full(st, kS_IFDIR | 0755u, 0,
                                ssfl_hash_path(pi->vpath), 2u, 0);
            return 0;
        }
        return rc;
    }
    return -ENOENT;
}

static int32_t ssfl_open_common(uint64_t upath, int32_t dirfd, uint64_t flags,
                                uint64_t mode)
{
    (void)mode;
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return rc;
    uint32_t uflags = (uint32_t)flags;
    bool want_write = (uflags & kLinuxO_ACCMODE) != 0;
    bool create_trunc = (uflags & (kLinuxO_CREAT | kLinuxO_TRUNC)) != 0;

    if (pi.kind == SSFL_VK_VDIR) {
        if (want_write || create_trunc) return -EISDIR;
        ssfl_fd_meta m;
        ssfl_memset(&m, 0, sizeof(m));
        m.is_dir = 1; m.sky_fd = -1; m.kind = SSFL_VK_VDIR; m.vdir = pi.vdir;
        ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
        return rc < 0 ? rc : lfd;
    }
    if (pi.kind == SSFL_VK_DEV_NULL || pi.kind == SSFL_VK_DEV_ZERO ||
        pi.kind == SSFL_VK_DEV_URANDOM) {
        if (uflags & kLinuxO_DIRECTORY) return -ENOTDIR;
        ssfl_fd_meta m;
        ssfl_memset(&m, 0, sizeof(m));
        m.is_dir = 0; m.sky_fd = -1; m.kind = pi.kind; m.vdir = SSFL_VD_NONE;
        ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
        return rc < 0 ? rc : lfd;
    }
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        if (rc < 0) return rc;
        if ((uflags & kLinuxO_DIRECTORY) && !tm.is_dir) return -ENOTDIR;
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&tm, tm.flags, &lfd);
        return rc < 0 ? rc : lfd;
    }
    if (pi.kind == SSFL_VK_PROC_CWD_LINK) {
        if (want_write || create_trunc) return -EISDIR;
        char cwd[kPathMax];
        ssfl_get_cwd_copy(ssfl_cur_pid(), cwd, sizeof(cwd));
        ssfl_path_info ti;
        rc = ssfl_classify_vpath(cwd, &ti);
        if (rc < 0) return rc;
        if (!ssfl_vinfo_is_dir(&ti) && ti.kind != SSFL_VK_REAL) return -ENOTDIR;
        if (ti.kind == SSFL_VK_REAL && ssfl_real_dir_exists(ti.rpath) != 0)
            return -ENOTDIR;
        ssfl_fd_meta m;
        ssfl_memset(&m, 0, sizeof(m));
        m.is_dir = 1; m.sky_fd = -1;
        m.kind = ti.kind; m.vdir = ti.vdir;
        ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), ti.vpath);
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
        return rc < 0 ? rc : lfd;
    }
    if (pi.kind != SSFL_VK_REAL) return -ENOENT;

    bool force_dir = (uflags & kLinuxO_DIRECTORY) != 0;
    if (force_dir) {
        rc = ssfl_real_dir_exists(pi.rpath);
        if (rc == 0) {
            ssfl_fd_meta m;
            ssfl_memset(&m, 0, sizeof(m));
            m.is_dir = 1; m.sky_fd = -1; m.kind = SSFL_VK_REAL;
            ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
            int32_t lfd = -1;
            rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
            return rc < 0 ? rc : lfd;
        }
        int32_t sk = -1;
        int32_t fr = ssfl_vfs->open(pi.rpath, KMOD_VFS_O_RDONLY, &sk);
        if (fr == 0) {
            ssfl_vfs->close(sk);
            return -ENOTDIR;
        }
        return rc;
    }

    uint32_t vflags = uflags & kVfsFlagMask;
    int32_t sky_fd = -1;
    rc = ssfl_vfs->open(pi.rpath, vflags, &sky_fd);
    if (rc == 0) {
        ssfl_fd_meta m;
        ssfl_memset(&m, 0, sizeof(m));
        m.is_dir = 0; m.sky_fd = sky_fd; m.kind = SSFL_VK_REAL;
        ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
        if (rc < 0) ssfl_vfs->close(sky_fd);
        return rc < 0 ? rc : lfd;
    }
    int32_t open_err = rc < 0 ? (rc > -4096 ? rc : -EIO) : -rc;
    if (!want_write && !create_trunc) {
        if (ssfl_real_dir_exists(pi.rpath) == 0) {
            ssfl_fd_meta m;
            ssfl_memset(&m, 0, sizeof(m));
            m.is_dir = 1; m.sky_fd = -1; m.kind = SSFL_VK_REAL;
            ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
            int32_t lfd = -1;
            rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
            return rc < 0 ? rc : lfd;
        }
    }
    return open_err;
}

static uint64_t ssfl_close_common(uint64_t fd_raw)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 0) return (uint64_t)(int64_t)-EBADF;
    if (lfd < 3) return 0; /* 标准流为虚拟句柄，close 不报错 */
    if (lfd >= kMaxFd) return (uint64_t)(int64_t)-EBADF;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;

    int32_t sky_fd = -1;
    bool close_sky = false;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_fd_entry *e = ssfl_fd_locked(p, lfd);
    if (!e) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EBADF;
    }
    if (e->kind == SSFL_VK_REAL && !e->is_dir && e->sky_fd >= 0) {
        sky_fd = e->sky_fd;
        bool other = false;
        for (int32_t i = 3; i < kMaxFd; i++) {
            if (i == lfd) continue;
            ssfl_fd_entry *o = &p->fds[i];
            if (o->used && o->kind == SSFL_VK_REAL && !o->is_dir &&
                o->sky_fd == sky_fd) {
                other = true; break;
            }
        }
        close_sky = !other;
    }
    if (e->kind == SSFL_VK_PIPE)
        ssfl_pipe_ref_locked(e->pipe_id, e->pipe_end, -1);
    ssfl_memset(e, 0, sizeof(*e));
    ssfl_unlock(fl);
    if (close_sky) ssfl_vfs->close(sky_fd);
    return 0;
}

static uint64_t ssfl_pipe_read_common(const ssfl_fd_meta *m, uint64_t ubuf,
                                      uint64_t count)
{
    if (m->pipe_end != 0) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return 0;
    uint8_t kbuf[256];
    uint64_t done = 0;
    while (done < count) {
        uint64_t want = count - done;
        if (want > sizeof(kbuf)) want = sizeof(kbuf);
        uint64_t got = 0;
        for (;;) {
            uint64_t fl = ssfl_lock();
            ssfl_pipe *pp = (m->pipe_id >= 0 && m->pipe_id < kMaxPipes)
                            ? &g_pipes[m->pipe_id] : nullptr;
            if (!pp || !pp->used) {
                ssfl_unlock(fl);
                return done > 0 ? done : (uint64_t)(int64_t)-EBADF;
            }
            if (pp->count > 0) {
                while (got < want && pp->count > 0) {
                    kbuf[got++] = pp->data[pp->head];
                    pp->head = (pp->head + 1u) % kPipeBufSize;
                    pp->count--;
                }
                ssfl_unlock(fl);
                break;
            }
            if (pp->writers <= 0) {
                ssfl_unlock(fl);
                if (done == 0) return 0;
                return done;
            }
            bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0;
            ssfl_unlock(fl);
            if (nonblock) return done > 0 ? done : (uint64_t)(int64_t)-EAGAIN;
            Schedule::Yield();
        }
        if (!ssfl_copy_to_user(ubuf + done, kbuf, got))
            return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
        done += got;
        if (got < want) break;
    }
    return done;
}

static uint64_t ssfl_pipe_write_common(const ssfl_fd_meta *m, uint64_t ubuf,
                                       uint64_t count)
{
    if (m->pipe_end != 1) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return 0;
    uint8_t kbuf[256];
    uint64_t done = 0;
    while (done < count) {
        uint64_t want = count - done;
        if (want > sizeof(kbuf)) want = sizeof(kbuf);
        if (!ssfl_copy_from_user(kbuf, ubuf + done, want))
            return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
        uint64_t put = 0;
        for (;;) {
            uint64_t fl = ssfl_lock();
            ssfl_pipe *pp = (m->pipe_id >= 0 && m->pipe_id < kMaxPipes)
                            ? &g_pipes[m->pipe_id] : nullptr;
            if (!pp || !pp->used || pp->readers <= 0) {
                ssfl_unlock(fl);
                return done > 0 ? done : (uint64_t)(int64_t)-EPIPE;
            }
            while (put < want && pp->count < kPipeBufSize) {
                pp->data[pp->tail] = kbuf[put++];
                pp->tail = (pp->tail + 1u) % kPipeBufSize;
                pp->count++;
            }
            if (put > 0) {
                ssfl_unlock(fl);
                break;
            }
            bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0;
            ssfl_unlock(fl);
            if (nonblock) return done > 0 ? done : (uint64_t)(int64_t)-EAGAIN;
            Schedule::Yield();
        }
        done += put;
        if (put < want) break;
    }
    return done;
}


static uint64_t ssfl_read_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd == 0) return 0; /* 虚拟标准输入：无输入源，返回 EOF */
    if (lfd < 3) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return 0;

    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EISDIR;

    if (m.kind == SSFL_VK_PIPE) return ssfl_pipe_read_common(&m, ubuf, count);
    if (m.kind == SSFL_VK_DEV_NULL) return 0;
    if (m.kind == SSFL_VK_DEV_ZERO) {
        uint8_t zeros[256];
        ssfl_memset(zeros, 0, sizeof(zeros));
        uint64_t done = 0;
        while (done < count) {
            uint64_t chunk = count - done;
            if (chunk > sizeof(zeros)) chunk = sizeof(zeros);
            if (!ssfl_copy_to_user(ubuf + done, zeros, chunk))
                return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
            done += chunk;
        }
        return done;
    }
    if (m.kind == SSFL_VK_DEV_URANDOM) {
        uint8_t kbuf[256];
        uint64_t done = 0;
        while (done < count) {
            uint64_t chunk = count - done;
            if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
            KmodSeatRandomFill(kbuf, chunk);
            if (!ssfl_copy_to_user(ubuf + done, kbuf, chunk))
                return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
            done += chunk;
        }
        return done;
    }
    if (m.kind != SSFL_VK_REAL || m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;

    uint8_t kbuf[512];
    uint64_t total = 0;
    while (total < count) {
        uint64_t want = count - total;
        if (want > sizeof(kbuf)) want = sizeof(kbuf);
        uint64_t got = 0;
        rc = ssfl_vfs->read(m.sky_fd, kbuf, want, &got);
        if (rc < 0) return total > 0 ? total : (uint64_t)(int64_t)rc;
        if (rc > 0) return total > 0 ? total : (uint64_t)(int64_t)-rc;
        if (got == 0) break;
        if (!ssfl_copy_to_user(ubuf + total, kbuf, got))
            return total > 0 ? total : (uint64_t)(int64_t)-EFAULT;
        total += got;
        if (got < want) break;
    }
    return total;
}

static uint64_t ssfl_write_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd == 1 || lfd == 2) {
        uint8_t kbuf[128];
        uint64_t done = 0;
        while (done < count) {
            uint64_t want = count - done;
            if (want > sizeof(kbuf)) want = sizeof(kbuf);
            if (!ssfl_copy_from_user(kbuf, ubuf + done, want))
                return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
            for (uint64_t i = 0; i < want; i++) Serial::_Write((char)kbuf[i]);
            done += want;
        }
        return count;
    }
    if (lfd == 0 || lfd < 0) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return 0;

    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EBADF;
    if (m.kind == SSFL_VK_PIPE) return ssfl_pipe_write_common(&m, ubuf, count);
    if (m.kind == SSFL_VK_DEV_NULL || m.kind == SSFL_VK_DEV_ZERO ||
        m.kind == SSFL_VK_DEV_URANDOM) {
        return count;
    }
    if (m.kind != SSFL_VK_REAL || m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;

    uint8_t kbuf[512];
    uint64_t total = 0;
    while (total < count) {
        uint64_t want = count - total;
        if (want > sizeof(kbuf)) want = sizeof(kbuf);
        if (!ssfl_copy_from_user(kbuf, ubuf + total, want))
            return total > 0 ? total : (uint64_t)(int64_t)-EFAULT;
        uint64_t wrote = 0;
        rc = ssfl_vfs->write(m.sky_fd, kbuf, want, &wrote);
        if (rc < 0) return total > 0 ? total : (uint64_t)(int64_t)rc;
        if (rc > 0) return total > 0 ? total : (uint64_t)(int64_t)-rc;
        total += wrote;
        if (wrote < want) break;
    }
    return total;
}

static uint64_t ssfl_pread_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count,
                                  uint64_t offset)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-ESPIPE;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EISDIR;
    if (m.kind != SSFL_VK_REAL) return ssfl_read_common(fd_raw, ubuf, count);
    if (m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;
    uint64_t saved = 0;
    rc = ssfl_vfs->seek(m.sky_fd, 0, KMOD_VFS_SEEK_CUR, &saved);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_vfs->seek(m.sky_fd, offset, KMOD_VFS_SEEK_SET, &saved);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    uint64_t res = ssfl_read_common(fd_raw, ubuf, count);
    uint64_t tmp = 0;
    ssfl_vfs->seek(m.sky_fd, saved, KMOD_VFS_SEEK_SET, &tmp);
    return res;
}

static uint64_t ssfl_pwrite_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count,
                                   uint64_t offset)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-ESPIPE;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EBADF;
    if (m.kind != SSFL_VK_REAL) return ssfl_write_common(fd_raw, ubuf, count);
    if (m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;
    uint64_t saved = 0;
    rc = ssfl_vfs->seek(m.sky_fd, 0, KMOD_VFS_SEEK_CUR, &saved);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_vfs->seek(m.sky_fd, offset, KMOD_VFS_SEEK_SET, &saved);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    uint64_t res = ssfl_write_common(fd_raw, ubuf, count);
    uint64_t tmp = 0;
    ssfl_vfs->seek(m.sky_fd, saved, KMOD_VFS_SEEK_SET, &tmp);
    return res;
}

static uint64_t ssfl_lseek_common(uint64_t fd_raw, int64_t offset, uint64_t whence)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-ESPIPE;
    if (whence > 2u) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EINVAL;
    if (m.kind != SSFL_VK_REAL) return 0;
    if (m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;
    uint64_t cur = 0;
    rc = ssfl_vfs->seek(m.sky_fd, 0, KMOD_VFS_SEEK_CUR, &cur);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    int64_t target = offset;
    if (whence == 1u) {
        target = (int64_t)cur + offset;
    } else if (whence == 2u) {
        uint64_t sz = 0;
        rc = ssfl_vfs->file_size(m.sky_fd, &sz);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        target = (int64_t)sz + offset;
    }
    if (target < 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t pos = 0;
    rc = ssfl_vfs->seek(m.sky_fd, (uint64_t)target, KMOD_VFS_SEEK_SET, &pos);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    return pos;
}

static uint64_t ssfl_fstat_common(uint64_t fd_raw, uint64_t ubuf)
{
    int32_t lfd = (int32_t)fd_raw;
    ssfl_stat st;
    if (lfd >= 0 && lfd < 3) {
        ssfl_fill_stat_full(&st, kS_IFCHR | 0666u, 0, 0x1000u + (uint64_t)lfd, 1u, 0);
        if (!ssfl_copy_to_user(ubuf, &st, sizeof(st)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_stat_from_meta(&m, &st);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!ssfl_copy_to_user(ubuf, &st, sizeof(st)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static int32_t ssfl_stat_path_internal(uint64_t upath, int32_t dirfd,
                                       bool follow, ssfl_stat *st)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return rc;
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        if (rc < 0) return rc;
        if (!follow) {
            size_t len = ssfl_strlen(tm.vpath);
            ssfl_fill_stat_full(st, kS_IFLNK | 0777u, (int64_t)len,
                                ssfl_hash_path(pi.vpath), 1u, 0);
            return 0;
        }
        return ssfl_stat_from_meta(&tm, st);
    }
    if (pi.kind == SSFL_VK_PROC_CWD_LINK) {
        char cwd[kPathMax];
        ssfl_get_cwd_copy(ssfl_cur_pid(), cwd, sizeof(cwd));
        if (!follow) {
            size_t len = ssfl_strlen(cwd);
            ssfl_fill_stat_full(st, kS_IFLNK | 0777u, (int64_t)len,
                                ssfl_hash_path(pi.vpath), 1u, 0);
            return 0;
        }
        ssfl_path_info ti;
        rc = ssfl_classify_vpath(cwd, &ti);
        if (rc < 0) return rc;
        return ssfl_stat_from_pathinfo(&ti, true, st);
    }
    return ssfl_stat_from_pathinfo(&pi, follow, st);
}

static uint64_t ssfl_stat_common(uint64_t upath, int32_t dirfd, uint64_t ubuf,
                                 bool follow)
{
    ssfl_stat st;
    int32_t rc = ssfl_stat_path_internal(upath, dirfd, follow, &st);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!ssfl_copy_to_user(ubuf, &st, sizeof(st)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static uint64_t ssfl_access_common(uint64_t upath, int32_t dirfd)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (pi.kind == SSFL_VK_VDIR || pi.kind == SSFL_VK_DEV_NULL ||
        pi.kind == SSFL_VK_DEV_ZERO || pi.kind == SSFL_VK_DEV_URANDOM ||
        pi.kind == SSFL_VK_PROC_CWD_LINK) {
        return 0;
    }
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        return rc < 0 ? (uint64_t)(int64_t)rc : 0;
    }
    if (pi.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-ENOENT;
    int32_t sky_fd = -1;
    rc = ssfl_vfs->open(pi.rpath, KMOD_VFS_O_RDONLY, &sky_fd);
    if (rc == 0) {
        ssfl_vfs->close(sky_fd);
        return 0;
    }
    if (ssfl_real_dir_exists(pi.rpath) == 0) return 0;
    return (uint64_t)(int64_t)-ENOENT;
}

static void ssfl_fdrec_fill(uint8_t *d, uint64_t ino, uint64_t off,
                            const char *name, size_t nlen, uint8_t dtype)
{
    uint32_t reclen = (uint32_t)((19u + nlen + 1u + 7u) & ~7u);
    ssfl_memset(d, 0, reclen);
    ssfl_wr64(d + 0, ino);
    ssfl_wr64(d + 8, off);
    ssfl_wr16(d + 16, (uint16_t)reclen);
    d[18] = dtype;
    for (size_t i = 0; i < nlen; i++) d[19 + i] = (uint8_t)name[i];
    d[19 + nlen] = 0;
}

static void ssfl_uint_name(uint32_t v, char *out, uint32_t cap)
{
    char tmp[12];
    int32_t n = 0;
    if (v == 0) { ssfl_strcpy_cap(out, cap, "0"); return; }
    while (v > 0 && n < 11) {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    uint32_t pos = 0;
    while (n > 0 && pos + 1u < cap) out[pos++] = tmp[--n];
    out[pos] = '\0';
}

/* 虚拟目录按索引生成目录项；proc/self/fd 动态扫描当前进程已打开 fd。 */
static bool ssfl_vdir_entry_at(uint8_t vdir, uint32_t idx, char *name,
                               uint32_t cap, uint8_t *dtype, uint64_t *ino)
{
    if (!name || cap == 0 || !dtype || !ino) return false;
    static const char *const kRootNames[] = {".", "..", "mp", "dev", "proc", "tmp"};
    static const uint64_t kRootInos[] = {0x30001u, 0x30000u, 0x30002u,
                                         0x30003u, 0x30004u, 0x30005u};
    static const char *const kDevNames[] = {".", "..", "null", "zero", "urandom"};
    static const uint8_t kDevTypes[] = {4, 4, 2, 2, 2};
    static const uint64_t kDevInos[] = {0x31001u, 0x31000u, 0x31002u,
                                        0x31003u, 0x31004u};
    static const char *const kProcNames[] = {".", "..", "self"};
    static const uint64_t kProcInos[] = {0x32001u, 0x32000u, 0x32002u};
    static const char *const kSelfNames[] = {".", "..", "fd", "cwd"};
    static const uint8_t kSelfTypes[] = {4, 4, 4, 10};
    static const uint64_t kSelfInos[] = {0x33001u, 0x33000u, 0x33002u, 0x33003u};
    if (vdir == SSFL_VD_ROOT) {
        if (idx >= 6u) return false;
        ssfl_strcpy_cap(name, cap, kRootNames[idx]);
        *dtype = 4; *ino = kRootInos[idx];
        return true;
    }
    if (vdir == SSFL_VD_DEV) {
        if (idx >= 5u) return false;
        ssfl_strcpy_cap(name, cap, kDevNames[idx]);
        *dtype = kDevTypes[idx]; *ino = kDevInos[idx];
        return true;
    }
    if (vdir == SSFL_VD_PROC) {
        if (idx >= 3u) return false;
        ssfl_strcpy_cap(name, cap, kProcNames[idx]);
        *dtype = 4; *ino = kProcInos[idx];
        return true;
    }
    if (vdir == SSFL_VD_PROC_SELF) {
        if (idx >= 4u) return false;
        ssfl_strcpy_cap(name, cap, kSelfNames[idx]);
        *dtype = kSelfTypes[idx]; *ino = kSelfInos[idx];
        return true;
    }
    if (vdir == SSFL_VD_PROC_FD) {
        if (idx == 0u) {
            ssfl_strcpy_cap(name, cap, ".");
            *dtype = 4; *ino = 0x34001u;
            return true;
        }
        if (idx == 1u) {
            ssfl_strcpy_cap(name, cap, "..");
            *dtype = 4; *ino = 0x34000u;
            return true;
        }
        int32_t pid = ssfl_cur_pid();
        if (pid < 0) return false;
        uint32_t want = idx - 2u;
        uint32_t seen = 0;
        int32_t found = -1;
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        if (p) {
            for (int32_t i = 3; i < kMaxFd; i++) {
                if (!p->fds[i].used) continue;
                if (seen == want) { found = i; break; }
                seen++;
            }
        }
        ssfl_unlock(fl);
        if (found < 0) return false;
        ssfl_uint_name((uint32_t)found, name, cap);
        *dtype = 10; *ino = 0x34100u + (uint64_t)found;
        return true;
    }
    return false;
}

static uint64_t ssfl_getdent_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return (uint64_t)(int64_t)-EINVAL;
    if (count > 65536u) count = 65536u;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;

    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!m.is_dir) return (uint64_t)(int64_t)-ENOTDIR;

    uint8_t *kbuf = (uint8_t *)kmalloc((size_t)count);
    if (!kbuf) return (uint64_t)(int64_t)-ENOMEM;
    uint64_t used = 0;
    uint32_t pos = m.dir_pos;

    if (m.kind == SSFL_VK_VDIR) {
        for (;;) {
            char name[32];
            uint8_t dtype = 0;
            uint64_t ino = 0;
            if (!ssfl_vdir_entry_at(m.vdir, pos, name, sizeof(name), &dtype, &ino))
                break;
            size_t nlen = ssfl_strlen(name);
            uint32_t reclen = (uint32_t)((19u + nlen + 1u + 7u) & ~7u);
            if (used + reclen > count) break;
            ssfl_fdrec_fill(kbuf + used, ino, used + reclen, name, nlen, dtype);
            used += reclen;
            pos++;
        }
    } else if (m.kind == SSFL_VK_REAL) {
        char rpath[kPathMax];
        rc = ssfl_vpath_to_rpath(m.vpath, rpath, sizeof(rpath));
        if (rc < 0) {
            kfree(kbuf);
            return (uint64_t)(int64_t)rc;
        }
        uint8_t *store = (uint8_t *)kmalloc(kDirStoreSize);
        if (!store) {
            kfree(kbuf);
            return (uint64_t)(int64_t)-ENOMEM;
        }
        ssfl_memset(store, 0, kDirStoreSize);
        uint32_t fst = KMOD_VFS_FST_EXT4;
        rc = ssfl_fs_dir_open_raw(store, rpath, &fst);
        if (rc != 0) {
            kfree(store);
            kfree(kbuf);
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
            uint32_t reclen = (uint32_t)((19u + nlen + 1u + 7u) & ~7u);
            if (used + reclen > count) break;
            ssfl_fdrec_fill(kbuf + used, ino, used + reclen, name, nlen, dtype);
            used += reclen;
            epos++;
        }
        ssfl_fs_dir_close_raw(store, fst);
        kfree(store);
        pos = epos;
    } else {
        kfree(kbuf);
        return (uint64_t)(int64_t)-ENOTDIR;
    }

    uint64_t fl2 = ssfl_lock();
    ssfl_proc_state *p2 = ssfl_proc_find_locked(pid, false);
    ssfl_fd_entry *e2 = ssfl_fd_locked(p2, lfd);
    if (e2 && e2->used && e2->is_dir) e2->dir_pos = pos;
    ssfl_unlock(fl2);
    if (used > 0 && !ssfl_copy_to_user(ubuf, kbuf, used)) {
        kfree(kbuf);
        return (uint64_t)(int64_t)-EFAULT;
    }
    kfree(kbuf);
    return used;
}

static uint64_t ssfl_mkdir_common(uint64_t upath, int32_t dirfd, uint64_t mode)
{
    (void)mode;
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (pi.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-EEXIST;
    if (ssfl_streq(pi.vpath, "/mp") || ssfl_streq(pi.vpath, "/tmp"))
        return (uint64_t)(int64_t)-EEXIST;
    rc = ssfl_fs_dir_mk_rpath(pi.rpath);
    if (rc == 0) return 0;
    return (uint64_t)(int64_t)rc;
}

static uint64_t ssfl_chdir_common(uint64_t upath)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, kAT_FDCWD, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    char target[kPathMax];
    ssfl_strcpy_cap(target, sizeof(target), pi.vpath);
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (!tm.is_dir) return (uint64_t)(int64_t)-ENOTDIR;
        ssfl_strcpy_cap(target, sizeof(target), tm.vpath);
    } else if (pi.kind == SSFL_VK_PROC_CWD_LINK) {
        char cwd[kPathMax];
        ssfl_get_cwd_copy(ssfl_cur_pid(), cwd, sizeof(cwd));
        ssfl_path_info ti;
        rc = ssfl_classify_vpath(cwd, &ti);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (!ssfl_vinfo_is_dir(&ti) &&
            !(ti.kind == SSFL_VK_REAL && ssfl_real_dir_exists(ti.rpath) == 0))
            return (uint64_t)(int64_t)-ENOTDIR;
        ssfl_strcpy_cap(target, sizeof(target), ti.vpath);
    } else if (pi.kind == SSFL_VK_VDIR) {
        /* 虚拟目录直接可用 */
    } else if (pi.kind == SSFL_VK_REAL) {
        rc = ssfl_real_dir_exists(pi.rpath);
        if (rc != 0) return (uint64_t)(int64_t)rc;
    } else {
        return (uint64_t)(int64_t)-ENOTDIR;
    }
    size_t len = ssfl_strlen(target);
    while (len > 1u && target[len - 1u] == '/') target[--len] = '\0';
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENFILE;
    }
    ssfl_strcpy_cap(p->cwd, sizeof(p->cwd), target);
    p->cwd_len = (uint32_t)ssfl_strlen(p->cwd);
    ssfl_unlock(fl);
    return 0;
}

static uint64_t ssfl_fchdir_common(uint64_t fd_raw)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-ENOTDIR;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!m.is_dir) return (uint64_t)(int64_t)-ENOTDIR;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENFILE;
    }
    ssfl_strcpy_cap(p->cwd, sizeof(p->cwd), m.vpath);
    p->cwd_len = (uint32_t)ssfl_strlen(p->cwd);
    ssfl_unlock(fl);
    return 0;
}

static uint64_t ssfl_getcwd_common(uint64_t ubuf, uint64_t usize)
{
    char cwd[kPathMax];
    ssfl_get_cwd_copy(ssfl_cur_pid(), cwd, sizeof(cwd));
    size_t len = ssfl_strlen(cwd);
    if (usize == 0 || usize < len + 1u) return (uint64_t)(int64_t)-ERANGE;
    if (!ssfl_copy_to_user(ubuf, cwd, len + 1u))
        return (uint64_t)(int64_t)-EFAULT;
    return len + 1u;
}

static uint64_t ssfl_readlink_common(uint64_t upath, int32_t dirfd,
                                     uint64_t ubuf, uint64_t usize)
{
    if (usize == 0) return (uint64_t)(int64_t)-EINVAL;
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    char target[kPathMax];
    target[0] = '\0';
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        ssfl_strcpy_cap(target, sizeof(target), tm.vpath);
    } else if (pi.kind == SSFL_VK_PROC_CWD_LINK) {
        ssfl_get_cwd_copy(ssfl_cur_pid(), target, sizeof(target));
    } else if (pi.kind == SSFL_VK_REAL) {
        if (ssfl_fs_fstype(pi.rpath) != KMOD_VFS_FST_EXT4)
            return (uint64_t)(int64_t)-EINVAL;
        size_t got = 0;
        int32_t lr = ext4_readlink(pi.rpath, target, sizeof(target), &got);
        if (lr < 0) return (uint64_t)(int64_t)lr;
        if (lr > 0) return (uint64_t)(int64_t)-lr;
        target[got < sizeof(target) ? got : sizeof(target) - 1u] = '\0';
    } else {
        return (uint64_t)(int64_t)-EINVAL;
    }
    size_t len = ssfl_strlen(target);
    uint64_t n = len;
    if (n > usize) n = usize;
    if (n > 0 && !ssfl_copy_to_user(ubuf, target, n))
        return (uint64_t)(int64_t)-EFAULT;
    return n;
}

static uint64_t ssfl_dup_common(uint64_t oldfd_raw, bool exact, int32_t target_fd)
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
    ne->kind = oe->kind;
    ne->vdir = oe->vdir;
    ssfl_memcpy(ne->path, oe->path, sizeof(ne->path));
    if (ne->kind == SSFL_VK_PIPE)
        ssfl_pipe_ref_locked(ne->pipe_id, ne->pipe_end, 1);
    ssfl_unlock(fl);
    return (uint64_t)newfd;
}

static uint64_t ssfl_dup2_common(uint64_t oldfd_raw, uint64_t newfd_raw)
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

static uint64_t ssfl_fcntl_common(uint64_t fd_raw, uint64_t cmd, uint64_t arg)
{
    int32_t lfd = (int32_t)fd_raw;
    switch ((uint32_t)cmd) {
    case 0u: /* F_DUPFD */
        if ((int32_t)arg >= kMaxFd) return (uint64_t)(int64_t)-EINVAL;
        return ssfl_dup_common(fd_raw, false, (int32_t)arg);
    case 1u: /* F_GETFD */
        return 0;
    case 2u: /* F_SETFD */
        return 0;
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

static uint64_t ssfl_readv_common(uint64_t fd_raw, uint64_t iov_ptr,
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

static uint64_t ssfl_writev_common(uint64_t fd_raw, uint64_t iov_ptr,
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

static uint64_t ssfl_munmap_common(uint64_t addr, uint64_t length);

static uint64_t ssfl_mmap_common(uint64_t addr, uint64_t length, uint64_t prot,
                                 uint64_t flags, uint64_t fd, uint64_t offset)
{
    (void)addr; (void)prot;
    if (length == 0) return (uint64_t)(int64_t)-EINVAL;
    if (flags & kMapFixed) return (uint64_t)(int64_t)-ENOSYS;
    if ((offset & 4095u) != 0) return (uint64_t)(int64_t)-EINVAL;

    ssfl_fd_meta fm;
    bool file_map = !(flags & kMapAnonymous);
    if (file_map) {
        if (fd == (uint64_t)-1 || fd >= (uint64_t)kMaxFd)
            return (uint64_t)(int64_t)-EBADF;
        int32_t rc = ssfl_fd_snapshot((int32_t)fd, &fm);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (fm.kind != SSFL_VK_REAL || fm.sky_fd < 0 || fm.is_dir)
            return (uint64_t)(int64_t)-EACCES;
    }

    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;
    uint64_t pages = (length + 4095u) / 4096u;
    if (pages == 0 || pages > (1u << 18)) return (uint64_t)(int64_t)-ENOMEM;
    uint64_t ret = (uint64_t)VMM::Alloc(pm, pages, true);
    if (!ret) return (uint64_t)(int64_t)-ENOMEM;
    spinlock_lock(&pm->vma_lock);
    if (!VMM::VMA::FindRegion(pm, ret)) {
        VMM::VMA::AddRegion(pm, ret, pages, MM_READ | MM_WRITE | MM_USER);
    }
    spinlock_unlock(&pm->vma_lock);
    if (!file_map) return ret;

    uint64_t aligned_len = pages * 4096u;
    uint8_t kbuf[256];
    uint64_t done = 0;
    uint64_t pos_tmp = 0;
    int32_t rc = ssfl_vfs->seek(fm.sky_fd, offset, KMOD_VFS_SEEK_SET, &pos_tmp);
    if (rc == 0) {
        while (done < aligned_len) {
            uint64_t want = aligned_len - done;
            if (want > sizeof(kbuf)) want = sizeof(kbuf);
            uint64_t got = 0;
            int32_t rr = ssfl_vfs->read(fm.sky_fd, kbuf, want, &got);
            if (rr > 0) { rc = -rr; break; }
            if (rr < 0) { rc = rr; break; }
            if (got == 0) break;
            if (!ssfl_copy_to_user(ret + done, kbuf, got)) { rc = -EFAULT; break; }
            done += got;
            if (got < want) break;
        }
    }
    if (rc < 0) {
        ssfl_munmap_common(ret, aligned_len);
        return (uint64_t)(int64_t)rc;
    }
    if (done < aligned_len) {
        ssfl_memset(kbuf, 0, sizeof(kbuf));
        while (done < aligned_len) {
            uint64_t want = aligned_len - done;
            if (want > sizeof(kbuf)) want = sizeof(kbuf);
            if (!ssfl_copy_to_user(ret + done, kbuf, want)) {
                ssfl_munmap_common(ret, aligned_len);
                return (uint64_t)(int64_t)-EFAULT;
            }
            done += want;
        }
    }
    return ret;
}

static uint64_t ssfl_mremap_common(uint64_t old_addr, uint64_t old_size,
                                   uint64_t new_size, uint64_t flags,
                                   uint64_t new_addr)
{
    (void)flags; (void)new_addr;
    if (old_size == 0 || new_size == 0) return (uint64_t)(int64_t)-EINVAL;
    if ((old_addr & 4095u) != 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t old_pages = (old_size + 4095u) / 4096u;
    uint64_t new_pages = (new_size + 4095u) / 4096u;
    uint64_t old_len = old_pages * 4096u;
    uint64_t new_len = new_pages * 4096u;
    if (new_pages > (1u << 18)) return (uint64_t)(int64_t)-ENOMEM;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;

    if (new_pages <= old_pages) {
        if (new_pages < old_pages) {
            uint64_t rc = ssfl_munmap_common(old_addr + new_len, old_len - new_len);
            if ((int64_t)rc < 0) return rc;
        }
        return old_addr;
    }
    uint64_t ret = (uint64_t)VMM::Alloc(pm, new_pages, true);
    if (!ret) return (uint64_t)(int64_t)-ENOMEM;
    spinlock_lock(&pm->vma_lock);
    if (!VMM::VMA::FindRegion(pm, ret)) {
        VMM::VMA::AddRegion(pm, ret, new_pages, MM_READ | MM_WRITE | MM_USER);
    }
    spinlock_unlock(&pm->vma_lock);
    uint8_t kbuf[256];
    uint64_t copied = 0;
    while (copied < old_len) {
        uint64_t chunk = old_len - copied;
        if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
        if (!ssfl_copy_from_user(kbuf, old_addr + copied, chunk) ||
            !ssfl_copy_to_user(ret + copied, kbuf, chunk)) {
            ssfl_munmap_common(ret, new_len);
            return (uint64_t)(int64_t)-EFAULT;
        }
        copied += chunk;
    }
    ssfl_memset(kbuf, 0, sizeof(kbuf));
    while (copied < new_len) {
        uint64_t chunk = new_len - copied;
        if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
        if (!ssfl_copy_to_user(ret + copied, kbuf, chunk)) {
            ssfl_munmap_common(ret, new_len);
            return (uint64_t)(int64_t)-EFAULT;
        }
        copied += chunk;
    }
    ssfl_munmap_common(old_addr, old_len);
    return ret;
}

static uint64_t ssfl_munmap_common(uint64_t addr, uint64_t length)
{
    if (length == 0) return 0;
    if (addr & 4095u) return (uint64_t)(int64_t)-EINVAL;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;
    uint64_t pages = (length + 4095u) / 4096u;
    uint64_t end = addr + pages * 4096u;
    if (end < addr) return (uint64_t)(int64_t)-EINVAL;
    spinlock_lock(&pm->vma_lock);
    vma_region_t *r = VMM::VMA::FindRegion(pm, addr);
    if (!r || addr < r->start) {
        spinlock_unlock(&pm->vma_lock);
        return (uint64_t)(int64_t)-EINVAL;
    }
    uint64_t region_end = r->start + r->page_count * 4096u;
    if (end < region_end) VMM::VMA::SplitRegion(pm, r, end);
    spinlock_unlock(&pm->vma_lock);
    VMM::Free(pm, (void *)addr);
    return 0;
}

static uint64_t ssfl_mprotect_common(uint64_t addr, uint64_t len, uint64_t prot)
{
    (void)prot;
    if (len == 0) return 0;
    if (addr & 4095u) return (uint64_t)(int64_t)-EINVAL;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;
    spinlock_lock(&pm->vma_lock);
    vma_region_t *r = VMM::VMA::FindRegion(pm, addr);
    spinlock_unlock(&pm->vma_lock);
    if (!r) return (uint64_t)(int64_t)-ENOMEM;
    /* 现有 VMM 没有跨模块的页级改属性导出；语义上接受并保持 RW 映射。 */
    return 0;
}

static uint64_t ssfl_brk_common(uint64_t addr)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;

    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENFILE;
    }
    uint64_t base = p->brk_base;
    uint64_t cur = p->brk_cur;
    ssfl_unlock(fl);

    if (base == 0) {
        uint64_t arena = (uint64_t)VMM::Alloc(pm, kBrkPages, true);
        if (!arena) return cur;
        spinlock_lock(&pm->vma_lock);
        if (!VMM::VMA::FindRegion(pm, arena)) {
            VMM::VMA::AddRegion(pm, arena, kBrkPages,
                                MM_READ | MM_WRITE | MM_USER);
        }
        spinlock_unlock(&pm->vma_lock);
        fl = ssfl_lock();
        p = ssfl_proc_find_locked(pid, true);
        if (!p) {
            ssfl_unlock(fl);
            return cur;
        }
        if (p->brk_base == 0) {
            p->brk_base = arena;
            p->brk_end = arena + (uint64_t)kBrkPages * 4096u;
            p->brk_cur = arena;
            p->brk_pages = kBrkPages;
        } else {
            uint64_t dup = arena;
            ssfl_unlock(fl);
            spinlock_lock(&pm->vma_lock);
            vma_region_t *vr = VMM::VMA::FindRegion(pm, dup);
            if (vr) VMM::VMA::RemoveRegion(pm, vr);
            spinlock_unlock(&pm->vma_lock);
            VMM::Free(pm, (void *)dup);
            fl = ssfl_lock();
            p = ssfl_proc_find_locked(pid, true);
        }
        base = p ? p->brk_base : base;
        cur = p ? p->brk_cur : cur;
        ssfl_unlock(fl);
    }
    if (addr == 0) return cur;
    fl = ssfl_lock();
    p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return cur;
    }
    uint64_t old = p->brk_cur;
    if (addr < p->brk_base || addr > p->brk_end) {
        ssfl_unlock(fl);
        return old;
    }
    p->brk_cur = addr;
    ssfl_unlock(fl);
    return addr;
}

static uint64_t ssfl_arch_prctl_common(uint64_t code, uint64_t addr)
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

static uint64_t ssfl_uname_common(uint64_t ubuf)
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

static uint64_t ssfl_sysinfo_common(uint64_t ubuf)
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

static uint64_t ssfl_gettimeofday_common(uint64_t tv_ptr, uint64_t tz_ptr)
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

static uint64_t ssfl_clock_gettime_common(uint64_t clkid, uint64_t tp)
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

static uint64_t ssfl_clock_getres_common(uint64_t clkid, uint64_t tp)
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

static uint64_t ssfl_nanosleep_common(uint64_t req_ptr, uint64_t rem_ptr)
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

static uint64_t ssfl_getrlimit_common(uint64_t res, uint64_t ubuf)
{
    if (ubuf == 0) return (uint64_t)(int64_t)-EFAULT;
    ssfl_rlimit rl;
    rl.rlim_cur = 0x7fffffffffffffffull;
    rl.rlim_max = 0x7fffffffffffffffull;
    if (res == 7u) { rl.rlim_cur = 64; rl.rlim_max = 64; }
    else if (res == 3u) { rl.rlim_cur = 256 * 1024u * 1024u; rl.rlim_max = rl.rlim_cur; }
    else if (res > 15u) return (uint64_t)(int64_t)-EINVAL;
    if (!ssfl_copy_to_user(ubuf, &rl, sizeof(rl)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static uint64_t ssfl_prlimit64_common(uint64_t pid, uint64_t res,
                                      uint64_t new_rlim, uint64_t old_rlim)
{
    (void)pid;
    if (new_rlim != 0) {
        ssfl_rlimit nr;
        if (!ssfl_copy_from_user(&nr, new_rlim, sizeof(nr)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    if (old_rlim != 0) return ssfl_getrlimit_common(res, old_rlim);
    return 0;
}

static uint64_t ssfl_umask_common(uint64_t mask)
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

static uint64_t ssfl_prctl_common(uint64_t opt, uint64_t a1, uint64_t a2,
                                  uint64_t a3, uint64_t a4)
{
    (void)a2; (void)a3; (void)a4;
    if (opt == 15u) { /* PR_SET_NAME */
        char name[16];
        if (!ssfl_copy_from_user(name, a1, sizeof(name)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    if (opt == 16u) { /* PR_GET_NAME */
        char name[16];
        ssfl_memset(name, 0, sizeof(name));
        ssfl_strcpy_cap(name, sizeof(name), "ssfl-task");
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

static uint64_t ssfl_futex_common(uint64_t uaddr, uint64_t op, uint64_t val,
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

static uint64_t ssfl_wait4_common(uint64_t pid, uint64_t status_ptr,
                                  uint64_t options, uint64_t rusage_ptr)
{
    (void)rusage_ptr;
    int32_t cpid = 0, code = 0;
    bool got = Schedule::ConsumeChildExitEvent(&cpid, &code);
    if (!got) {
        if (options & 1u) { /* WNOHANG */
            if (status_ptr) {
                int32_t zero = 0;
                if (!ssfl_copy_to_user(status_ptr, &zero, sizeof(zero)))
                    return (uint64_t)(int64_t)-EFAULT;
            }
            return 0;
        }
        for (int i = 0; i < 100000; i++) {
            Schedule::Yield();
            if (Schedule::ConsumeChildExitEvent(&cpid, &code)) {
                got = true;
                break;
            }
        }
    }
    if (!got) return (uint64_t)(int64_t)-ECHILD;
    (void)pid;
    if (status_ptr) {
        int32_t w = (code & 0xff) << 8;
        if (!ssfl_copy_to_user(status_ptr, &w, sizeof(w)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    return (uint64_t)(int64_t)cpid;
}

static uint64_t ssfl_kill_common(uint64_t pid, uint64_t sig)
{
    int32_t me = ssfl_cur_pid();
    if (me < 0) return (uint64_t)(int64_t)-ESRCH;
    if (pid == 0 || (int32_t)pid == me) {
        if (sig == 0) return 0;
        Schedule::Exit((int32_t)(128 + (sig & 0x7f)));
        return 0;
    }
    return sig == 0 ? (uint64_t)(int64_t)-ESRCH : (uint64_t)(int64_t)-ESRCH;
}

static uint64_t ssfl_fork_common(void *frame)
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
                    if (cp->fds[i].used && cp->fds[i].kind == SSFL_VK_PIPE)
                        ssfl_pipe_ref_locked(cp->fds[i].pipe_id,
                                             cp->fds[i].pipe_end, 1);
                }
            }
        }
        ssfl_unlock(fl);
    }
    Schedule::Resume();
    return proc->id;
}

static uint64_t ssfl_getrandom_common(uint64_t ubuf, uint64_t len, uint64_t flags)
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

static uint64_t ssfl_ioctl_common(uint64_t fd, uint64_t req, uint64_t arg)
{
    (void)fd; (void)req; (void)arg;
    return (uint64_t)(int64_t)-ENOTTY;
}

static uint64_t ssfl_dir_mk_common(uint64_t upath, uint64_t mode)
{
    return ssfl_mkdir_common(upath, kAT_FDCWD, mode);
}

static uint64_t ssfl_exit_common(uint64_t code)
{
    Schedule::Exit((int32_t)(code & 0xffu));
    return 0;
}

static uint64_t ssfl_sched_getaffinity_common(uint64_t pid, uint64_t cpusetsize,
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

static uint64_t ssfl_sched_getparam_common(uint64_t pid, uint64_t param_ptr)
{
    (void)pid;
    if (param_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    int32_t prio = 0;
    if (!ssfl_copy_to_user(param_ptr, &prio, sizeof(prio)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static uint64_t ssfl_sched_rr_interval_common(uint64_t pid, uint64_t ts_ptr)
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

static uint64_t ssfl_getresuid_common(uint64_t ruid_ptr, uint64_t euid_ptr,
                                      uint64_t suid_ptr)
{
    uint32_t z = 0;
    if (ruid_ptr && !ssfl_copy_to_user(ruid_ptr, &z, sizeof(z)))
        return (uint64_t)(int64_t)-EFAULT;
    if (euid_ptr && !ssfl_copy_to_user(euid_ptr, &z, sizeof(z)))
        return (uint64_t)(int64_t)-EFAULT;
    if (suid_ptr && !ssfl_copy_to_user(suid_ptr, &z, sizeof(z)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static uint64_t ssfl_sigaltstack_common(uint64_t ss_ptr, uint64_t old_ptr)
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

static uint64_t ssfl_times_common(uint64_t ubuf)
{
    if (ubuf) {
        int64_t tms[4] = {0, 0, 0, 0};
        if (!ssfl_copy_to_user(ubuf, tms, sizeof(tms)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    return ssfl_now_ms() / 10u;
}

static uint64_t ssfl_getrusage_common(uint64_t who, uint64_t usage_ptr)
{
    (void)who;
    if (usage_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    uint8_t zero[144];
    ssfl_memset(zero, 0, sizeof(zero));
    if (!ssfl_copy_to_user(usage_ptr, zero, sizeof(zero)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static uint64_t ssfl_setitimer_zero_common(uint64_t which, uint64_t curr_ptr)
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

static uint64_t ssfl_getgroups_common(uint64_t size, uint64_t list_ptr)
{
    (void)list_ptr;
    if (size > 0) return 0;
    return 0;
}

static uint64_t ssfl_sigpending_common(uint64_t set_ptr, uint64_t sigsetsize)
{
    if (set_ptr == 0) return (uint64_t)(int64_t)-EFAULT;
    uint64_t zero = 0;
    uint64_t n = sigsetsize < 8u ? sigsetsize : 8u;
    if (n > 0 && !ssfl_copy_to_user(set_ptr, &zero, n))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static uint64_t ssfl_mincore_common(uint64_t addr, uint64_t length, uint64_t vec)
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

static int32_t ssfl_real_path_of(uint64_t upath, int32_t dirfd, char *out,
                                 uint32_t cap)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return rc;
    if (pi.kind != SSFL_VK_REAL) return -ENOENT;
    ssfl_strcpy_cap(out, cap, pi.rpath);
    return 0;
}

static int32_t ssfl_real_path_of_meta(const ssfl_fd_meta *m, char *out,
                                      uint32_t cap)
{
    if (!m || m->kind != SSFL_VK_REAL || m->sky_fd < 0) return -EBADF;
    return ssfl_vpath_to_rpath(m->vpath, out, cap);
}

static uint64_t ssfl_statx_common(uint64_t dirfd_raw, uint64_t upath_raw,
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

static uint64_t ssfl_openat2_common(uint64_t dirfd_raw, uint64_t upath_raw,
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

static uint64_t ssfl_unlink_common(uint64_t upath, int32_t dirfd, bool is_dir)
{
    char rp[kPathMax];
    int32_t rc = ssfl_real_path_of(upath, dirfd, rp, sizeof(rp));
    if (rc < 0) return (uint64_t)(int64_t)rc;
    uint32_t fst = ssfl_fs_fstype(rp);
    if (fst == KMOD_VFS_FST_FATFS)
        rc = is_dir ? fatfs_rmdir(rp) : fatfs_unlink(rp);
    else
        rc = is_dir ? ext4_rmdir(rp) : ext4_unlink(rp);
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

static uint64_t ssfl_rename_common(uint64_t olddir_raw, uint64_t oldpath,
                                   uint64_t newdir_raw, uint64_t newpath,
                                   uint64_t flags)
{
    if (flags != 0) return (uint64_t)(int64_t)-EINVAL;
    char op[kPathMax], np[kPathMax];
    int32_t rc = ssfl_real_path_of(oldpath, (int32_t)olddir_raw, op, sizeof(op));
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_real_path_of(newpath, (int32_t)newdir_raw, np, sizeof(np));
    if (rc < 0) return (uint64_t)(int64_t)rc;
    uint32_t fst = ssfl_fs_fstype(op);
    if (fst != ssfl_fs_fstype(np)) return (uint64_t)(int64_t)-EXDEV;
    if (fst == KMOD_VFS_FST_FATFS) rc = fatfs_rename(op, np);
    else rc = ext4_rename(op, np);
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

static uint64_t ssfl_link_common(uint64_t oldpath, uint64_t newpath,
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

static uint64_t ssfl_truncate_common(uint64_t upath, int32_t dirfd, int64_t len)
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

static uint64_t ssfl_ftruncate_common(uint64_t fd_raw, int64_t len)
{
    if (len < 0) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd_raw, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EISDIR;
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

static uint64_t ssfl_chmod_common(uint64_t upath, int32_t dirfd, uint64_t mode,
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
    if (ssfl_fs_fstype(rp) == KMOD_VFS_FST_FATFS) return 0;
    rc = ext4_chmod(rp, (uint32_t)mode & 07777u);
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

static uint64_t ssfl_chown_common(uint64_t upath, int32_t dirfd, uint64_t uid,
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
    if (ssfl_fs_fstype(rp) == KMOD_VFS_FST_FATFS) return 0;
    rc = ext4_chown(rp, (uint32_t)uid, (uint32_t)gid);
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

static uint64_t ssfl_utimens_common(uint64_t upath, int32_t dirfd,
                                    uint64_t times_ptr)
{
    char rp[kPathMax];
    int32_t rc = ssfl_real_path_of(upath, dirfd, rp, sizeof(rp));
    if (rc < 0) return (uint64_t)(int64_t)rc;
    uint64_t atime = ssfl_now_ms() / 1000u;
    uint64_t mtime = atime;
    if (times_ptr) {
        int64_t ts[4];
        if (!ssfl_copy_from_user(ts, times_ptr, sizeof(ts)))
            return (uint64_t)(int64_t)-EFAULT;
        if (ts[0] >= 0) atime = (uint64_t)(ts[0] / 1000000000ll);
        if (ts[2] >= 0) mtime = (uint64_t)(ts[2] / 1000000000ll);
    }
    if (ssfl_fs_fstype(rp) == KMOD_VFS_FST_FATFS)
        rc = fatfs_utime(rp, atime, mtime);
    else
        rc = ext4_utimens(rp, atime, mtime);
    return (uint64_t)(int64_t)ssfl_norm_rc(rc);
}

static uint64_t ssfl_pipe_sys_common(uint64_t a0, uint64_t flags, bool pipe2)
{
    return ssfl_pipe_common(a0, pipe2 ? flags : 0);
}

/* execve：复用 syscall_proc 的既有 sys_load/sys_launch，不引入新内核槽位。 */
static uint64_t ssfl_execve_common(uint64_t upath, uint64_t argv, uint64_t envp)
{
    uint64_t r = sys_load(upath, argv, envp, 0, 0, 0, nullptr);
    if ((int64_t)r < 0) return r;
    int32_t child = (int32_t)r;
    uint64_t lr = sys_launch((uint64_t)child, 0, 0, 0, 0, 0, nullptr);
    if ((int64_t)lr < 0) return lr;
    for (uint64_t i = 0; i < 20000000ull; i++) {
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
    return (uint64_t)(int64_t)-ETIMEDOUT;
}

static uint64_t ssfl_clone_common(uint64_t flags, uint64_t stack,
                                  uint64_t ptid, uint64_t ctid, uint64_t tls,
                                  void *frame)
{
    (void)stack; (void)ptid; (void)ctid; (void)tls;
    if (flags & 0x100u) return (uint64_t)(int64_t)-ENOSYS; /* CLONE_VM */
    return ssfl_fork_common(frame);
}

/* 已接入分发分支的 Linux 号清单（含完整语义、简化语义与兼容桩）；init 时打印计数。 */
__attribute__((used))
static const uint16_t g_supported_nrs[] = {
    SSFL_NR_read, SSFL_NR_write, SSFL_NR_open, SSFL_NR_close,
    SSFL_NR_stat, SSFL_NR_fstat, SSFL_NR_lstat, SSFL_NR_lseek,
    SSFL_NR_mmap, SSFL_NR_mprotect, SSFL_NR_munmap, SSFL_NR_brk,
    SSFL_NR_rt_sigaction, SSFL_NR_rt_sigprocmask, SSFL_NR_ioctl,
    SSFL_NR_pread64, SSFL_NR_pwrite64, SSFL_NR_readv, SSFL_NR_writev,
    SSFL_NR_access, SSFL_NR_sched_yield, SSFL_NR_msync, SSFL_NR_mincore,
    SSFL_NR_madvise, SSFL_NR_dup, SSFL_NR_dup2, SSFL_NR_nanosleep,
    SSFL_NR_getitimer, SSFL_NR_alarm, SSFL_NR_getpid, SSFL_NR_fork,
    SSFL_NR_vfork, SSFL_NR_exit, SSFL_NR_wait4, SSFL_NR_kill,
    SSFL_NR_uname, SSFL_NR_fcntl, SSFL_NR_flock, SSFL_NR_fsync,
    SSFL_NR_fdatasync, SSFL_NR_getcwd, SSFL_NR_chdir, SSFL_NR_fchdir,
    SSFL_NR_mkdir, SSFL_NR_creat, SSFL_NR_chmod, SSFL_NR_fchmod,
    SSFL_NR_chown, SSFL_NR_fchown, SSFL_NR_lchown, SSFL_NR_umask,
    SSFL_NR_gettimeofday, SSFL_NR_getrlimit, SSFL_NR_getrusage,
    SSFL_NR_sysinfo, SSFL_NR_times, SSFL_NR_getuid, SSFL_NR_getgid,
    SSFL_NR_setuid, SSFL_NR_setgid, SSFL_NR_geteuid, SSFL_NR_getegid,
    SSFL_NR_setpgid, SSFL_NR_getppid, SSFL_NR_getpgrp, SSFL_NR_setsid,
    SSFL_NR_setreuid, SSFL_NR_setregid, SSFL_NR_getgroups, SSFL_NR_setgroups,
    SSFL_NR_setresuid, SSFL_NR_getresuid, SSFL_NR_setresgid, SSFL_NR_getresgid,
    SSFL_NR_getpgid, SSFL_NR_setfsuid, SSFL_NR_setfsgid, SSFL_NR_getsid,
    SSFL_NR_rt_sigpending, SSFL_NR_sigaltstack, SSFL_NR_personality,
    SSFL_NR_setpriority, SSFL_NR_getpriority, SSFL_NR_sched_setparam,
    SSFL_NR_sched_getparam, SSFL_NR_sched_setscheduler, SSFL_NR_sched_getscheduler,
    SSFL_NR_sched_get_priority_max, SSFL_NR_sched_get_priority_min,
    SSFL_NR_sched_rr_get_interval, SSFL_NR_prctl, SSFL_NR_arch_prctl,
    SSFL_NR_setrlimit, SSFL_NR_pause, SSFL_NR_futex, SSFL_NR_getdents64,
    SSFL_NR_fadvise64, SSFL_NR_exit_group, SSFL_NR_tgkill, SSFL_NR_tkill,
    SSFL_NR_clock_gettime, SSFL_NR_clock_getres, SSFL_NR_clock_nanosleep,
    SSFL_NR_openat, SSFL_NR_mkdirat, SSFL_NR_newfstatat, SSFL_NR_set_robust_list,
    SSFL_NR_readlink, SSFL_NR_readlinkat,
    SSFL_NR_set_tid_address, SSFL_NR_dup3, SSFL_NR_prlimit64,
    SSFL_NR_getcpu, SSFL_NR_getrandom,
    SSFL_NR_sched_getaffinity, SSFL_NR_sched_setaffinity,
    SSFL_NR_faccessat,
    SSFL_NR_statx, SSFL_NR_openat2, SSFL_NR_pipe, SSFL_NR_pipe2,
    SSFL_NR_execve, SSFL_NR_clone, SSFL_NR_rename, SSFL_NR_renameat,
    SSFL_NR_renameat2, SSFL_NR_unlink, SSFL_NR_unlinkat, SSFL_NR_rmdir,
    SSFL_NR_link, SSFL_NR_linkat, SSFL_NR_symlink, SSFL_NR_symlinkat,
    SSFL_NR_truncate, SSFL_NR_ftruncate, SSFL_NR_mremap,
};
static const uint32_t g_supported_count =
    (uint32_t)(sizeof(g_supported_nrs) / sizeof(g_supported_nrs[0]));

} /* namespace */

extern "C" uint64_t ssfl_eco_entry_0(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_read_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_1(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_write_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_2(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)ssfl_open_common(a0, kAT_FDCWD, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_3(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_close_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_4(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_stat_common(a0, kAT_FDCWD, a1, true);
}

extern "C" uint64_t ssfl_eco_entry_5(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_fstat_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_6(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_stat_common(a0, kAT_FDCWD, a1, false);
}

extern "C" uint64_t ssfl_eco_entry_7(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_8(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_lseek_common(a0, (int64_t)a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_9(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_mmap_common(a0, a1, a2, a3, a4, a5);
}

extern "C" uint64_t ssfl_eco_entry_10(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_mprotect_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_11(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_munmap_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_12(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_brk_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_13(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_14(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_15(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_16(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_ioctl_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_17(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_pread_common(a0, a1, a2, a3);
}

extern "C" uint64_t ssfl_eco_entry_18(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_pwrite_common(a0, a1, a2, a3);
}

extern "C" uint64_t ssfl_eco_entry_19(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_readv_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_20(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_writev_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_21(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_access_common(a0, kAT_FDCWD);
}

extern "C" uint64_t ssfl_eco_entry_22(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_pipe_sys_common(a0, 0, false);
}

extern "C" uint64_t ssfl_eco_entry_23(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_24(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    Schedule::Yield();
            return 0;
}

extern "C" uint64_t ssfl_eco_entry_25(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_mremap_common(a0, a1, a2, a3, a4);
}

extern "C" uint64_t ssfl_eco_entry_26(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_27(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_mincore_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_28(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_29(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_30(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_31(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_32(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_dup_common(a0, false, 3);
}

extern "C" uint64_t ssfl_eco_entry_33(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_dup2_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_34(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    Schedule::Yield();
            return 0;
}

extern "C" uint64_t ssfl_eco_entry_35(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_nanosleep_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_36(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_setitimer_zero_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_37(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_38(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_39(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)ssfl_cur_pid();
}

extern "C" uint64_t ssfl_eco_entry_40(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_41(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_42(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_43(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_44(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_45(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_46(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_47(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_48(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_49(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_50(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_51(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_52(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_53(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_54(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_55(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_56(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_clone_common(a0, a1, a2, a3, a4, frame);
}

extern "C" uint64_t ssfl_eco_entry_57(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_fork_common(frame);
}

extern "C" uint64_t ssfl_eco_entry_58(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_fork_common(frame);
}

extern "C" uint64_t ssfl_eco_entry_59(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_execve_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_60(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_exit_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_61(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_wait4_common(a0, a1, a2, a3);
}

extern "C" uint64_t ssfl_eco_entry_62(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_kill_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_63(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_uname_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_64(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_65(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_66(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_67(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_68(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_69(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_70(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_71(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_72(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_fcntl_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_73(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_74(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_75(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_76(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_truncate_common(a0, kAT_FDCWD, (int64_t)a1);
}

extern "C" uint64_t ssfl_eco_entry_77(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_ftruncate_common(a0, (int64_t)a1);
}

extern "C" uint64_t ssfl_eco_entry_78(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_79(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_getcwd_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_80(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_chdir_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_81(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_fchdir_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_82(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_rename_common(kAT_FDCWD, a0, kAT_FDCWD, a1, 0);
}

extern "C" uint64_t ssfl_eco_entry_83(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_dir_mk_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_84(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_unlink_common(a0, kAT_FDCWD, true);
}

extern "C" uint64_t ssfl_eco_entry_85(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)ssfl_open_common(
                a0, kAT_FDCWD, kLinuxO_WRONLY | kLinuxO_CREAT | kLinuxO_TRUNC, a1);
}

extern "C" uint64_t ssfl_eco_entry_86(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_link_common(a0, a1, kAT_FDCWD, false, 0);
}

extern "C" uint64_t ssfl_eco_entry_87(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_unlink_common(a0, kAT_FDCWD, false);
}

extern "C" uint64_t ssfl_eco_entry_88(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_link_common(0, a1, kAT_FDCWD, true, a0);
}

extern "C" uint64_t ssfl_eco_entry_89(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_readlink_common(a0, kAT_FDCWD, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_90(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_chmod_common(a0, kAT_FDCWD, a1, 0, false);
}

extern "C" uint64_t ssfl_eco_entry_91(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_chmod_common(0, kAT_FDCWD, a1, a0, true);
}

extern "C" uint64_t ssfl_eco_entry_92(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_chown_common(a0, kAT_FDCWD, a1, a2, 0, false);
}

extern "C" uint64_t ssfl_eco_entry_93(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_chown_common(0, kAT_FDCWD, a1, a2, a0, true);
}

extern "C" uint64_t ssfl_eco_entry_94(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_chown_common(a0, kAT_FDCWD, a1, a2, 0, false);
}

extern "C" uint64_t ssfl_eco_entry_95(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_umask_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_96(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_gettimeofday_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_97(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_getrlimit_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_98(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_getrusage_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_99(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_sysinfo_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_100(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_times_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_101(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_102(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_103(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_104(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_105(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_106(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_107(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_108(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_109(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_110(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    {
            proc_t *p = Schedule::this_proc();
            return (p && p->parent) ? p->parent->id : 0u;
        }
}

extern "C" uint64_t ssfl_eco_entry_111(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)ssfl_cur_pid();
}

extern "C" uint64_t ssfl_eco_entry_112(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)ssfl_cur_pid();
}

extern "C" uint64_t ssfl_eco_entry_113(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_114(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_115(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_getgroups_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_116(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_117(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_118(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_getresuid_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_119(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_120(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_getresuid_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_121(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)ssfl_cur_pid();
}

extern "C" uint64_t ssfl_eco_entry_122(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_123(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_124(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)ssfl_cur_pid();
}

extern "C" uint64_t ssfl_eco_entry_125(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_126(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_127(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_sigpending_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_128(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_129(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_130(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_131(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_sigaltstack_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_132(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_utimens_common(a0, kAT_FDCWD, a1);
}

extern "C" uint64_t ssfl_eco_entry_133(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_134(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_135(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_136(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_137(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_138(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_139(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_140(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 20u;
}

extern "C" uint64_t ssfl_eco_entry_141(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_142(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_143(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_sched_getparam_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_144(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_145(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_146(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (a0 == 0u) ? 0u : 99u;
}

extern "C" uint64_t ssfl_eco_entry_147(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (a0 == 0u) ? 0u : 1u;
}

extern "C" uint64_t ssfl_eco_entry_148(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_sched_rr_interval_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_149(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_150(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_151(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_152(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_153(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_154(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_155(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_156(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_157(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_prctl_common(a0, a1, a2, a3, a4);
}

extern "C" uint64_t ssfl_eco_entry_158(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_arch_prctl_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_159(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_160(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_161(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_162(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_163(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_164(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_165(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_166(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_167(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_168(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_169(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_170(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_171(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_172(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_173(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_174(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_175(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_176(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_177(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_178(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_179(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_180(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_181(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_182(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_183(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_184(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_185(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_186(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return Schedule::this_thread() ? Schedule::this_thread()->id : 0u;
}

extern "C" uint64_t ssfl_eco_entry_187(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_188(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_189(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_190(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_191(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_192(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_193(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_194(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_195(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_196(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_197(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_198(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_199(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_200(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_kill_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_201(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_202(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_futex_common(a0, a1, a2, a3, a4, a5);
}

extern "C" uint64_t ssfl_eco_entry_203(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_204(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_sched_getaffinity_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_205(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_206(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_207(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_208(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_209(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_210(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_211(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_212(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_213(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_214(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_215(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_216(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_217(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_getdent_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_218(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return Schedule::this_thread() ? Schedule::this_thread()->id : 0u;
}

extern "C" uint64_t ssfl_eco_entry_219(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_220(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_221(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_222(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_223(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_224(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_225(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_226(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_227(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_228(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_clock_gettime_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_229(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_clock_getres_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_230(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_nanosleep_common(a2, a3);
}

extern "C" uint64_t ssfl_eco_entry_231(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_exit_common(a0);
}

extern "C" uint64_t ssfl_eco_entry_232(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_233(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_234(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    if (a1 == 0 || (int32_t)a1 == ssfl_cur_pid())
                return ssfl_kill_common(a1, a2);
            return (uint64_t)(int64_t)-ESRCH;
}

extern "C" uint64_t ssfl_eco_entry_235(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_utimens_common(a0, kAT_FDCWD, a1);
}

extern "C" uint64_t ssfl_eco_entry_236(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_237(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_238(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_239(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_240(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_241(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_242(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_243(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_244(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_245(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_246(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_247(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_248(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_249(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_250(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_251(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_252(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_253(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_254(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_255(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_256(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_257(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)ssfl_open_common(a1, (int32_t)a0, a2, a3);
}

extern "C" uint64_t ssfl_eco_entry_258(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_mkdir_common(a1, (int32_t)a0, a2);
}

extern "C" uint64_t ssfl_eco_entry_259(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_260(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_261(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_utimens_common(a1, (int32_t)a0, a2);
}

extern "C" uint64_t ssfl_eco_entry_262(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_stat_common(a1, (int32_t)a0, a2,
                                    (((uint32_t)a3 & kAT_SYMLINK_NOFOLLOW) == 0));
}

extern "C" uint64_t ssfl_eco_entry_263(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_unlink_common(a1, (int32_t)a0,
                                      ((uint32_t)a2 & 0x200u) != 0); /* AT_REMOVEDIR */
}

extern "C" uint64_t ssfl_eco_entry_264(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_rename_common(a0, a1, a2, a3, 0);
}

extern "C" uint64_t ssfl_eco_entry_265(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_link_common(a1, a2, (int32_t)a3, false, 0);
}

extern "C" uint64_t ssfl_eco_entry_266(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_link_common(0, a2, (int32_t)a1, true, a0);
}

extern "C" uint64_t ssfl_eco_entry_267(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_readlink_common(a1, (int32_t)a0, a2, a3);
}

extern "C" uint64_t ssfl_eco_entry_268(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_269(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_access_common(a1, (int32_t)a0);
}

extern "C" uint64_t ssfl_eco_entry_270(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_271(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_272(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_273(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_274(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_275(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_276(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_277(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_278(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_279(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_280(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_utimens_common(a1, (int32_t)a0, a2);
}

extern "C" uint64_t ssfl_eco_entry_281(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_282(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_283(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_284(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_285(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_286(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_287(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_288(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_289(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_290(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_291(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_292(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    if (a0 == a1) return (uint64_t)(int64_t)-EINVAL;
            return ssfl_dup2_common(a0, a1);
}

extern "C" uint64_t ssfl_eco_entry_293(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_pipe_sys_common(a0, a1, true);
}

extern "C" uint64_t ssfl_eco_entry_294(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_295(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_296(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_297(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_298(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_299(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_300(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_301(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_302(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_prlimit64_common(a0, a1, a2, a3);
}

extern "C" uint64_t ssfl_eco_entry_303(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_304(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_305(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_306(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return 0;
}

extern "C" uint64_t ssfl_eco_entry_307(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_308(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_309(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    {
            uint32_t cpu = 0;
            thread_t *t = Schedule::this_thread();
            if (t) cpu = t->cpu_num;
            if (a0 && !ssfl_copy_to_user(a0, &cpu, sizeof(cpu)))
                return (uint64_t)(int64_t)-EFAULT;
            if (a1) {
                uint32_t node = 0;
                if (!ssfl_copy_to_user(a1, &node, sizeof(node)))
                    return (uint64_t)(int64_t)-EFAULT;
            }
            return 0;
        }
}

extern "C" uint64_t ssfl_eco_entry_310(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_311(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_312(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_313(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_314(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_315(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_316(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_rename_common(a0, a1, a2, a3, a4);
}

extern "C" uint64_t ssfl_eco_entry_317(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_318(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_getrandom_common(a0, a1, a2);
}

extern "C" uint64_t ssfl_eco_entry_319(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_320(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_321(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_322(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_323(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_324(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_325(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_326(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_327(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_328(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_329(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_330(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_331(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_332(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_statx_common(a0, a1, a2, a3, a4);
}

extern "C" uint64_t ssfl_eco_entry_333(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_334(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_424(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_425(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_426(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_427(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_428(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_429(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_430(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_431(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_432(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_433(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_434(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_435(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_436(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_437(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return ssfl_openat2_common(a0, a1, a2, a3);
}

extern "C" uint64_t ssfl_eco_entry_438(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_439(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_440(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_441(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_442(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_443(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_444(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_445(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_446(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_447(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_448(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_449(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_450(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_451(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_452(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_453(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_454(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_455(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_456(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_457(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_458(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_459(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_460(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

extern "C" uint64_t ssfl_eco_entry_461(uint64_t a0, uint64_t a1,
                                                  uint64_t a2, uint64_t a3,
                                                  uint64_t a4, uint64_t a5,
                                                  void *frame)
{
    if (!g_ready || !ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync)
        return (uint64_t)(int64_t)-ENOSYS;
    return (uint64_t)(int64_t)-ENOSYS;
}

namespace {
static int32_t ssfl_mod_init(void)
{
    if (!ssfl_vfs || !ssfl_time || !ssfl_rtc || !sync) return KMOD_ERR_UNRESOLVED;
    g_ready = true;
    int32_t erc = KmodEcoRegisterTable(KMOD_ECO_LINUX, "kernel.ssfl.linux",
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

static void ssfl_mod_exit(void)
{
    g_ready = false;
    kprintf_("[ssfl] exit\n");
}
} /* namespace */

KMOD_EXPORT_NAMESPACE("ssfl.linux", ssfl_ns);

KMOD_MANIFEST_FULL("kernel.ssfl.linux", "1.0.0", KMOD_TIER_IMPL,
                   (uint32_t)KMOD_MF_BOOT,
                   (uint64_t)(KMOD_CAP_SYSCALL_IMPL | KMOD_CAP_LOG |
                              KMOD_CAP_MEM_ALLOC | KMOD_CAP_FS),
                   0,
                   "SSFL pure-module Linux syscall compatibility layer",
                   ssfl_mod_init, ssfl_mod_exit, 0, 0, 5000u, 200u);