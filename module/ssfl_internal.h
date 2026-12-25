// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL Linux 兼容模块内部共享声明。
 * 模块按职责拆成 core / vfs / fileops / mem / proc / entries 六个编译单元，
 * 通过本头文件共享状态、常量、结构与跨文件辅助函数。 */
#ifndef _SSFL_INTERNAL_H_
#define _SSFL_INTERNAL_H_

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
#include <klib/algorithm/art.h>
#include <fs/skyext4.h>
#include <fs/skyfat.h>

#include "ssfl_linux.h"

extern "C" void *kmalloc(size_t);
extern "C" void kfree(void *);
extern "C" art_tree *pid2proc_tree;
extern "C" spinlock_t PID2PROC_TREE_LOCK;

void ssfl_log_int(const char *tag, int32_t v);
void ssfl_log_str(const char *tag, const char *s);
bool ssfl_auxv_finalize_child(int32_t child, const char *exe_vpath);
extern "C" uint64_t ssfl_launch_tool_entry(uint64_t tool_id, uint64_t a1,
                                           uint64_t a2, uint64_t a3,
                                           uint64_t a4, uint64_t a5,
                                           void *frame);

extern "C" kmod_syscall_fn g_ssfl_eco_table[KMOD_ECO_SYSCALL_MAX];
extern "C" const uint32_t g_ssfl_eco_count;
extern const uint32_t g_supported_count;

/* 模块导入指针只在 core 中声明 .in 导入项，其余文件经访问器读取。 */
const kmod_vfs_ops_t *ssfl_vfs_ptr(void);
const kmod_time_ops_t *ssfl_time_ptr(void);
const kmod_rtc_ops_t *ssfl_rtc_ptr(void);
const kmod_sync_ops_t *ssfl_sync_ptr(void);
#define ssfl_vfs (ssfl_vfs_ptr())
#define ssfl_time (ssfl_time_ptr())
#define ssfl_rtc (ssfl_rtc_ptr())
#define sync (ssfl_sync_ptr())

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
    SSFL_VK_PROC_EXE_LINK = 9,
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
    uint8_t fd_cloexec;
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
    uint32_t exe_len;
    char cwd[kPathMax];
    char exe_path[kPathMax];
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

extern ssfl_proc_state g_procs[kMaxProc];
extern ssfl_pipe g_pipes[kMaxPipes];
extern int32_t g_lock;
extern bool g_ready;
int32_t ssfl_proc_exe_copy(int32_t pid, char *out, uint32_t cap);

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

uint64_t ssfl_lock(void);
void ssfl_unlock(uint64_t flags);
bool ssfl_ready(void);

/* 跨文件辅助函数原型由构建脚本从定义自动汇总。 */
void ssfl_pipe_ref_locked(int32_t id, int32_t end, int32_t delta);
pagemap_t * ssfl_pagemap(void);
bool ssfl_copy_from_user(void *dst, uint64_t src, uint64_t len);
bool ssfl_copy_to_user(uint64_t dst, const void *src, uint64_t len);
int32_t ssfl_user_cstr(char *dst, uint32_t cap, uint64_t uptr);
uint64_t ssfl_now_ms(void);
uint64_t ssfl_rtc_unix(void);
int32_t ssfl_cur_pid(void);
ssfl_proc_state * ssfl_proc_find_locked(int32_t pid, bool create);
ssfl_fd_entry * ssfl_fd_locked(ssfl_proc_state *p, int32_t lfd);
int32_t ssfl_fd_alloc_locked(ssfl_proc_state *p, int32_t min_fd);
void ssfl_get_cwd_copy(int32_t pid, char *out, uint32_t cap);
void ssfl_meta_from_entry(const ssfl_fd_entry *e, ssfl_fd_meta *m);
int32_t ssfl_fd_snapshot(int32_t lfd, ssfl_fd_meta *out);
int32_t ssfl_fd_lookup(int32_t lfd, int32_t *sky_fd_out, bool *is_dir_out);
int32_t ssfl_proc_fd_meta(int32_t target_fd, ssfl_fd_meta *out);
int32_t ssfl_alloc_fd_meta(const ssfl_fd_meta *m, uint32_t flags, int32_t *out_fd);
uint64_t ssfl_pipe_common(uint64_t pipefd_uptr, uint64_t flags_raw);
void ssfl_root_slash(char *path, uint32_t cap);
int32_t ssfl_norm_rc(int32_t rc);
uint32_t ssfl_fs_fstype(const char *rpath);
int32_t ssfl_fs_dir_open_raw(void *store, const char *rpath, uint32_t *fst_out);
int32_t ssfl_fs_dir_close_raw(void *store, uint32_t fst);
bool ssfl_fs_dir_next_raw(void *store, uint32_t fst, char *name, size_t cap, size_t *nlen, uint64_t *ino, uint8_t *dtype);
int32_t ssfl_real_dir_exists(const char *rpath);
int32_t ssfl_fs_dir_mk_rpath(const char *rpath);
int32_t ssfl_tmp_ensure(void);
int32_t ssfl_vpath_to_rpath(const char *vpath, char *out, uint32_t cap);
int32_t ssfl_normalize_vpath(const char *in, char *out, uint32_t cap);
int32_t ssfl_classify_vpath(const char *vpath, ssfl_path_info *pi);
int32_t ssfl_resolve_info(uint64_t upath, int32_t dirfd, ssfl_path_info *pi);
bool ssfl_vinfo_is_dir(const ssfl_path_info *pi);
uint64_t ssfl_hash_path(const char *s);
void ssfl_fill_stat_full(ssfl_stat *st, uint32_t mode, int64_t size, uint64_t ino, uint64_t nlink, uint64_t rdev);
void ssfl_dev_stat(const char *vpath, uint8_t kind, ssfl_stat *st);
int32_t ssfl_fs_stat_rpath(const char *rpath, bool follow, ssfl_stat *st);
int32_t ssfl_stat_from_meta(const ssfl_fd_meta *m, ssfl_stat *st);
int32_t ssfl_stat_from_pathinfo(const ssfl_path_info *pi, bool follow, ssfl_stat *st);
int32_t ssfl_open_common(uint64_t upath, int32_t dirfd, uint64_t flags, uint64_t mode);
uint64_t ssfl_close_common(uint64_t fd_raw);
uint64_t ssfl_pipe_read_common(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count);
uint64_t ssfl_pipe_write_common(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count);
uint64_t ssfl_read_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count);
uint64_t ssfl_write_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count);
uint64_t ssfl_pread_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count, uint64_t offset);
uint64_t ssfl_pwrite_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count, uint64_t offset);
uint64_t ssfl_lseek_common(uint64_t fd_raw, int64_t offset, uint64_t whence);
uint64_t ssfl_fstat_common(uint64_t fd_raw, uint64_t ubuf);
int32_t ssfl_stat_path_internal(uint64_t upath, int32_t dirfd, bool follow, ssfl_stat *st);
uint64_t ssfl_stat_common(uint64_t upath, int32_t dirfd, uint64_t ubuf, bool follow);
uint64_t ssfl_access_common(uint64_t upath, int32_t dirfd);
void ssfl_fdrec_fill(uint8_t *d, uint64_t ino, uint64_t off, const char *name, size_t nlen, uint8_t dtype);
void ssfl_uint_name(uint32_t v, char *out, uint32_t cap);
bool ssfl_vdir_entry_at(uint8_t vdir, uint32_t idx, char *name, uint32_t cap, uint8_t *dtype, uint64_t *ino);
uint64_t ssfl_getdent_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count);
uint64_t ssfl_mkdir_common(uint64_t upath, int32_t dirfd, uint64_t mode);
uint64_t ssfl_chdir_common(uint64_t upath);
uint64_t ssfl_fchdir_common(uint64_t fd_raw);
uint64_t ssfl_getcwd_common(uint64_t ubuf, uint64_t usize);
uint64_t ssfl_readlink_common(uint64_t upath, int32_t dirfd, uint64_t ubuf, uint64_t usize);
uint64_t ssfl_dup_common(uint64_t oldfd_raw, bool exact, int32_t target_fd);
uint64_t ssfl_dup2_common(uint64_t oldfd_raw, uint64_t newfd_raw);
uint64_t ssfl_fcntl_common(uint64_t fd_raw, uint64_t cmd, uint64_t arg);
uint64_t ssfl_readv_common(uint64_t fd_raw, uint64_t iov_ptr, uint64_t iovcnt);
uint64_t ssfl_writev_common(uint64_t fd_raw, uint64_t iov_ptr, uint64_t iovcnt);
int32_t ssfl_real_path_of(uint64_t upath, int32_t dirfd, char *out, uint32_t cap);
int32_t ssfl_real_path_of_meta(const ssfl_fd_meta *m, char *out, uint32_t cap);
uint64_t ssfl_statx_common(uint64_t dirfd_raw, uint64_t upath_raw, uint64_t flags, uint64_t mask, uint64_t ubuf);
uint64_t ssfl_openat2_common(uint64_t dirfd_raw, uint64_t upath_raw, uint64_t how_ptr, uint64_t how_size);
uint64_t ssfl_unlink_common(uint64_t upath, int32_t dirfd, bool is_dir);
uint64_t ssfl_rename_common(uint64_t olddir_raw, uint64_t oldpath, uint64_t newdir_raw, uint64_t newpath, uint64_t flags);
uint64_t ssfl_link_common(uint64_t oldpath, uint64_t newpath, int32_t newdir, bool symlink, uint64_t target);
uint64_t ssfl_truncate_common(uint64_t upath, int32_t dirfd, int64_t len);
uint64_t ssfl_ftruncate_common(uint64_t fd_raw, int64_t len);
uint64_t ssfl_chmod_common(uint64_t upath, int32_t dirfd, uint64_t mode, uint64_t fd_raw, bool by_fd);
uint64_t ssfl_chown_common(uint64_t upath, int32_t dirfd, uint64_t uid, uint64_t gid, uint64_t fd_raw, bool by_fd);
uint64_t ssfl_utimens_common(uint64_t upath, int32_t dirfd, uint64_t times_ptr);
uint64_t ssfl_pipe_sys_common(uint64_t a0, uint64_t flags, bool pipe2);
uint64_t ssfl_mmap_common(uint64_t addr, uint64_t length, uint64_t prot, uint64_t flags, uint64_t fd, uint64_t offset);
uint64_t ssfl_mremap_common(uint64_t old_addr, uint64_t old_size, uint64_t new_size, uint64_t flags, uint64_t new_addr);
uint64_t ssfl_munmap_common(uint64_t addr, uint64_t length);
uint64_t ssfl_mprotect_common(uint64_t addr, uint64_t len, uint64_t prot);
uint64_t ssfl_brk_common(uint64_t addr);
uint64_t ssfl_arch_prctl_common(uint64_t code, uint64_t addr);
uint64_t ssfl_uname_common(uint64_t ubuf);
uint64_t ssfl_sysinfo_common(uint64_t ubuf);
uint64_t ssfl_gettimeofday_common(uint64_t tv_ptr, uint64_t tz_ptr);
uint64_t ssfl_clock_gettime_common(uint64_t clkid, uint64_t tp);
uint64_t ssfl_clock_getres_common(uint64_t clkid, uint64_t tp);
uint64_t ssfl_nanosleep_common(uint64_t req_ptr, uint64_t rem_ptr);
uint64_t ssfl_getrlimit_common(uint64_t res, uint64_t ubuf);
uint64_t ssfl_prlimit64_common(uint64_t pid, uint64_t res, uint64_t new_rlim, uint64_t old_rlim);
uint64_t ssfl_umask_common(uint64_t mask);
uint64_t ssfl_prctl_common(uint64_t opt, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
uint64_t ssfl_futex_common(uint64_t uaddr, uint64_t op, uint64_t val, uint64_t timeout, uint64_t uaddr2, uint64_t val3);
uint64_t ssfl_wait4_common(uint64_t pid, uint64_t status_ptr, uint64_t options, uint64_t rusage_ptr);
uint64_t ssfl_kill_common(uint64_t pid, uint64_t sig);
uint64_t ssfl_fork_common(void *frame);
uint64_t ssfl_getrandom_common(uint64_t ubuf, uint64_t len, uint64_t flags);
uint64_t ssfl_ioctl_common(uint64_t fd, uint64_t req, uint64_t arg);
uint64_t ssfl_dir_mk_common(uint64_t upath, uint64_t mode);
uint64_t ssfl_exit_common(uint64_t code);
uint64_t ssfl_sched_getaffinity_common(uint64_t pid, uint64_t cpusetsize, uint64_t mask_ptr);
uint64_t ssfl_sched_getparam_common(uint64_t pid, uint64_t param_ptr);
uint64_t ssfl_sched_rr_interval_common(uint64_t pid, uint64_t ts_ptr);
uint64_t ssfl_getresuid_common(uint64_t ruid_ptr, uint64_t euid_ptr, uint64_t suid_ptr);
uint64_t ssfl_sigaltstack_common(uint64_t ss_ptr, uint64_t old_ptr);
uint64_t ssfl_times_common(uint64_t ubuf);
uint64_t ssfl_getrusage_common(uint64_t who, uint64_t usage_ptr);
uint64_t ssfl_setitimer_zero_common(uint64_t which, uint64_t curr_ptr);
uint64_t ssfl_getgroups_common(uint64_t size, uint64_t list_ptr);
uint64_t ssfl_sigpending_common(uint64_t set_ptr, uint64_t sigsetsize);
uint64_t ssfl_mincore_common(uint64_t addr, uint64_t length, uint64_t vec);
uint64_t ssfl_execve_common(uint64_t upath, uint64_t argv, uint64_t envp);
uint64_t ssfl_clone_common(uint64_t flags, uint64_t stack, uint64_t ptid, uint64_t ctid, uint64_t tls, void *frame);

uint64_t ssfl_utime_common(uint64_t upath, uint64_t ubuf);
uint64_t ssfl_utimes_common(uint64_t upath, uint64_t utv);
#endif
