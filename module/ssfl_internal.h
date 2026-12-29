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

/* ---- skygui 客户端调用号 335 / 原生桥槽 403（ssfl_gui.cpp） ---- */
void ssfl_gui_release_pid(int32_t pid);
extern "C" uint64_t ssfl_gui_client_entry(uint64_t a0, uint64_t a1, uint64_t a2,
                                          uint64_t a3, uint64_t a4, uint64_t a5,
                                          void *frame);
extern "C" uint64_t ssfl_gui_bridge_entry(uint64_t a0, uint64_t a1, uint64_t a2,
                                          uint64_t a3, uint64_t a4, uint64_t a5,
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
constexpr uint32_t kLinuxO_RDONLY = 0u;
constexpr uint32_t kLinuxO_WRONLY = 1u;
constexpr uint32_t kLinuxO_RDWR = 2u;
constexpr uint32_t kLinuxO_CREAT = 0100u;
constexpr uint32_t kLinuxO_EXCL = 0200u;
constexpr uint32_t kLinuxO_TRUNC = 01000u;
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

/* ---- 内核凭据 ABI 镜像（与 kernel/include/security/sky_cred.h 同布局） ----
 * 头文件由内核侧 Agent 并行提供；本模块保留一份定长镜像，符号经
 * "kernel.cred.v1" 契约导入，缺失时退回本地 root 状态。 */
constexpr uint32_t kSsflCredMaxGroups = 32u;
constexpr uint32_t kSsflCredInvalidId = 0xFFFFFFFFu;
constexpr uint32_t kSsflAccessFOk = 0u;
constexpr uint32_t kSsflAccessXOk = 1u;
constexpr uint32_t kSsflAccessWOk = 2u;
constexpr uint32_t kSsflAccessROk = 4u;

#define SSFL_KMOD_CONTRACT_CRED "kernel.cred.v1"

struct ssfl_cred_t {
    uint32_t uid, euid, suid, fsuid;
    uint32_t gid, egid, sgid, fsgid;
    uint32_t ngroups;
    uint32_t groups[kSsflCredMaxGroups];
    uint32_t session_id;
    uint32_t securebits;
};
static_assert(sizeof(ssfl_cred_t) == 172u, "sky_cred_t mirror layout");

/* 与 kernel sky_cred.h 对齐：GetCurrent 无返回值（无上下文写 root），
 * SetCurrent 返回 0 / 负 errno。 */
typedef void (*ssfl_cred_get_fn)(ssfl_cred_t *out);
typedef int32_t (*ssfl_cred_set_fn)(const ssfl_cred_t *in);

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
    SSFL_VK_DEV_FULL = 10,
    SSFL_VK_MEMFD = 11,
    SSFL_VK_EVENTFD = 12,
    SSFL_VK_TIMERFD = 13,
    SSFL_VK_EPOLL = 14,
    SSFL_VK_SIGNALFD = 15,
    SSFL_VK_INOTIFY = 16,
    SSFL_VK_SOCKET = 17,
    SSFL_VK_MQ = 18,
};

constexpr uint32_t kPollIn = 0x001u;
constexpr uint32_t kPollPri = 0x002u;
constexpr uint32_t kPollOut = 0x004u;
constexpr uint32_t kPollErr = 0x008u;
constexpr uint32_t kPollHup = 0x010u;
constexpr uint32_t kPollNval = 0x020u;
constexpr uint32_t kPollRdnorm = 0x040u;
constexpr uint32_t kPollWrnorm = 0x100u;
constexpr uint32_t kPollRdhup = 0x2000u;

struct ssfl_sigaction_k {
    uint64_t handler;
    uint64_t flags;
    uint64_t restorer;
    uint64_t mask;
};

constexpr uint32_t kSigMax = 64u;
constexpr uint64_t kSigUnblockable = (1ull << (9u - 1u)) | (1ull << (19u - 1u));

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
    int32_t obj_id;   /* 扩展对象编号：memfd/eventfd/timerfd/epoll/inotify/socket/mq */
    int32_t mq_flags; /* 消息队列打开标志 */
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
    int32_t obj_id;
    int32_t mq_flags;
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
    /* POSIX 身份与作业控制：初始身份镜像内核当前 cred（缺省退回 root 0）。 */
    uint32_t uid, euid, suid;
    uint32_t gid, egid, sgid;
    uint32_t fsuid, fsgid;
    uint32_t ngroups;
    uint32_t groups[kSsflCredMaxGroups];
    uint32_t session_id;
    int32_t pgid, sid;
    uint32_t personality;
    uint32_t no_new_privs;
    uint32_t dumpable;
    uint32_t child_subreaper;
    int32_t pdeathsig;
    uint64_t set_tid_addr;
    uint64_t robust_head;
    uint32_t robust_len;
    uint32_t ioprio;              /* 保存的 Linux ioprio（默认 BE 优先级 4） */
    char comm[16];                 /* PR_SET_NAME/PR_GET_NAME 线程名 */
    uint32_t cap_eff, cap_prm, cap_inh, cap_bnd; /* 模块本地能力位 */
    /* 信号：阻塞集、待决集、处置表和挂起信号的 siginfo 备份。 */
    uint64_t sig_blocked;
    uint64_t sig_pending;
    ssfl_sigaction_k sig_act[kSigMax + 1u];
    uint64_t sig_info[kSigMax + 1u][16u];
    uint64_t sig_alt_sp;
    uint32_t sig_alt_size;
    int32_t sig_alt_flags;
    uint64_t sig_tramp;
    uint64_t sig_restorer_default;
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

static inline int32_t ssfl_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int32_t)pa[i] - (int32_t)pb[i];
    }
    return 0;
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
uint64_t ssfl_access_common(uint64_t upath, int32_t dirfd, uint32_t mode);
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
uint64_t ssfl_utime_apply_common(uint64_t upath, int32_t dirfd,
                                 uint64_t atime, uint64_t mtime);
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

/* ---- 信号与 signalfd（ssfl_signal.cpp） ---- */
uint64_t ssfl_signal_post(uint64_t ret, void *frame);
int32_t ssfl_signal_send_pid(int32_t pid, int32_t sig, int32_t code,
                             uint64_t uaddr);
int32_t ssfl_signal_queue_info(int32_t pid, int32_t sig, const uint8_t *info);
uint64_t ssfl_rt_sigaction_common(uint64_t sig, uint64_t act, uint64_t oldact,
                                  uint64_t sigsetsize);
uint64_t ssfl_rt_sigprocmask_common(uint64_t how, uint64_t set, uint64_t oldset,
                                    uint64_t sigsetsize);
uint64_t ssfl_rt_sigreturn_common(void *frame);
uint64_t ssfl_rt_sigpending_common(uint64_t set, uint64_t sigsetsize);
uint64_t ssfl_rt_sigtimedwait_common(uint64_t set, uint64_t info,
                                     uint64_t timeout, uint64_t sigsetsize);
uint64_t ssfl_rt_sigqueueinfo_common(uint64_t pid, uint64_t sig, uint64_t info);
uint64_t ssfl_rt_tgsigqueueinfo_common(uint64_t tgid, uint64_t tid,
                                       uint64_t sig, uint64_t info);
uint64_t ssfl_rt_sigsuspend_common(uint64_t set, uint64_t sigsetsize);
uint64_t ssfl_sigaltstack_common2(uint64_t ss, uint64_t oldss);
uint64_t ssfl_pause_common(void);
uint64_t ssfl_tkill_common(uint64_t tid, uint64_t sig);
uint64_t ssfl_tgkill_common(uint64_t tgid, uint64_t tid, uint64_t sig);
uint64_t ssfl_signalfd_common(uint64_t fd, uint64_t mask, uint64_t siz,
                              uint64_t flags, bool is4);
bool ssfl_signalfd_read(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                        uint64_t *out);
void ssfl_signalfd_close(int32_t id);
void ssfl_signalfd_ref(int32_t id, int32_t delta);
uint32_t ssfl_signalfd_poll(const ssfl_fd_meta *m, uint32_t events);
void ssfl_signalfd_take_mask(int32_t id, uint64_t *out);

/* ---- 扩展描述符分发（ssfl_ipc.cpp） ---- */
bool ssfl_extra_read(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                     uint64_t *out);
bool ssfl_extra_write(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                      uint64_t *out);
bool ssfl_extra_lseek(const ssfl_fd_meta *m, int64_t offset, uint64_t whence,
                      uint64_t *out);
bool ssfl_extra_stat(const ssfl_fd_meta *m, ssfl_stat *st);
bool ssfl_extra_truncate(const ssfl_fd_meta *m, int64_t len, bool *handled,
                         uint64_t *rc);
void ssfl_extra_close(uint8_t kind, int32_t obj_id);
void ssfl_extra_ref(uint8_t kind, int32_t obj_id, int32_t delta);
uint32_t ssfl_extra_poll(const ssfl_fd_meta *m, uint32_t events);
uint64_t ssfl_extra_ioctl(const ssfl_fd_meta *m, uint64_t req, uint64_t arg,
                          bool *handled);
uint64_t ssfl_extra_read_pread(const ssfl_fd_meta *m, uint64_t ubuf,
                               uint64_t count, uint64_t offset, bool *handled);
uint64_t ssfl_extra_write_pwrite(const ssfl_fd_meta *m, uint64_t ubuf,
                                 uint64_t count, uint64_t offset, bool *handled);

/* ---- poll/select/epoll/eventfd/timerfd/inotify/mqueue/SysV IPC ---- */
int32_t ssfl_fd_ready(const ssfl_fd_meta *m, uint32_t events);
int32_t ssfl_poll_do(uint64_t fds_ptr, uint64_t nfds, int64_t timeout_ms);
uint64_t ssfl_poll_common(uint64_t fds, uint64_t nfds, uint64_t timeout);
uint64_t ssfl_select_common(uint64_t nfds, uint64_t rfds, uint64_t wfds,
                            uint64_t efds, uint64_t timeout,
                            uint64_t sigmask_arg, bool pselect6);
uint64_t ssfl_ppoll_common(uint64_t fds, uint64_t nfds, uint64_t tsp,
                           uint64_t sigmask, uint64_t sigsetsize);
uint64_t ssfl_eventfd_common(uint64_t initval, uint64_t flags, bool is2);
uint64_t ssfl_epoll_create_common(uint64_t size, uint64_t flags, bool is1);
uint64_t ssfl_epoll_ctl_common(uint64_t epfd, uint64_t op, uint64_t fd,
                               uint64_t event_ptr);
uint64_t ssfl_epoll_wait_common(uint64_t epfd, uint64_t events, uint64_t max,
                                uint64_t timeout, uint64_t sigmask,
                                uint64_t sigsetsize, bool has_sigmask,
                                bool use_timespec);
uint64_t ssfl_timerfd_create_common(uint64_t clockid, uint64_t flags);
uint64_t ssfl_timerfd_settime_common(uint64_t fd, uint64_t flags,
                                     uint64_t newv, uint64_t oldv);
uint64_t ssfl_timerfd_gettime_common(uint64_t fd, uint64_t cur);
uint64_t ssfl_inotify_init_common(uint64_t flags, bool is1);
uint64_t ssfl_inotify_add_common(uint64_t fd, uint64_t path, uint64_t mask);
uint64_t ssfl_inotify_rm_common(uint64_t fd, uint64_t wd);
void ssfl_inotify_emit(const char *vpath, uint32_t mask, const char *name);
uint64_t ssfl_mq_open_common(uint64_t name, uint64_t oflag, uint64_t mode,
                             uint64_t attr);
uint64_t ssfl_mq_unlink_common(uint64_t name);
uint64_t ssfl_mq_timedsend_common(uint64_t fd, uint64_t msg, uint64_t len,
                                  uint64_t prio, uint64_t abs_timeout);
uint64_t ssfl_mq_timedreceive_common(uint64_t fd, uint64_t msg, uint64_t len,
                                     uint64_t prio_ptr, uint64_t abs_timeout);
uint64_t ssfl_mq_notify_common(uint64_t fd, uint64_t sevp);
uint64_t ssfl_mq_getsetattr_common(uint64_t fd, uint64_t newattr,
                                   uint64_t oldattr);
uint64_t ssfl_shmget_common(uint64_t key, uint64_t size, uint64_t shmflg);
uint64_t ssfl_shmat_common(uint64_t shmid, uint64_t shmaddr, uint64_t shmflg);
uint64_t ssfl_shmctl_common(uint64_t shmid, uint64_t cmd, uint64_t buf);
uint64_t ssfl_shmdt_common(uint64_t addr);
uint64_t ssfl_semget_common(uint64_t key, uint64_t nsems, uint64_t semflg);
uint64_t ssfl_semop_common(uint64_t semid, uint64_t sops, uint64_t nsops);
uint64_t ssfl_semtimedop_common(uint64_t semid, uint64_t sops, uint64_t nsops,
                                uint64_t timeout);
uint64_t ssfl_semctl_common(uint64_t semid, uint64_t semnum, uint64_t cmd,
                            uint64_t arg);
uint64_t ssfl_msgget_common(uint64_t key, uint64_t msgflg);
uint64_t ssfl_msgsnd_common(uint64_t msqid, uint64_t msgp, uint64_t msgsz,
                            uint64_t msgflg);
uint64_t ssfl_msgrcv_common(uint64_t msqid, uint64_t msgp, uint64_t msgsz,
                            uint64_t msgtyp, uint64_t msgflg);
uint64_t ssfl_msgctl_common(uint64_t msqid, uint64_t cmd, uint64_t buf);
uint64_t ssfl_ioctl_common2(uint64_t fd, uint64_t req, uint64_t arg);

/* ---- 套接字（ssfl_socket.cpp） ---- */
uint64_t ssfl_socket_common(uint64_t domain, uint64_t type, uint64_t proto);
uint64_t ssfl_connect_common(uint64_t fd, uint64_t addr, uint64_t len);
uint64_t ssfl_accept_common(uint64_t fd, uint64_t addr, uint64_t alen,
                            uint64_t flags, bool is4);
uint64_t ssfl_sendto_common(uint64_t fd, uint64_t buf, uint64_t len,
                            uint64_t flags, uint64_t addr, uint64_t alen);
uint64_t ssfl_recvfrom_common(uint64_t fd, uint64_t buf, uint64_t len,
                              uint64_t flags, uint64_t addr, uint64_t alen);
uint64_t ssfl_sendmsg_common(uint64_t fd, uint64_t msg, uint64_t flags);
uint64_t ssfl_recvmsg_common(uint64_t fd, uint64_t msg, uint64_t flags);
uint64_t ssfl_shutdown_common(uint64_t fd, uint64_t how);
uint64_t ssfl_bind_common(uint64_t fd, uint64_t addr, uint64_t len);
uint64_t ssfl_listen_common(uint64_t fd, uint64_t backlog);
uint64_t ssfl_getsockname_common(uint64_t fd, uint64_t addr, uint64_t alen);
uint64_t ssfl_getpeername_common(uint64_t fd, uint64_t addr, uint64_t alen);
uint64_t ssfl_socketpair_common(uint64_t domain, uint64_t type, uint64_t proto,
                                uint64_t sv);
uint64_t ssfl_setsockopt_common(uint64_t fd, uint64_t level, uint64_t opt,
                                uint64_t val, uint64_t len);
uint64_t ssfl_getsockopt_common(uint64_t fd, uint64_t level, uint64_t opt,
                                uint64_t val, uint64_t len_ptr);
uint64_t ssfl_sendmmsg_common(uint64_t fd, uint64_t mmsg, uint64_t vlen,
                              uint64_t flags);
uint64_t ssfl_recvmmsg_common(uint64_t fd, uint64_t mmsg, uint64_t vlen,
                              uint64_t flags, uint64_t timeout);
bool ssfl_sock_read(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                    uint64_t *out);
bool ssfl_sock_write(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                     uint64_t *out);
bool ssfl_sock_stat(const ssfl_fd_meta *m, ssfl_stat *st);
void ssfl_sock_close(int32_t id);
void ssfl_sock_ref(int32_t id, int32_t delta);
uint32_t ssfl_sock_poll(const ssfl_fd_meta *m, uint32_t events);
uint64_t ssfl_sock_ioctl(const ssfl_fd_meta *m, uint64_t req, uint64_t arg,
                         bool *handled);

/* ---- 文件系统扩展与 memfd（ssfl_fs_extra.cpp） ---- */
uint64_t ssfl_getdents_old_common(uint64_t fd, uint64_t dirp, uint64_t count);
uint64_t ssfl_statfs_common(uint64_t path, uint64_t buf, uint64_t size,
                            bool by_fd);
uint64_t ssfl_mknod_common(uint64_t path, int32_t dirfd, uint64_t mode,
                           uint64_t dev);
uint64_t ssfl_fchownat_common(int32_t dirfd, uint64_t path, uint64_t uid,
                              uint64_t gid, uint64_t flags);
uint64_t ssfl_fchmodat_common(int32_t dirfd, uint64_t path, uint64_t mode,
                              uint64_t flags);
uint64_t ssfl_faccessat2_common(int32_t dirfd, uint64_t path, uint64_t mode,
                                uint64_t flags);
uint64_t ssfl_renameat2_common(int32_t od, uint64_t op, int32_t nd,
                               uint64_t np, uint64_t flags);
uint64_t ssfl_futimesat_common(int32_t dirfd, uint64_t path, uint64_t times);
uint64_t ssfl_fallocate_common(uint64_t fd, uint64_t mode, uint64_t off,
                               uint64_t len);
uint64_t ssfl_copy_file_range_common(uint64_t fd_in, uint64_t off_in,
                                     uint64_t fd_out, uint64_t off_out,
                                     uint64_t len, uint64_t flags);
uint64_t ssfl_sendfile_common(uint64_t fd_out, uint64_t fd_in,
                              uint64_t off_ptr, uint64_t count);
uint64_t ssfl_splice_common(uint64_t fd_in, uint64_t off_in, uint64_t fd_out,
                            uint64_t off_out, uint64_t len, uint64_t flags);
uint64_t ssfl_tee_common(uint64_t fd_in, uint64_t fd_out, uint64_t len,
                         uint64_t flags);
uint64_t ssfl_vmsplice_common(uint64_t fd, uint64_t iov, uint64_t nr,
                              uint64_t flags);
uint64_t ssfl_xattr_common(int32_t dirfd, uint64_t path, uint64_t name,
                           uint64_t value, uint64_t size, uint64_t flags,
                           uint64_t op, bool by_fd);
uint64_t ssfl_memfd_create_common(uint64_t name, uint64_t flags);
uint64_t ssfl_memfd_secret_common(uint64_t flags);
bool ssfl_memfd_read(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                     uint64_t offset, bool has_offset, uint64_t *out);
/* 供 mmap 取后备物理帧快照：锁定对象、确保 want_bytes 存在，phys_out 填帧号；
 * 返回真实页数，失败返回 0。帧的共享引用由 mmap 挂载时 RefSharedPhys 建立。 */
uint32_t ssfl_memfd_backing_snapshot(const ssfl_fd_meta *m, uint32_t want_bytes,
                                      uint64_t *phys_out);
bool ssfl_memfd_write(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                      uint64_t offset, bool has_offset, uint64_t *out);
bool ssfl_memfd_lseek(const ssfl_fd_meta *m, int64_t offset, uint64_t whence,
                      uint64_t *out);
bool ssfl_memfd_stat(const ssfl_fd_meta *m, ssfl_stat *st);
bool ssfl_memfd_truncate(const ssfl_fd_meta *m, int64_t len, uint64_t *rc);
void ssfl_memfd_close(int32_t id);
void ssfl_memfd_ref(int32_t id, int32_t delta);
uint32_t ssfl_memfd_poll(const ssfl_fd_meta *m, uint32_t events);

/* ---- 杂项系统调用（ssfl_misc.cpp） ---- */
uint64_t ssfl_time_common(uint64_t tloc);
uint64_t ssfl_settimeofday_common(uint64_t tv, uint64_t tz);
uint64_t ssfl_clock_settime_common(uint64_t clkid, uint64_t tp);
uint64_t ssfl_adjtimex_common(uint64_t tx);
uint64_t ssfl_clock_adjtime_common(uint64_t clkid, uint64_t tx);
uint64_t ssfl_getitimer_common(uint64_t which, uint64_t cur);
uint64_t ssfl_setitimer_common(uint64_t which, uint64_t newv, uint64_t oldv);
uint64_t ssfl_alarm_common(uint64_t seconds);
uint64_t ssfl_personality_common(uint64_t persona);
uint64_t ssfl_prctl_common2(uint64_t opt, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4);
uint64_t ssfl_setrlimit_common(uint64_t res, uint64_t rlim);
uint64_t ssfl_sched_setparam_common(uint64_t pid, uint64_t param);
uint64_t ssfl_sched_setscheduler_common(uint64_t pid, uint64_t pol,
                                        uint64_t param);
uint64_t ssfl_sched_getscheduler_common(uint64_t pid);
uint64_t ssfl_sched_setaffinity_common(uint64_t pid, uint64_t size,
                                       uint64_t mask);
uint64_t ssfl_sched_attr_common(uint64_t pid, uint64_t attr, uint64_t size,
                                bool set);
uint64_t ssfl_getpriority_common(uint64_t which, uint64_t who);
uint64_t ssfl_setpriority_common(uint64_t which, uint64_t who, uint64_t prio);
uint64_t ssfl_getgroups_common2(uint64_t size, uint64_t list);
uint64_t ssfl_setgroups_common(uint64_t size, uint64_t list);
uint64_t ssfl_capget_common(uint64_t hdr, uint64_t data);
uint64_t ssfl_capset_common(uint64_t hdr, uint64_t data);
uint64_t ssfl_waitid_common(uint64_t which, uint64_t pid, uint64_t info,
                            uint64_t options, uint64_t rusage);
uint64_t ssfl_close_range_common(uint64_t first, uint64_t last, uint64_t flags);
uint64_t ssfl_dup3_common(uint64_t oldfd, uint64_t newfd, uint64_t flags);
uint64_t ssfl_execveat_common(uint64_t dirfd, uint64_t path, uint64_t argv,
                              uint64_t envp, uint64_t flags);
uint64_t ssfl_clone3_common(uint64_t uargs, uint64_t size, void *frame);
uint64_t ssfl_tkill_tgkill_check(uint64_t tgid, uint64_t tid, uint64_t sig,
                                 bool check_tgid);
uint64_t ssfl_process_vm_common(uint64_t pid, uint64_t local_iov,
                                uint64_t liovcnt, uint64_t remote_iov,
                                uint64_t riovcnt, uint64_t flags,
                                bool write_remote);
uint64_t ssfl_process_madvise_common(uint64_t pidfd, uint64_t iov, uint64_t cnt,
                                     uint64_t advice, uint64_t flags);
uint64_t ssfl_kcmp_common(uint64_t pid1, uint64_t pid2, uint64_t type,
                          uint64_t idx1, uint64_t idx2);
uint64_t ssfl_membarrier_common(uint64_t cmd, uint64_t flags, uint64_t cpu);
uint64_t ssfl_rseq_common(uint64_t rseq, uint64_t len, uint64_t sig,
                          uint64_t flags);
uint64_t ssfl_cachestat_common(uint64_t fd, uint64_t cstat_range,
                               uint64_t cstat, uint64_t flags);
uint64_t ssfl_map_shadow_stack_common(uint64_t addr, uint64_t size,
                                      uint64_t flags);
uint64_t ssfl_set_numa_stub(uint64_t a0, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4);
uint64_t ssfl_sethostname_common(uint64_t name, uint64_t len, bool domain);
uint64_t ssfl_keyctl_common(uint64_t op, uint64_t a2, uint64_t a3,
                            uint64_t a4, uint64_t a5);
uint64_t ssfl_add_key_common(uint64_t type, uint64_t desc, uint64_t payload,
                             uint64_t plen, uint64_t ringid);
uint64_t ssfl_request_key_common(uint64_t type, uint64_t desc, uint64_t callout,
                                 uint64_t dest);
uint64_t ssfl_fsopen_like(uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4);
void ssfl_misc_itimers_tick(void);
uint64_t ssfl_timer_create_common(uint64_t clkid, uint64_t sevp, uint64_t tidp);
uint64_t ssfl_timer_settime_common(uint64_t tid, uint64_t flags, uint64_t newv,
                                   uint64_t oldv);
uint64_t ssfl_timer_gettime_common(uint64_t tid, uint64_t cur);
uint64_t ssfl_timer_getoverrun_common(uint64_t tid);
uint64_t ssfl_timer_delete_common(uint64_t tid);
uint64_t ssfl_clock_nanosleep_common(uint64_t clkid, uint64_t flags,
                                     uint64_t req, uint64_t rem);
uint64_t ssfl_pidfd_open_common(uint64_t pid, uint64_t flags);
uint64_t ssfl_pidfd_send_signal_common(uint64_t pidfd, uint64_t sig,
                                       uint64_t info, uint64_t flags);
uint64_t ssfl_pidfd_getfd_common(uint64_t pidfd, uint64_t targetfd,
                                 uint64_t flags);
uint64_t ssfl_setuid_common(uint64_t uid);
uint64_t ssfl_setgid_common(uint64_t gid);
uint64_t ssfl_setreuid_common(uint64_t ruid, uint64_t euid);
uint64_t ssfl_setregid_common(uint64_t rgid, uint64_t egid);
uint64_t ssfl_setresuid_common(uint64_t r, uint64_t e, uint64_t s);
uint64_t ssfl_setresgid_common(uint64_t r, uint64_t e, uint64_t s);
uint64_t ssfl_getresgid_common(uint64_t r, uint64_t e, uint64_t s);
uint64_t ssfl_setfsuid_common(uint64_t uid);
uint64_t ssfl_setfsgid_common(uint64_t gid);
uint64_t ssfl_getuid_common(void);
uint64_t ssfl_geteuid_common(void);
uint64_t ssfl_getgid_common(void);
uint64_t ssfl_getegid_common(void);

/* ---- 凭据桥接与权限判定（ssfl_core.cpp） ---- */
bool ssfl_cred_kernel_available(void);
int32_t ssfl_cred_kernel_get(ssfl_cred_t *out);
int32_t ssfl_cred_kernel_set(const ssfl_cred_t *in);
/* 从内核当前 cred 回填本地进程状态；内核符号缺失时保留本地值。 */
void ssfl_cred_sync_from_kernel(ssfl_proc_state *p);
/* 把本地进程状态提交到内核 cred；失败时回读内核刷新本地。 */
void ssfl_cred_commit(ssfl_proc_state *p);
bool ssfl_cred_in_group(const ssfl_proc_state *p, uint32_t gid);
/* want 为 kSsflAccessR/W/X 位组合；返回 0 放行，-EACCES 拒绝。 */
int32_t ssfl_perm_check(const ssfl_proc_state *p, uint32_t mode,
                        uint32_t uid, uint32_t gid, uint32_t want);
bool ssfl_perm_chmod_allowed(const ssfl_proc_state *p, uint32_t file_uid);
bool ssfl_perm_chown_allowed(const ssfl_proc_state *p);
/* 取父目录 rpath（就地改写副本）；失败返回 false。 */
bool ssfl_parent_rpath(const char *rpath, char *out, uint32_t cap);
uint64_t ssfl_setpgid_common(uint64_t pid, uint64_t pgid);
uint64_t ssfl_getpgid_common(uint64_t pid);
uint64_t ssfl_setsid_common(void);
uint64_t ssfl_getsid_common(uint64_t pid);
uint64_t ssfl_flock_common(uint64_t fd, uint64_t op);
uint64_t ssfl_fadvise_common(uint64_t fd, uint64_t off, uint64_t len,
                             uint64_t advice);
uint64_t ssfl_ustat_common(uint64_t dev, uint64_t ubuf);
uint64_t ssfl_sched_priority_max_common(uint64_t policy);
uint64_t ssfl_sched_priority_min_common(uint64_t policy);

/* ---- 扩展系统调用分派与生命周期钩子（ssfl_ext_*.cpp） ---- */
extern "C" uint64_t ssfl_ext_io_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                         uint64_t a2, uint64_t a3, uint64_t a4,
                                         uint64_t a5);
extern "C" uint64_t ssfl_ext_proc_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                           uint64_t a2, uint64_t a3, uint64_t a4,
                                           uint64_t a5);
extern "C" uint64_t ssfl_ext_ipc_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                          uint64_t a2, uint64_t a3, uint64_t a4,
                                          uint64_t a5);
extern "C" uint64_t ssfl_ext_sec_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                          uint64_t a2, uint64_t a3, uint64_t a4,
                                          uint64_t a5);
extern "C" uint64_t ssfl_ext_ctrl_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                           uint64_t a2, uint64_t a3, uint64_t a4,
                                           uint64_t a5);
extern "C" uint64_t ssfl_ext_async_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                            uint64_t a2, uint64_t a3, uint64_t a4,
                                            uint64_t a5);
extern "C" int64_t ssfl_ext_sec_check(uint32_t nr, uint64_t a0, uint64_t a1,
                                      uint64_t a2, uint64_t a3, uint64_t a4,
                                      uint64_t a5);
extern "C" void ssfl_ext_sec_release_pid(int32_t pid);
extern "C" int32_t ssfl_ext_sec_landlock_check(const char *vpath, uint32_t want);
extern "C" void ssfl_ext_ctrl_on_exit(int32_t pid);
extern "C" void ssfl_ext_ctrl_on_fork(int32_t child, int32_t parent);
extern "C" void ssfl_ext_async_release_pid(int32_t pid);
#endif
