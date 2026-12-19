// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 用户态自检探针：不依赖 libc，只用固定调试输出槽 24 与 SSFL Linux 入口。 */
#include <stdint.h>
#include "../include/ssfl_linux.h"

#define SKY_NR_DBGSOUT 24u
#define SKY_NR_EXIT    9u

static inline long sky_syscall6(uint64_t nr, uint64_t a0, uint64_t a1,
                                uint64_t a2, uint64_t a3, uint64_t a4,
                                uint64_t a5)
{
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8  __asm__("r8")  = a4;
    register uint64_t r9  __asm__("r9")  = a5;
    register uint64_t rax __asm__("rax") = nr;
    __asm__ volatile("syscall"
        : "+a"(rax)
        : "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return (long)rax;
}

static long slen(const char *s)
{
    long n = 0;
    while (s[n]) n++;
    return n;
}

static void log_msg(const char *s)
{
    sky_syscall6(SKY_NR_DBGSOUT, (uint64_t)s, (uint64_t)slen(s), 0, 0, 0, 0);
}

static void log_i64(const char *prefix, long v, const char *suffix)
{
    char b[128];
    int p = 0;
    while (*prefix && p < 110) b[p++] = *prefix++;
    if (v < 0) { b[p++] = '-'; v = -v; }
    char d[24];
    int dn = 0;
    unsigned long uv = (unsigned long)v;
    if (uv == 0) d[dn++] = '0';
    while (uv > 0 && dn < 22) { d[dn++] = (char)('0' + uv % 10); uv /= 10; }
    while (dn > 0 && p < 122) b[p++] = d[--dn];
    while (*suffix && p < 126) b[p++] = *suffix++;
    b[p++] = '\n';
    sky_syscall6(SKY_NR_DBGSOUT, (uint64_t)b, (uint64_t)p, 0, 0, 0, 0);
}

static void log_hex(const char *prefix, unsigned long v, const char *suffix)
{
    char b[128];
    int p = 0;
    while (*prefix && p < 100) b[p++] = *prefix++;
    b[p++] = '0'; b[p++] = 'x';
    int started = 0;
    for (int i = 15; i >= 0; i--) {
        unsigned d = (unsigned)((v >> (4 * i)) & 0xfu);
        if (d || started || i == 0) {
            started = 1;
            b[p++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        }
    }
    while (*suffix && p < 125) b[p++] = *suffix++;
    b[p++] = '\n';
    sky_syscall6(SKY_NR_DBGSOUT, (uint64_t)b, (uint64_t)p, 0, 0, 0, 0);
}

static int g_pass, g_fail;
static void check(const char *name, int ok, long detail)
{
    if (ok) g_pass++; else g_fail++;
    log_i64(ok ? "[ssfl] PASS " : "[ssfl] FAIL ", detail, name);
}

struct linux_statx {
    uint64_t st_dev, st_ino, st_nlink;
    uint32_t st_mode, st_uid, st_gid, __pad0;
    uint64_t st_rdev;
    int64_t st_size, st_blksize, st_blocks;
    int64_t atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns;
    int64_t unused[3];
};
struct linux_ts { int64_t sec; int64_t nsec; };
struct linux_tv { int64_t sec; int64_t usec; };
struct linux_rlimit { uint64_t cur, max; };
struct linux_uts {
    char sysname[65], nodename[65], release[65], version[65], machine[65], domain[65];
};
struct linux_iov { uint64_t base, len; };

static int str_eq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts_with(const char *a, const char *b)
{
    while (*b) { if (*a++ != *b++) return 0; }
    return 1;
}

static int run(void)
{
    long r, r2;
    log_msg("[ssfl] probe start\n");

    /* 1) 基础进程身份：网关低号与直连高号都要通 */
    long pid = (long)ssfl_linux_call(SSFL_NR_getpid, 0, 0, 0, 0, 0, 0);
    long tid = (long)ssfl_linux_call(SSFL_NR_gettid, 0, 0, 0, 0, 0, 0);
    long tid_direct = (long)ssfl_linux_direct(SSFL_NR_gettid, 0, 0, 0, 0, 0, 0);
    check("getpid_gateway", pid > 0, pid);
    check("gettid_direct_eq_gateway", tid > 0 && tid == tid_direct, tid);

    /* 2) uname / 时间 / 随机数 */
    struct linux_uts uts;
    r = (long)ssfl_linux_call(SSFL_NR_uname, (uint64_t)&uts, 0, 0, 0, 0, 0);
    check("uname_gateway", r == 0 && starts_with(uts.sysname, "Skyline") &&
          str_eq(uts.machine, "x86_64"), r);

    struct linux_ts ts;
    r = (long)ssfl_linux_call(SSFL_NR_clock_gettime, 1, (uint64_t)&ts,
                              0, 0, 0, 0);
    check("clock_gettime_monotonic", r == 0 && ts.sec >= 0 && ts.nsec >= 0 &&
          ts.nsec < 1000000000ll, r);
    struct linux_tv tv;
    r = (long)ssfl_linux_call(SSFL_NR_gettimeofday, (uint64_t)&tv, 0, 0, 0, 0, 0);
    check("gettimeofday", r == 0 && tv.sec > 0 && tv.usec >= 0 &&
          tv.usec < 1000000ll, r);

    unsigned char rnd[16];
    for (int i = 0; i < 16; i++) rnd[i] = 0;
    r = (long)ssfl_linux_call(SSFL_NR_getrandom, (uint64_t)rnd, 16, 0, 0, 0, 0);
    int nz = 0;
    for (int i = 0; i < 16; i++) if (rnd[i]) nz = 1;
    check("getrandom", r == 16 && nz, r);

    /* 3) arch_prctl：ARCH_GET_FS / ARCH_SET_FS / 恢复 */
    uint64_t fs_old = 0, fs_now = 0;
    r = (long)ssfl_linux_call(SSFL_NR_arch_prctl, 0x1003u, (uint64_t)&fs_old,
                              0, 0, 0, 0);
    uint64_t fs_target = (uint64_t)&fs_old;
    r2 = (long)ssfl_linux_call(SSFL_NR_arch_prctl, 0x1002u, fs_target, 0, 0, 0, 0);
    long r3 = (long)ssfl_linux_call(SSFL_NR_arch_prctl, 0x1003u, (uint64_t)&fs_now,
                                    0, 0, 0, 0);
    long r4 = (long)ssfl_linux_call(SSFL_NR_arch_prctl, 0x1002u, fs_old, 0, 0, 0, 0);
    check("arch_prctl_fs", r == 0 && r2 == 0 && r3 == 0 && r4 == 0 &&
          fs_now == fs_target, r2);

    /* 4) 匿名 mmap / mprotect / munmap 与 brk */
    r = (long)ssfl_linux_call(SSFL_NR_mmap, 0, 8192, 3, 0x22u,
                              (uint64_t)-1, 0);
    if (r > 0) {
        *(volatile unsigned char *)(uint64_t)r = 0x5a;
        r2 = (long)ssfl_linux_call(SSFL_NR_mprotect, (uint64_t)r, 4096, 1, 0, 0, 0);
        long r3 = (long)ssfl_linux_call(SSFL_NR_munmap, (uint64_t)r, 8192, 0, 0, 0, 0);
        check("mmap_mprotect_munmap", r2 == 0 && r3 == 0, r3);
    } else {
        check("mmap_mprotect_munmap", 0, r);
    }
    long b0 = (long)ssfl_linux_call(SSFL_NR_brk, 0, 0, 0, 0, 0, 0);
    long b1 = (long)ssfl_linux_call(SSFL_NR_brk, (uint64_t)(b0 + 8192), 0, 0, 0, 0, 0);
    if (b0 > 0 && b1 == b0 + 8192) *(volatile unsigned char *)(uint64_t)(b0 + 4095) = 0x33;
    check("brk_grow", b0 > 0 && b1 == b0 + 8192, b1);

    /* 5) 文件：openat 直连 + read/lseek/fstat/close 网关 */
    long fd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                    (uint64_t)"/mp/README.md", 0, 0, 0, 0);
    check("openat_readme", fd >= 3, fd);
    if (fd >= 3) {
        char buf[64];
        long n = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)fd,
                                       (uint64_t)buf, sizeof(buf), 0, 0, 0);
        struct linux_statx st;
        long lr = (long)ssfl_linux_call(SSFL_NR_lseek, (uint64_t)fd, 0, 0, 0, 0, 0);
        long fr = (long)ssfl_linux_call(SSFL_NR_fstat, (uint64_t)fd,
                                        (uint64_t)&st, 0, 0, 0, 0);
        long cr = (long)ssfl_linux_call(SSFL_NR_close, (uint64_t)fd, 0, 0, 0, 0, 0);
        check("read_readme", n > 0, n);
        check("lseek_readme", lr == 0, lr);
        check("fstat_readme", fr == 0 && st.st_size > 0 &&
              (st.st_mode & 0170000u) == 0100000u, st.st_size);
        check("close_readme", cr == 0, cr);
    }

    /* 6) 新建文件写读校验（写入落在 QEMU -snapshot，不改原盘） */
    long wfd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                     (uint64_t)"/mp/ssfl_probe.txt",
                                     0x242u, 0644, 0, 0);
    check("openat_create", wfd >= 3, wfd);
    if (wfd >= 3) {
        const char *msg = "ssfl-linux-ok\n";
        long wn = (long)ssfl_linux_call(SSFL_NR_write, (uint64_t)wfd,
                                        (uint64_t)msg, 14, 0, 0, 0);
        (void)ssfl_linux_call(SSFL_NR_lseek, (uint64_t)wfd, 0, 0, 0, 0, 0);
        char rb[32];
        long rn = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)wfd,
                                        (uint64_t)rb, sizeof(rb), 0, 0, 0);
        struct linux_statx st2;
        (void)ssfl_linux_call(SSFL_NR_fstat, (uint64_t)wfd, (uint64_t)&st2,
                              0, 0, 0, 0);
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)wfd, 0, 0, 0, 0, 0);
        int same = (rn == 14);
        for (int i = 0; i < 14 && same; i++) if (rb[i] != msg[i]) same = 0;
        check("write_lseek_read", wn == 14 && rn == 14 && same, rn);
        check("fstat_created_size", st2.st_size == 14, st2.st_size);
    }

    /* 7) 目录枚举、chdir/getcwd、mkdir/stat 目录 */
    long dfd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                     (uint64_t)"/mp", 0x10000u, 0, 0, 0);
    check("openat_directory", dfd >= 3, dfd);
    if (dfd >= 3) {
        unsigned char dbuf[2048];
        long dn = (long)ssfl_linux_call(SSFL_NR_getdents64, (uint64_t)dfd,
                                        (uint64_t)dbuf, sizeof(dbuf), 0, 0, 0);
        int found = 0;
        if (dn > 0) {
            long off = 0;
            while (off < dn) {
                unsigned reclen = (unsigned)dbuf[off + 16] |
                                  ((unsigned)dbuf[off + 17] << 8);
                const char *nm = (const char *)&dbuf[off + 19];
                if (str_eq(nm, "README.md") || str_eq(nm, "hw.elf")) found++;
                if (reclen < 20) break;
                off += reclen;
            }
        }
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)dfd, 0, 0, 0, 0, 0);
        check("getdents64_mp", dn > 0 && found > 0, found);
    }
    /* 小缓冲续读：64 字节缓冲连续读到 0，确认目录位置能跨调用保持 */
    dfd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                (uint64_t)"/mp", 0x10000u, 0, 0, 0);
    if (dfd >= 3) {
        unsigned char small[64];
        int entries = 0, seen_readme = 0, guard = 0;
        for (;;) {
            long n = (long)ssfl_linux_call(SSFL_NR_getdents64, (uint64_t)dfd,
                                           (uint64_t)small, sizeof(small), 0, 0, 0);
            if (n < 0 || n == 0) break;
            long off = 0;
            while (off < n) {
                unsigned reclen = (unsigned)small[off + 16] | ((unsigned)small[off + 17] << 8);
                if (str_eq((const char *)&small[off + 19], "README.md")) seen_readme = 1;
                entries++;
                if (reclen < 20) break;
                off += reclen;
            }
            if (++guard > 200) break;
        }
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)dfd, 0, 0, 0, 0, 0);
        check("getdents64_small_chunks", entries > 10 && seen_readme && guard <= 200, entries);
    }
    r = (long)ssfl_linux_call(SSFL_NR_chdir, (uint64_t)"/mp", 0, 0, 0, 0, 0);
    char cwd[64];
    r2 = (long)ssfl_linux_call(SSFL_NR_getcwd, (uint64_t)cwd, sizeof(cwd), 0, 0, 0, 0);
    check("chdir_getcwd", r == 0 && r2 == 4 && str_eq(cwd, "/mp"), r2);

    long mr = (long)ssfl_linux_call(SSFL_NR_mkdir, (uint64_t)"/mp/ssfl_probe_dir",
                                    0755, 0, 0, 0, 0);
    struct linux_statx dst;
    long sr = (long)ssfl_linux_call(SSFL_NR_stat, (uint64_t)"/mp/ssfl_probe_dir",
                                    (uint64_t)&dst, 0, 0, 0, 0);
    check("mkdir_stat_dir", mr == 0 && sr == 0 &&
          (dst.st_mode & 0170000u) == 0040000u, sr);

    /* 8) 进程杂项与调度/时间/限制/futex */
    long uid = (long)ssfl_linux_call(SSFL_NR_getuid, 0, 0, 0, 0, 0, 0);
    long euid = (long)ssfl_linux_call(SSFL_NR_geteuid, 0, 0, 0, 0, 0, 0);
    long gid = (long)ssfl_linux_call(SSFL_NR_getgid, 0, 0, 0, 0, 0, 0);
    long egid = (long)ssfl_linux_call(SSFL_NR_getegid, 0, 0, 0, 0, 0, 0);
    check("uid_gid_zero", uid == 0 && euid == 0 && gid == 0 && egid == 0, uid);
    r = (long)ssfl_linux_call(SSFL_NR_set_tid_address, 0, 0, 0, 0, 0, 0);
    check("set_tid_address", r == tid, r);
    r = (long)ssfl_linux_call(SSFL_NR_prctl, 15, (uint64_t)"ssfl-probe",
                              0, 0, 0, 0);
    check("prctl_set_name", r == 0, r);
    r = (long)ssfl_linux_call(SSFL_NR_set_robust_list, 0, 0, 0, 0, 0, 0);
    check("set_robust_list", r == 0, r);
    r = (long)ssfl_linux_call(SSFL_NR_sched_yield, 0, 0, 0, 0, 0, 0);
    check("sched_yield", r == 0, r);
    struct linux_ts ns = {0, 1000000};
    r = (long)ssfl_linux_call(SSFL_NR_nanosleep, (uint64_t)&ns, 0, 0, 0, 0, 0);
    check("nanosleep", r == 0, r);
    struct linux_rlimit rl;
    r = (long)ssfl_linux_call(SSFL_NR_getrlimit, 7, (uint64_t)&rl, 0, 0, 0, 0);
    check("getrlimit_nofile", r == 0 && rl.cur == 64, rl.cur);
    uint32_t futex_word = 7;
    r = (long)ssfl_linux_call(SSFL_NR_futex, (uint64_t)&futex_word, 0, 1,
                              0, 0, 0);
    r2 = (long)ssfl_linux_call(SSFL_NR_futex, (uint64_t)&futex_word, 1, 1,
                               0, 0, 0);
    check("futex_wait_eagain_wake", r == -11 && r2 == 0, r);
    uint32_t cpu = 0xffffffffu;
    r = (long)ssfl_linux_call(SSFL_NR_getcpu, (uint64_t)&cpu, 0, 0, 0, 0, 0);
    check("getcpu", r == 0 && cpu < 64, cpu);
    r = (long)ssfl_linux_call(SSFL_NR_umask, 022, 0, 0, 0, 0, 0);
    check("umask_old", r == 022, r);

    /* 9) dup/dup2/fcntl 与标准输出直写 */
    long ofd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                     (uint64_t)"/mp/README.md", 0, 0, 0, 0);
    if (ofd >= 3) {
        long nfd = (long)ssfl_linux_call(SSFL_NR_dup, (uint64_t)ofd, 0, 0, 0, 0, 0);
        long dfd2 = (long)ssfl_linux_call(SSFL_NR_dup2, (uint64_t)ofd, 12, 0, 0, 0, 0);
        long fl = (long)ssfl_linux_call(SSFL_NR_fcntl, (uint64_t)ofd, 1, 0, 0, 0, 0);
        long fl2 = (long)ssfl_linux_call(SSFL_NR_fcntl, (uint64_t)ofd, 3, 0, 0, 0, 0);
        check("dup_dup2_fcntl", nfd >= 3 && dfd2 == 12 && fl == 0 && fl2 == 0, dfd2);
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)nfd, 0, 0, 0, 0, 0);
        (void)ssfl_linux_call(SSFL_NR_close, 12, 0, 0, 0, 0, 0);
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)ofd, 0, 0, 0, 0, 0);
    }
    struct linux_iov iov;
    iov.base = (uint64_t)"[ssfl] stdout path OK\n";
    iov.len = 22;
    r = (long)ssfl_linux_call(SSFL_NR_writev, 1, (uint64_t)&iov, 1, 0, 0, 0);
    check("writev_stdout", r == 22, r);

    log_i64("[ssfl] PROBE_SUMMARY passed=", g_pass, "");
    log_i64("[ssfl] PROBE_FAILED=", g_fail, "");
    if (g_fail == 0) log_msg("[ssfl] PROBE_PASS\n");
    else log_msg("[ssfl] PROBE_FAIL\n");
    return g_fail == 0 ? 0 : 1;
}

void _start(void)
{
    int rc = run();
    sky_syscall6(SKY_NR_EXIT, (uint64_t)rc, 0, 0, 0, 0, 0);
    for (;;) __asm__ volatile("hlt");
}