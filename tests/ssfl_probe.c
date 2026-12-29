// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 用户态自检探针：不依赖 libc。入口先在 eco=0 验证 eco 控制槽并切到
 * eco=1，之后所有日志和测试都走二维全局系统调用表的 Linux 行。 */
#include <stdint.h>
#include "../include/ssfl_linux.h"

#define SKY_NR_DBGSOUT 24u
#define SKY_NR_EXIT    9u
#define SKY_NR_ECO     33u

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

static int g_eco1;

static void probe_write(const char *s, long n)
{
    if (g_eco1) {
        (void)ssfl_linux_call(SSFL_NR_write, 1u, (uint64_t)s, (uint64_t)n,
                              0, 0, 0);
    } else {
        sky_syscall6(SKY_NR_DBGSOUT, (uint64_t)s, (uint64_t)n, 0, 0, 0, 0);
    }
}

static void log_msg(const char *s)
{
    probe_write(s, slen(s));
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
    probe_write(b, p);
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
    probe_write(b, p);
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

#include "ssfl_probe_ext.h"
#include "ssfl_probe_round2.h"

/* 枚举目录：want 非空时检查是否出现指定名字；entries_out 返回总项数。 */
static int dir_scan(const char *path, const char *want, int *entries_out)
{
    long dfd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                     (uint64_t)path, 0x10000u, 0, 0, 0);
    if (dfd < 3) return -1;
    unsigned char buf[1024];
    int found = want ? 0 : 1;
    int entries = 0, guard = 0;
    for (;;) {
        long n = (long)ssfl_linux_call(SSFL_NR_getdents64, (uint64_t)dfd,
                                       (uint64_t)buf, sizeof(buf), 0, 0, 0);
        if (n < 0) { found = -1; break; }
        if (n == 0) break;
        long off = 0;
        while (off < n) {
            unsigned reclen = (unsigned)buf[off + 16] |
                              ((unsigned)buf[off + 17] << 8);
            const char *nm = (const char *)&buf[off + 19];
            if (want && str_eq(nm, want)) found = 1;
            entries++;
            if (reclen < 20) break;
            off += reclen;
        }
        if (++guard > 200) { found = -1; break; }
    }
    (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)dfd, 0, 0, 0, 0, 0);
    if (entries_out) *entries_out = entries;
    return found;
}

static int run(void)
{
    long r, r2;
    log_msg("[ssfl] probe start\n");

    /* 1) 基础进程身份：同一 eco=1 表里的低号和高号都要通 */
    long pid = (long)ssfl_linux_call(SSFL_NR_getpid, 0, 0, 0, 0, 0, 0);
    long tid = (long)ssfl_linux_call(SSFL_NR_gettid, 0, 0, 0, 0, 0, 0);
    long tid_twice = (long)ssfl_linux_direct(SSFL_NR_gettid, 0, 0, 0, 0, 0, 0);
    check("getpid_eco1", pid > 0, pid);
    check("gettid_eco1_repeatable", tid > 0 && tid == tid_twice, tid);

    /* 2) uname / 时间 / 随机数 */
    struct linux_uts uts;
    r = (long)ssfl_linux_call(SSFL_NR_uname, (uint64_t)&uts, 0, 0, 0, 0, 0);
    check("uname_eco1", r == 0 && starts_with(uts.sysname, "Skyline") &&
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

    /* 5) 文件：openat/read/lseek/fstat/close 全走 eco=1 表 */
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
        check("fstat_created_owner", st2.st_uid == 0 && st2.st_gid == 0 &&
              (st2.st_mode & 0170000u) == 0100000u, st2.st_mode);
    }

    /* 6b) 越过当前 EOF 的 lseek 必须返回目标偏移，不能夹回旧文件大小。
       BFD 写目标文件时会先 seek 到尚未写到的节头位置再回读；内核旧实现
       把偏移夹到 file_size，导致 as 产出的 .o 缺节头表、ld 报 file too short。 */
    long sfd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                     (uint64_t)"/mp/ssfl_seek_eof.bin",
                                     0x242u, 0644, 0, 0);
    if (sfd >= 3) {
        long w0 = (long)ssfl_linux_call(SSFL_NR_write, (uint64_t)sfd,
                                        (uint64_t)"abc", 3, 0, 0, 0);
        long sk1 = (long)ssfl_linux_call(SSFL_NR_lseek, (uint64_t)sfd, 64,
                                         0, 0, 0, 0);
        long w1 = (long)ssfl_linux_call(SSFL_NR_write, (uint64_t)sfd,
                                        (uint64_t)"XYZ", 3, 0, 0, 0);
        struct linux_statx st3;
        long fs3 = (long)ssfl_linux_call(SSFL_NR_fstat, (uint64_t)sfd,
                                         (uint64_t)&st3, 0, 0, 0, 0);
        long sk2 = (long)ssfl_linux_call(SSFL_NR_lseek, (uint64_t)sfd, 64,
                                         0, 0, 0, 0);
        char xb[4] = {0, 0, 0, 0};
        long pr = (long)ssfl_linux_call(SSFL_NR_pread64, (uint64_t)sfd,
                                        (uint64_t)xb, 3, 64, 0, 0);
        long sk3 = (long)ssfl_linux_call(SSFL_NR_lseek, (uint64_t)sfd, 0,
                                         2, 0, 0, 0);
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)sfd, 0, 0, 0, 0, 0);
        (void)ssfl_linux_call(SSFL_NR_unlink,
                              (uint64_t)"/mp/ssfl_seek_eof.bin", 0, 0, 0, 0, 0);
        check("lseek_beyond_eof", w0 == 3 && sk1 == 64 && w1 == 3 &&
              fs3 == 0 && st3.st_size == 67, sk1);
        check("pread_after_beyond_eof", pr == 3 && sk2 == 64 && sk3 == 67 &&
              xb[0] == 'X' && xb[1] == 'Y' && xb[2] == 'Z', pr);
    } else {
        check("lseek_beyond_eof", 0, sfd);
        check("pread_after_beyond_eof", 0, sfd);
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

    /* 7b) 虚拟文件地址层：/、/dev、/tmp、/proc/self/fd、/proc/self/cwd */
    int vcnt = 0;
    int has_mp = dir_scan("/", "mp", &vcnt);
    int has_dev = dir_scan("/", "dev", &vcnt);
    int has_proc = dir_scan("/", "proc", &vcnt);
    int has_tmp = dir_scan("/", "tmp", &vcnt);
    check("vroot_dir", has_mp == 1 && has_dev == 1 && has_proc == 1 &&
          has_tmp == 1 && vcnt == 6, vcnt);
    int dnull = dir_scan("/dev", "null", &vcnt);
    int dzero = dir_scan("/dev", "zero", 0);
    int durand = dir_scan("/dev", "urandom", 0);
    check("dev_dir", dnull == 1 && dzero == 1 && durand == 1 && vcnt == 5, vcnt);

    /* 小缓冲续读虚拟目录 /，确认虚拟目录也有可续读偏移 */
    dfd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                (uint64_t)"/", 0x10000u, 0, 0, 0);
    if (dfd >= 3) {
        unsigned char vsmall[64];
        int ventries = 0, seen = 0, vguard = 0;
        for (;;) {
            long n = (long)ssfl_linux_call(SSFL_NR_getdents64, (uint64_t)dfd,
                                           (uint64_t)vsmall, sizeof(vsmall), 0, 0, 0);
            if (n < 0 || n == 0) break;
            long off = 0;
            while (off < n) {
                unsigned reclen = (unsigned)vsmall[off + 16] |
                                  ((unsigned)vsmall[off + 17] << 8);
                const char *nm = (const char *)&vsmall[off + 19];
                if (str_eq(nm, "mp") || str_eq(nm, "dev") ||
                    str_eq(nm, "proc") || str_eq(nm, "tmp")) seen++;
                ventries++;
                if (reclen < 20) break;
                off += reclen;
            }
            if (++vguard > 50) break;
        }
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)dfd, 0, 0, 0, 0, 0);
        check("vroot_small_chunks", ventries == 6 && seen == 4 && vguard <= 50,
              ventries);
    }

    /* /dev/null 写丢弃、读 EOF、fstat 字符设备 */
    long ndfd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                      (uint64_t)"/dev/null", 2, 0, 0, 0);
    if (ndfd >= 3) {
        long wn = (long)ssfl_linux_call(SSFL_NR_write, (uint64_t)ndfd,
                                        (uint64_t)"discard", 7, 0, 0, 0);
        char nb[8];
        long rn = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)ndfd,
                                        (uint64_t)nb, sizeof(nb), 0, 0, 0);
        struct linux_statx nst;
        long fs = (long)ssfl_linux_call(SSFL_NR_fstat, (uint64_t)ndfd,
                                        (uint64_t)&nst, 0, 0, 0, 0);
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)ndfd, 0, 0, 0, 0, 0);
        check("dev_null_rw", wn == 7 && rn == 0, rn);
        check("dev_null_fstat_char", fs == 0 &&
              (nst.st_mode & 0170000u) == 0020000u &&
              (nst.st_rdev & 0xffu) == 3u, nst.st_rdev);
    } else {
        check("dev_null_rw", 0, ndfd);
        check("dev_null_fstat_char", 0, ndfd);
    }

    /* /dev/zero 读全零；/dev/urandom 读随机 */
    long zfd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                     (uint64_t)"/dev/zero", 0, 0, 0, 0);
    if (zfd >= 3) {
        unsigned char zb[16];
        for (int i = 0; i < 16; i++) zb[i] = 0xa5;
        long zr = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)zfd,
                                        (uint64_t)zb, sizeof(zb), 0, 0, 0);
        int allzero = (zr == 16);
        for (int i = 0; i < 16 && allzero; i++) if (zb[i] != 0) allzero = 0;
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)zfd, 0, 0, 0, 0, 0);
        check("dev_zero_read", allzero, zr);
    } else {
        check("dev_zero_read", 0, zfd);
    }
    long ufd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                     (uint64_t)"/dev/urandom", 0, 0, 0, 0);
    if (ufd >= 3) {
        unsigned char ub[16];
        for (int i = 0; i < 16; i++) ub[i] = 0;
        long ur = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)ufd,
                                        (uint64_t)ub, sizeof(ub), 0, 0, 0);
        int anynz = 0;
        for (int i = 0; i < 16; i++) if (ub[i]) anynz = 1;
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)ufd, 0, 0, 0, 0, 0);
        check("dev_urandom_read", ur == 16 && anynz, ur);
    } else {
        check("dev_urandom_read", 0, ufd);
    }

    /* /tmp 映射真实备份目录，文件读写、stat、chdir/getcwd、readlink cwd */
    int has_dot = dir_scan("/tmp", ".", &vcnt);
    check("tmp_dir", has_dot == 1, vcnt);
    long tfd = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                     (uint64_t)"/tmp/ssfl_virtual_tmp.txt",
                                     0x242u, 0644, 0, 0);
    check("tmp_open_create", tfd >= 3, tfd);
    if (tfd >= 3) {
        const char *tmsg = "virtual\n";
        long tw = (long)ssfl_linux_call(SSFL_NR_write, (uint64_t)tfd,
                                        (uint64_t)tmsg, 8, 0, 0, 0);
        (void)ssfl_linux_call(SSFL_NR_lseek, (uint64_t)tfd, 0, 0, 0, 0, 0);
        char trb[16];
        long tr = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)tfd,
                                        (uint64_t)trb, sizeof(trb), 0, 0, 0);
        struct linux_statx tst;
        long tsr = (long)ssfl_linux_call(SSFL_NR_stat,
                                         (uint64_t)"/tmp/ssfl_virtual_tmp.txt",
                                         (uint64_t)&tst, 0, 0, 0, 0);
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)tfd, 0, 0, 0, 0, 0);
        int tsame = (tr == 8);
        for (int i = 0; i < 8 && tsame; i++) if (trb[i] != tmsg[i]) tsame = 0;
        check("tmp_write_read", tw == 8 && tsame, tr);
        check("tmp_stat_size", tsr == 0 && tst.st_size == 8 &&
              (tst.st_mode & 0170000u) == 0100000u, tst.st_size);
    } else {
        check("tmp_write_read", 0, tfd);
        check("tmp_stat_size", 0, tfd);
    }
    r = (long)ssfl_linux_call(SSFL_NR_chdir, (uint64_t)"/tmp", 0, 0, 0, 0, 0);
    r2 = (long)ssfl_linux_call(SSFL_NR_getcwd, (uint64_t)cwd, sizeof(cwd),
                               0, 0, 0, 0);
    check("tmp_chdir_getcwd", r == 0 && r2 == 5 && str_eq(cwd, "/tmp"), r2);
    char lnk[64];
    long rlk = (long)ssfl_linux_call(SSFL_NR_readlink,
                                    (uint64_t)"/proc/self/cwd",
                                    (uint64_t)lnk, sizeof(lnk), 0, 0, 0);
    int cwdlink_ok = (rlk == 4);
    if (cwdlink_ok) { lnk[4] = 0; cwdlink_ok = str_eq(lnk, "/tmp"); }
    check("proc_self_cwd_readlink", cwdlink_ok, rlk);
    (void)ssfl_linux_call(SSFL_NR_chdir, (uint64_t)"/mp", 0, 0, 0, 0, 0);

    /* /proc/self、/proc/self/fd 目录与动态符号链接 */
    int pself = dir_scan("/proc", "self", &vcnt);
    int pfd = dir_scan("/proc/self", "fd", 0);
    int pcwd = dir_scan("/proc/self", "cwd", 0);
    check("proc_dirs", pself == 1 && pfd == 1 && pcwd == 1, pself);

    long pfd_src = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                         (uint64_t)"/mp/README.md", 0, 0, 0, 0);
    if (pfd_src >= 3) {
        char fdpath[64];
        const char *pfx = "/proc/self/fd/";
        int k = 0;
        while (pfx[k]) { fdpath[k] = pfx[k]; k++; }
        long fdn = pfd_src;
        char digits[12];
        int dn = 0;
        while (fdn > 0 && dn < 11) { digits[dn++] = (char)('0' + fdn % 10); fdn /= 10; }
        while (dn > 0) fdpath[k++] = digits[--dn];
        fdpath[k] = 0;

        long rl2 = (long)ssfl_linux_call(SSFL_NR_readlink, (uint64_t)fdpath,
                                         (uint64_t)lnk, sizeof(lnk), 0, 0, 0);
        int link_ok = (rl2 == 13);
        if (link_ok) { lnk[13] = 0; link_ok = str_eq(lnk, "/mp/README.md"); }
        check("proc_fd_readlink", link_ok, rl2);

        long pfd_dup = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                             (uint64_t)fdpath, 0, 0, 0, 0);
        int dup_ok = 0;
        if (pfd_dup >= 3) {
            char pb[32];
            long pr = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)pfd_dup,
                                            (uint64_t)pb, sizeof(pb), 0, 0, 0);
            dup_ok = (pr > 0);
            (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)pfd_dup, 0, 0, 0, 0, 0);
        }
        check("proc_fd_open_dup", dup_ok, pfd_dup);

        struct linux_statx lst, fst2;
        long ls = (long)ssfl_linux_call(SSFL_NR_lstat, (uint64_t)fdpath,
                                        (uint64_t)&lst, 0, 0, 0, 0);
        long ss = (long)ssfl_linux_call(SSFL_NR_stat, (uint64_t)fdpath,
                                        (uint64_t)&fst2, 0, 0, 0, 0);
        check("proc_fd_lstat_symlink", ls == 0 &&
              (lst.st_mode & 0170000u) == 0120000u, lst.st_mode);
        check("proc_fd_stat_follow", ss == 0 &&
              (fst2.st_mode & 0170000u) == 0100000u && fst2.st_size > 0,
              fst2.st_size);
        (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)pfd_src, 0, 0, 0, 0, 0);
    } else {
        check("proc_fd_readlink", 0, pfd_src);
        check("proc_fd_open_dup", 0, pfd_src);
        check("proc_fd_lstat_symlink", 0, pfd_src);
        check("proc_fd_stat_follow", 0, pfd_src);
    }

    /* 虚拟命名空间外路径拒绝，/dev/null access 成功 */
    long ebad = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                      (uint64_t)"/etc/passwd", 0, 0, 0, 0);
    long aok = (long)ssfl_linux_call(SSFL_NR_access, (uint64_t)"/dev/null",
                                     0, 0, 0, 0, 0);
    check("vnamespace_enoent", ebad == -2 && aok == 0, ebad);
    (void)ssfl_linux_call(SSFL_NR_chdir, (uint64_t)"/mp", 0, 0, 0, 0, 0);

    /* 8) 进程杂项与调度/时间/限制/futex；身份凭据回读与安全位自检 */
    long uid = (long)ssfl_linux_call(SSFL_NR_getuid, 0, 0, 0, 0, 0, 0);
    long euid = (long)ssfl_linux_call(SSFL_NR_geteuid, 0, 0, 0, 0, 0, 0);
    long gid = (long)ssfl_linux_call(SSFL_NR_getgid, 0, 0, 0, 0, 0, 0);
    long egid = (long)ssfl_linux_call(SSFL_NR_getegid, 0, 0, 0, 0, 0, 0);
    check("uid_gid_zero", uid == 0 && euid == 0 && gid == 0 && egid == 0, uid);
    uint32_t ru = 9, eu = 9, su = 9, rg = 9, eg = 9, sg = 9;
    r = (long)ssfl_linux_call(SSFL_NR_getresuid, (uint64_t)&ru,
                              (uint64_t)&eu, (uint64_t)&su, 0, 0, 0);
    long rr2 = (long)ssfl_linux_call(SSFL_NR_getresgid, (uint64_t)&rg,
                                     (uint64_t)&eg, (uint64_t)&sg, 0, 0, 0);
    check("getresuid_gid_zero", r == 0 && rr2 == 0 && ru == 0 && eu == 0 &&
          su == 0 && rg == 0 && eg == 0 && sg == 0, ru);
    long ng = (long)ssfl_linux_call(SSFL_NR_getgroups, 0, 0, 0, 0, 0, 0);
    uint32_t grp[8] = {9, 9, 9, 9, 9, 9, 9, 9};
    long rg3 = (long)ssfl_linux_call(SSFL_NR_getgroups, 8, (uint64_t)grp,
                                     0, 0, 0, 0);
    check("getgroups", ng >= 0 && rg3 == 0, ng);
    r = (long)ssfl_linux_call(SSFL_NR_set_tid_address, 0, 0, 0, 0, 0, 0);
    check("set_tid_address", r == tid, r);
    r = (long)ssfl_linux_call(SSFL_NR_prctl, 15, (uint64_t)"ssfl-probe",
                              0, 0, 0, 0);
    char nm[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    long rn = (long)ssfl_linux_call(SSFL_NR_prctl, 16, (uint64_t)nm,
                                    0, 0, 0, 0);
    int name_ok = (r == 0 && rn == 0 && str_eq(nm, "ssfl-probe"));
    check("prctl_set_get_name", name_ok, rn);
    long dum0 = (long)ssfl_linux_call(SSFL_NR_prctl, 4, 0, 0, 0, 0, 0);
    long dum1 = (long)ssfl_linux_call(SSFL_NR_prctl, 3, 0, 0, 0, 0, 0);
    (void)ssfl_linux_call(SSFL_NR_prctl, 4, 1, 0, 0, 0, 0);
    long dum2 = (long)ssfl_linux_call(SSFL_NR_prctl, 3, 0, 0, 0, 0, 0);
    check("prctl_dumpable", dum0 == 0 && dum1 == 0 && dum2 == 1, dum1);
    (void)ssfl_linux_call(SSFL_NR_prctl, 38, 1, 0, 0, 0, 0);
    long nnp = (long)ssfl_linux_call(SSFL_NR_prctl, 39, 0, 0, 0, 0, 0);
    check("prctl_no_new_privs", nnp == 1, nnp);
    {
        uint32_t chdr[2] = {0x20080522u, 0};
        uint32_t cdata[6] = {9, 9, 9, 9, 9, 9};
        long cr = (long)ssfl_linux_call(SSFL_NR_capget, (uint64_t)chdr,
                                       (uint64_t)cdata, 0, 0, 0, 0);
        check("capget", cr == 0 && cdata[0] != 0 && cdata[1] != 0, cr);
    }
    r = (long)ssfl_linux_call(SSFL_NR_set_robust_list, 0, 24, 0, 0, 0, 0);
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

    /* 10) 本轮补全的系统调用：statx/openat2/管道/元数据/硬链接/符号链接/重映射/文件映射 */
    {
        unsigned char stx[256];
        for (int i = 0; i < 256; i++) stx[i] = 0;
        r = (long)ssfl_linux_call(SSFL_NR_statx, (uint64_t)(int64_t)-100,
                                  (uint64_t)"/mp/README.md", 0, 0x7ffu,
                                  (uint64_t)stx, 0);
        uint32_t stx_mode = (uint32_t)stx[28] | ((uint32_t)stx[29] << 8);
        uint64_t stx_size = 0;
        for (int i = 0; i < 8; i++) stx_size |= (uint64_t)stx[40 + i] << (8 * i);
        check("statx_readme", r == 0 && (stx_mode & 0170000u) == 0100000u &&
              stx_size > 0, (long)stx_size);
    }
    {
        struct { uint64_t flags, mode, resolve; } how = {0, 0, 0};
        r = (long)ssfl_linux_call(SSFL_NR_openat2, (uint64_t)(int64_t)-100,
                                  (uint64_t)"/mp/README.md",
                                  (uint64_t)&how, sizeof(how), 0, 0);
        check("openat2_readme", r >= 3, r);
        if (r >= 3) (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)r, 0, 0, 0, 0, 0);
    }
    {
        int32_t pfds[2] = {-1, -1};
        r = (long)ssfl_linux_call(SSFL_NR_pipe2, (uint64_t)pfds, 0x800u,
                                  0, 0, 0, 0);
        long wr = -1, rd = -1, wr2 = -1, rdx = -1, fl = -1, eof = -1;
        char pb[8], xb[2];
        if (r == 0 && pfds[0] >= 3 && pfds[1] >= 3) {
            wr = (long)ssfl_linux_call(SSFL_NR_write, (uint64_t)pfds[1],
                                       (uint64_t)"pipe-ok", 7, 0, 0, 0);
            rd = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)pfds[0],
                                       (uint64_t)pb, 7, 0, 0, 0);
            fl = (long)ssfl_linux_call(SSFL_NR_fcntl, (uint64_t)pfds[0], 3,
                                       0, 0, 0, 0);
            wr2 = (long)ssfl_linux_call(SSFL_NR_write, (uint64_t)pfds[1],
                                        (uint64_t)"x", 1, 0, 0, 0);
            rdx = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)pfds[0],
                                        (uint64_t)xb, 1, 0, 0, 0);
            (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)pfds[1], 0, 0, 0, 0, 0);
            eof = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)pfds[0],
                                        (uint64_t)xb, 1, 0, 0, 0);
            (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)pfds[0], 0, 0, 0, 0, 0);
        }
        int pb_ok = (rd == 7);
        for (int i = 0; i < 7 && pb_ok; i++) if (pb[i] != "pipe-ok"[i]) pb_ok = 0;
        check("pipe2_nonblock_eof", r == 0 && wr == 7 && rd == 7 && pb_ok &&
              wr2 == 1 && rdx == 1 && (fl & 0x800) != 0 && eof == 0, rd);
    }
    {
        /* fork 继承逻辑 fd 表：子进程往管道写一个字节，父进程读回并回收退出事件 */
        int32_t pfds[2] = {-1, -1};
        long fr = (long)ssfl_linux_call(SSFL_NR_pipe2, (uint64_t)pfds, 0x800u,
                                        0, 0, 0, 0);
        if (fr == 0 && pfds[0] >= 3 && pfds[1] >= 3) {
            long fp = (long)ssfl_linux_call(SSFL_NR_fork, 0, 0, 0, 0, 0, 0);
            if (fp == 0) {
                (void)ssfl_linux_call(SSFL_NR_write, (uint64_t)pfds[1],
                                      (uint64_t)"C", 1, 0, 0, 0);
                (void)ssfl_linux_call(SSFL_NR_exit, 7, 0, 0, 0, 0, 0);
                for (;;) { }
            }
            (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)pfds[1], 0, 0, 0, 0, 0);
            char ch = 0;
            long got = -11;
            for (int i = 0; i < 200000 && got == -11; i++) {
                got = (long)ssfl_linux_call(SSFL_NR_read, (uint64_t)pfds[0],
                                            (uint64_t)&ch, 1, 0, 0, 0);
                if (got == -11) (void)ssfl_linux_call(SSFL_NR_sched_yield, 0, 0, 0, 0, 0, 0);
            }
            int32_t status = -1;
            long wpid = -1;
            if (fp > 0) {
                for (int i = 0; i < 200000; i++) {
                    wpid = (long)ssfl_linux_call(SSFL_NR_wait4, (uint64_t)fp,
                                                 (uint64_t)&status, 0, 0, 0, 0);
                    if (wpid != -1 && wpid != 0) break;
                    (void)ssfl_linux_call(SSFL_NR_sched_yield, 0, 0, 0, 0, 0, 0);
                }
            }
            (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)pfds[0], 0, 0, 0, 0, 0);
            check("fork_pipe_inherit_wait", fp > 0 && got == 1 && ch == 'C' &&
                  wpid == fp && ((status >> 8) & 0xff) == 7, wpid);
        } else {
            check("fork_pipe_inherit_wait", 0, fr);
        }
    }
    {
        long mf = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                        (uint64_t)"/mp/ssfl_probe_meta.tmp",
                                        0x242u, 0644, 0, 0);
        long tw = -1, ftr = -1, tr = -1, ch = -1, ow = -1, ut = -1;
        if (mf >= 3) {
            tw = (long)ssfl_linux_call(SSFL_NR_write, (uint64_t)mf,
                                       (uint64_t)"0123456789ab", 12, 0, 0, 0);
            ftr = (long)ssfl_linux_call(SSFL_NR_ftruncate, (uint64_t)mf,
                                        5, 0, 0, 0, 0);
            struct linux_statx ms;
            (void)ssfl_linux_call(SSFL_NR_fstat, (uint64_t)mf, (uint64_t)&ms,
                                  0, 0, 0, 0);
            if (ms.st_size != 5) ftr = -999;
            (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)mf, 0, 0, 0, 0, 0);
            tr = (long)ssfl_linux_call(SSFL_NR_truncate,
                                       (uint64_t)"/mp/ssfl_probe_meta.tmp",
                                       2, 0, 0, 0, 0);
            ch = (long)ssfl_linux_call(SSFL_NR_chmod,
                                       (uint64_t)"/mp/ssfl_probe_meta.tmp",
                                       0600, 0, 0, 0, 0);
            ow = (long)ssfl_linux_call(SSFL_NR_chown,
                                       (uint64_t)"/mp/ssfl_probe_meta.tmp",
                                       0, 0, 0, 0, 0);
            struct linux_ts uts2[2] = {{1700000000ll, 0}, {1700000001ll, 0}};
            ut = (long)ssfl_linux_call(SSFL_NR_utimensat,
                                       (uint64_t)(int64_t)-100,
                                       (uint64_t)"/mp/ssfl_probe_meta.tmp",
                                       (uint64_t)uts2, 0, 0, 0);
            struct linux_statx ms2;
            long sr = (long)ssfl_linux_call(SSFL_NR_stat,
                                            (uint64_t)"/mp/ssfl_probe_meta.tmp",
                                            (uint64_t)&ms2, 0, 0, 0, 0);
            if (sr != 0 || ms2.st_size != 2 || (ms2.st_mode & 0777u) != 0600u)
                ut = -999;
        }
        check("truncate_chmod_chown_utimens", tw == 12 && ftr == 0 && tr == 0 &&
              ch == 0 && ow == 0 && ut == 0, ut);

        long af = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                        (uint64_t)"/mp/ssfl_probe_link_a",
                                        0x242u, 0644, 0, 0);
        if (af >= 3) (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)af, 0, 0, 0, 0, 0);
        long hlk = (long)ssfl_linux_call(SSFL_NR_link,
                                          (uint64_t)"/mp/ssfl_probe_link_a",
                                          (uint64_t)"/mp/ssfl_probe_link_b",
                                          0, 0, 0, 0);
        struct linux_statx la, lb;
        long sa = (long)ssfl_linux_call(SSFL_NR_stat,
                                        (uint64_t)"/mp/ssfl_probe_link_a",
                                        (uint64_t)&la, 0, 0, 0, 0);
        long sb = (long)ssfl_linux_call(SSFL_NR_stat,
                                        (uint64_t)"/mp/ssfl_probe_link_b",
                                        (uint64_t)&lb, 0, 0, 0, 0);
        check("link_same_inode", hlk == 0 && sa == 0 && sb == 0 &&
              la.st_ino == lb.st_ino && la.st_nlink == 2, hlk);
        long slk = (long)ssfl_linux_call(SSFL_NR_symlink,
                                          (uint64_t)"ssfl_probe_link_a",
                                          (uint64_t)"/mp/ssfl_probe_sym",
                                          0, 0, 0, 0);
        char lbuf[64];
        long rlr = (long)ssfl_linux_call(SSFL_NR_readlink,
                                          (uint64_t)"/mp/ssfl_probe_sym",
                                          (uint64_t)lbuf, sizeof(lbuf), 0, 0, 0);
        int symok = (rlr == 17);
        if (symok) { lbuf[17] = 0; symok = str_eq(lbuf, "ssfl_probe_link_a"); }
        check("symlink_readlink", slk == 0 && symok, rlr);
        long rn = (long)ssfl_linux_call(SSFL_NR_rename,
                                         (uint64_t)"/mp/ssfl_probe_meta.tmp",
                                         (uint64_t)"/mp/ssfl_probe_meta2.tmp",
                                         0, 0, 0, 0);
        struct linux_statx m2;
        long s2 = (long)ssfl_linux_call(SSFL_NR_stat,
                                         (uint64_t)"/mp/ssfl_probe_meta2.tmp",
                                         (uint64_t)&m2, 0, 0, 0, 0);
        check("rename_file", rn == 0 && s2 == 0 && m2.st_size == 2, rn);
        long u1 = (long)ssfl_linux_call(SSFL_NR_unlink,
                                         (uint64_t)"/mp/ssfl_probe_meta2.tmp",
                                         0, 0, 0, 0, 0);
        long u2 = (long)ssfl_linux_call(SSFL_NR_unlink,
                                         (uint64_t)"/mp/ssfl_probe_sym",
                                         0, 0, 0, 0, 0);
        long u3 = (long)ssfl_linux_call(SSFL_NR_unlink,
                                         (uint64_t)"/mp/ssfl_probe_link_b",
                                         0, 0, 0, 0, 0);
        long u4 = (long)ssfl_linux_call(SSFL_NR_unlink,
                                         (uint64_t)"/mp/ssfl_probe_link_a",
                                         0, 0, 0, 0, 0);
        long u5 = (long)ssfl_linux_call(SSFL_NR_rmdir,
                                         (uint64_t)"/mp/ssfl_probe_dir",
                                         0, 0, 0, 0, 0);
        long gone = (long)ssfl_linux_call(SSFL_NR_stat,
                                           (uint64_t)"/mp/ssfl_probe_meta2.tmp",
                                           (uint64_t)&m2, 0, 0, 0, 0);
        check("unlink_rmdir_cleanup", u1 == 0 && u2 == 0 && u3 == 0 &&
              u4 == 0 && u5 == 0 && gone == -2, gone);
    }
    {
        long mp = (long)ssfl_linux_call(SSFL_NR_mmap, 0, 4096, 3, 0x22u,
                                        (uint64_t)-1, 0);
        int ok = 0;
        if (mp > 0) {
            volatile unsigned char *p = (volatile unsigned char *)(uint64_t)mp;
            p[0] = 0x5a;
            p[4095] = 0xa5;
            long m2 = (long)ssfl_linux_call(SSFL_NR_mremap, (uint64_t)mp,
                                            4096, 8192, 0, 0, 0);
            if (m2 > 0) {
                volatile unsigned char *q = (volatile unsigned char *)(uint64_t)m2;
                ok = (q[0] == 0x5a && q[4095] == 0xa5 && q[4096] == 0);
                long m3 = (long)ssfl_linux_call(SSFL_NR_mremap, (uint64_t)m2,
                                                8192, 4096, 0, 0, 0);
                if (m3 > 0) (void)ssfl_linux_call(SSFL_NR_munmap, (uint64_t)m3,
                                                  4096, 0, 0, 0, 0);
                else ok = 0;
            }
        }
        check("mremap_grow_shrink", ok, mp);
    }
    {
        long ff = (long)ssfl_linux_call(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                                        (uint64_t)"/mp/README.md", 0, 0, 0, 0);
        int ok = 0;
        if (ff >= 3) {
            long mp = (long)ssfl_linux_call(SSFL_NR_mmap, 0, 4096, 3, 0x02u,
                                            (uint64_t)ff, 0);
            if (mp > 0) {
                char rb[8];
                long pr = (long)ssfl_linux_call(SSFL_NR_pread64, (uint64_t)ff,
                                                (uint64_t)rb, 8, 0, 0, 0);
                if (pr == 8) {
                    ok = 1;
                    volatile unsigned char *q = (volatile unsigned char *)(uint64_t)mp;
                    for (int i = 0; i < 8; i++) if (q[i] != (unsigned char)rb[i]) ok = 0;
                }
                (void)ssfl_linux_call(SSFL_NR_munmap, (uint64_t)mp, 4096,
                                      0, 0, 0, 0);
            }
            (void)ssfl_linux_call(SSFL_NR_close, (uint64_t)ff, 0, 0, 0, 0, 0);
        }
        check("mmap_file_read", ok, ff);
    }

    probe_extended_tests();
    probe_round2_tests();

    /* eco=1 下 fork 出的子进程继承行号，直接调用 Linux 低号 getpid/fork/
       wait4/exit；孙进程同样继承 eco=1。父进程也在 eco=1 下 wait4 回收。 */
    {
        long fp = (long)ssfl_linux_call(SSFL_NR_fork, 0, 0, 0, 0, 0, 0);
        if (fp == 0) {
            long code = 4;
            long pid = (long)ssfl_linux_call(SSFL_NR_getpid, 0, 0, 0, 0, 0,
                                             0);
            if (pid > 0) {
                code = 3;
                long g = (long)ssfl_linux_call(SSFL_NR_fork, 0, 0, 0, 0, 0,
                                               0);
                if (g == 0) {
                    long gpid = (long)ssfl_linux_call(SSFL_NR_getpid, 0, 0,
                                                      0, 0, 0, 0);
                    ssfl_linux_call(SSFL_NR_exit, gpid > 0 ? 0u : 2u,
                                    0, 0, 0, 0, 0);
                    for (;;) __asm__ volatile("hlt");
                }
                if (g > 0) {
                    int st = -1;
                    long wr = (long)ssfl_linux_call(SSFL_NR_wait4,
                                                    (uint64_t)g,
                                                    (uint64_t)&st, 0, 0, 0, 0);
                    code = (wr == g && st == 0) ? 0 : 5;
                } else {
                    code = 6;
                }
            }
            ssfl_linux_call(SSFL_NR_exit, (uint64_t)code, 0, 0, 0, 0, 0);
            for (;;) __asm__ volatile("hlt");
        }
        int st = -1;
        long wr = -1;
        if (fp > 0)
            wr = (long)ssfl_linux_call(SSFL_NR_wait4, (uint64_t)fp,
                                       (uint64_t)&st, 0, 0, 0, 0);
        check("eco1_direct_and_fork_inherit",
              fp > 0 && wr == fp && st == 0, fp > 0 ? st : fp);
    }

    log_i64("[ssfl] PROBE_SUMMARY passed=", g_pass, "");
    log_i64("[ssfl] PROBE_FAILED=", g_fail, "");
    if (g_fail == 0) log_msg("[ssfl] PROBE_PASS\n");
    else log_msg("[ssfl] PROBE_FAIL\n");
    return g_fail == 0 ? 0 : 1;
}

static void eco_preflight(void)
{
    long bad = sky_syscall6(SKY_NR_ECO, 1, 99, 0, 0, 0, 0);
    long cur = sky_syscall6(SKY_NR_ECO, 0, 0, 0, 0, 0, 0);
    long qok = sky_syscall6(SKY_NR_ECO, 2, 1, 0, 0, 0, 0);
    check("eco_invalid_target_rejected", bad < 0 && cur == 0 && qok == 1,
          bad);
}

__attribute__((force_align_arg_pointer, noreturn))
void _start(void)
{
    eco_preflight();
    long es = sky_syscall6(SKY_NR_ECO, 1, 1, 0, 0, 0, 0);
    if (es != 0) {
        check("eco1_table_activate", 0, es);
        log_i64("[ssfl] PROBE_SUMMARY passed=", g_pass, "");
        log_i64("[ssfl] PROBE_FAILED=", g_fail, "");
        log_msg("[ssfl] PROBE_FAIL\n");
        sky_syscall6(SKY_NR_EXIT, 1, 0, 0, 0, 0, 0);
        for (;;) __asm__ volatile("hlt");
    }
    g_eco1 = 1;
    int rc = run();
    ssfl_linux_call(SSFL_NR_exit, (uint64_t)rc, 0, 0, 0, 0, 0);
    for (;;) __asm__ volatile("hlt");
}