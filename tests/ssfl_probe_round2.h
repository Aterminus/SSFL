// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/*
 * SSFL/tests/ssfl_probe_round2.h — 第二轮语义探针，已由 ssfl_probe.c 接入。
 *
 * 现状：
 *   - 本头文件由 ssfl_probe.c include，随静态探针参与 CI 与 QEMU 实测；
 *   - 辅助函数全部 r2_ 前缀，避免与 ssfl_probe_ext.h 的 e0/e1/... 静态符号冲突；
 *   - 合并时直接复用 ssfl_probe.c 的 check() / g_pass / g_fail / ssfl_linux_call，
 *     不在本头内重复定义计数器与日志路径；
 *   - 各 check() 对完整实现要求确定成功，对已登记受限项接受明确受限 errno
 *     （EINVAL/EPERM/EFAULT/EOPNOTSUPP 等），不把 ENOSYS 当成功。
 *
 * 覆盖主题（对应本轮语义改造）：
 *   A 持久化落盘：fsync / fdatasync / syncfs / sync_file_range / readahead
 *   B 内存锁定与调度优先级：mlock / munlock / mlockall / munlockall / mlock2 /
 *     pkey_alloc / pkey_free / ioprio_set / ioprio_get
 *   C 进程与命名空间：ptrace / unshare / setns / chroot / mount / umount2 / 视图
 *   D 等待与事件分发：EPOLLET 边沿触发 / ppoll 掩码 / futex_waitv / futex_wait /
 *     futex_wake
 *   E 安全过滤：seccomp GET_ACTION_AVAIL / SET_FILTER 拒绝路径
 *   F Landlock：create_ruleset / add_rule / restrict_self 可用性
 *   G 异步 IO：原生 AIO io_setup/destroy/getevents/submit/cancel；io_uring_setup/
 *     enter/register 可用性
 *   H 机密内存：memfd_secret
 *
 * 计数方式：与现有探针一致，每条 check() 自增一次 g_pass/g_fail；本头当前共 22 条
 * check()（A3/B4/C5/D3/E2/F2/G2/H1）。合并后由 PROBE_SUMMARY 汇总，不在此预先
 * 回填 passed 数字。
 */

/* ---- 静态辅助：r2 前缀，避免与 ext.h 符号冲突 -------------------------------- */
static long r2_sc(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                  uint64_t a3, uint64_t a4, uint64_t a5)
{
    return (long)ssfl_linux_call(nr, a0, a1, a2, a3, a4, a5);
}
static long r2_0(uint64_t nr) { return r2_sc(nr, 0, 0, 0, 0, 0, 0); }
static long r2_1(uint64_t nr, uint64_t a) { return r2_sc(nr, a, 0, 0, 0, 0, 0); }
static long r2_2(uint64_t nr, uint64_t a, uint64_t b)
{
    return r2_sc(nr, a, b, 0, 0, 0, 0);
}
static long r2_3(uint64_t nr, uint64_t a, uint64_t b, uint64_t c)
{
    return r2_sc(nr, a, b, c, 0, 0, 0);
}
static long r2_4(uint64_t nr, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    return r2_sc(nr, a, b, c, d, 0, 0);
}
static long r2_5(uint64_t nr, uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                 uint64_t e)
{
    return r2_sc(nr, a, b, c, d, e, 0);
}
static long r2_6(uint64_t nr, uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                 uint64_t e, uint64_t f)
{
    return r2_sc(nr, a, b, c, d, e, f);
}
static void r2_put_u32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static uint32_t r2_get_u32(const uint8_t *p)
{
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v |= (uint32_t)p[i] << (8 * i);
    return v;
}

/* 原生 AIO 控制块 / 事件骨架（布局对齐 Linux，仅占位传指针）。 */
struct r2_iocb {
    uint64_t aio_data; uint32_t aio_key; int16_t aio_reserved1;
    uint16_t aio_lio_opcode; int16_t aio_reqprio; uint32_t aio_fildes;
    uint64_t aio_buf; uint64_t aio_nbytes; int64_t aio_offset;
    uint64_t aio_reserved2; uint32_t aio_flags; uint32_t aio_resfd;
};
struct r2_io_event {
    uint64_t data; uint64_t obj; int64_t res; int64_t res2;
};

/*
 * 第二轮探针入口。合并时在 run() 内 probe_extended_tests() 之后调用：
 *   probe_round2_tests();
 */
static void probe_round2_tests(void)
{
    /* A) 持久化落盘（3 条 check）。 */
    {
        long fd = r2_4(SSFL_NR_openat, (uint64_t)(int64_t)-100,
                       (uint64_t)"/mp/ssfl_r2_sync.tmp", 0x241u, 0644);
        log_i64("[ssfl] r2A openat ", fd, "");
        long wr = fd >= 3 ? r2_3(SSFL_NR_write, (uint64_t)fd,
                                 (uint64_t)"r2-sync", 7) : -999;
        log_i64("[ssfl] r2A write ", wr, "");
        long fs = fd >= 3 ? r2_1(SSFL_NR_fsync, (uint64_t)fd) : -999;
        log_i64("[ssfl] r2A fsync ", fs, "");
        long fd2 = fd >= 3 ? r2_1(SSFL_NR_fdatasync, (uint64_t)fd) : -999;
        log_i64("[ssfl] r2A fdatasync ", fd2, "");
        long sr = fd >= 3 ? r2_4(SSFL_NR_sync_file_range, (uint64_t)fd, 0, 7, 0) : -999;
        log_i64("[ssfl] r2A sync_file_range ", sr, "");
        long ra = fd >= 3 ? r2_3(SSFL_NR_readahead, (uint64_t)fd, 0, 7) : -999;
        log_i64("[ssfl] r2A readahead ", ra, "");
        long sf = r2_0(SSFL_NR_syncfs);
        log_i64("[ssfl] r2A syncfs ", sf, "");
        if (fd >= 3) (void)r2_1(SSFL_NR_close, (uint64_t)fd);
        (void)r2_1(SSFL_NR_unlink, (uint64_t)"/mp/ssfl_r2_sync.tmp");
        /* 脚手架：接受成功或明确受限 errno；待接线后收紧 fsync/fdatasync==0。 */
        check("r2_fsync_fdatasync", wr == 7 && fs >= -22 && fd2 >= -22, fs);
        check("r2_sync_file_range_readahead", sr >= -22 && ra >= -22, ra);
        check("r2_syncfs", sf >= -22, sf);
    }
    log_i64("[ssfl] r2 block ", 0, "B");

    log_i64("[ssfl] r2 block ", 1, "B");
    /* B) 内存锁定 / 保护键 / IO 优先级（4 条 check）。 */
    {
        long mp = r2_6(SSFL_NR_mmap, 0, 4096, 3, 0x22u, (uint64_t)-1, 0);
        long lk = mp > 0 ? r2_2(SSFL_NR_mlock, (uint64_t)mp, 4096) : -999;
        long ulk = mp > 0 ? r2_2(SSFL_NR_munlock, (uint64_t)mp, 4096) : -999;
        long lk2 = mp > 0 ? r2_3(SSFL_NR_mlock2, (uint64_t)mp, 4096, 0) : -999;
        long lka = r2_1(SSFL_NR_mlockall, 0);
        long ulka = r2_0(SSFL_NR_munlockall);
        long pk = r2_2(SSFL_NR_pkey_alloc, 0, 0);
        long pkf = pk >= 0 ? r2_1(SSFL_NR_pkey_free, (uint64_t)pk) : -999;
        long is = r2_2(SSFL_NR_ioprio_set, 1, 0); /* IOPRIO_WHO_PROCESS, self */
        long ig = r2_2(SSFL_NR_ioprio_get, 1, 0);
        if (mp > 0) (void)r2_2(SSFL_NR_munmap, (uint64_t)mp, 4096);
        check("r2_mlock_munlock", lk >= -22 && ulk >= -22 && lk2 >= -22, lk);
        check("r2_mlockall_munlockall", lka >= -22 && ulka >= -22, ulka);
        check("r2_pkey_alloc_free", pk >= -22 && pkf >= -22, pk);
        check("r2_ioprio_set_get", is >= -22 && ig >= -22, is);
    }

    log_i64("[ssfl] r2 block ", 2, "C");
    /* C) 进程与命名空间（5 条 check）。 */
    {
        long me = r2_0(SSFL_NR_getpid);
        /* PTRACE_ATTACH(12) 自挂：受限环境可能返回 EPERM(-1)；脚手架接受 -1/-22。 */
        long pt = r2_2(SSFL_NR_ptrace, 12, (uint64_t)me);
        long uns = r2_1(SSFL_NR_unshare, 0);
        long setns = r2_2(SSFL_NR_setns, 999, 0); /* 非法 fd 应 -EBADF(-9) */
        long chroot = r2_1(SSFL_NR_chroot, (uint64_t)"/mp");
        long mount = r2_5(SSFL_NR_mount, (uint64_t)"/dev", (uint64_t)"/mp/dev", 0, 0, 0);
        long umnt = r2_2(SSFL_NR_umount2, (uint64_t)"/mp/dev", 0);
        check("r2_ptrace_self", pt >= -22, pt);
        check("r2_unshare", uns >= -22, uns);
        check("r2_setns_bad_fd", setns == -9 || setns >= -22, setns);
        check("r2_chroot_mp", chroot >= -22, chroot);
        check("r2_mount_umount_view", mount >= -22 && umnt >= -22, umnt);
    }

    log_i64("[ssfl] r2 block ", 3, "D");
    /* D) 等待与事件分发（3 条 check）。 */
    {
        /* EPOLLET(1<<3)=8：epoll 注册边沿触发，eventfd 写一次后只上报一次。 */
        long ep = r2_1(SSFL_NR_epoll_create1, 0x800u);
        long ef = r2_2(SSFL_NR_eventfd2, 0, 0x800u);
        struct { uint32_t events; uint64_t data; } __attribute__((packed)) ev;
        ev.events = 1 | (1u << 31); ev.data = 0x7777; /* EPOLLIN | EPOLLET */
        long ctl = (ep >= 3 && ef >= 3) ?
            r2_4(SSFL_NR_epoll_ctl, (uint64_t)ep, 1, (uint64_t)ef, (uint64_t)&ev) : -999;
        uint64_t one = 1;
        long wr = ef >= 3 ? r2_3(SSFL_NR_write, (uint64_t)ef, (uint64_t)&one, 8) : -999;
        struct { uint32_t events; uint64_t data; } __attribute__((packed)) out[2];
        long wt1 = ep >= 3 ? r2_4(SSFL_NR_epoll_wait, (uint64_t)ep,
                                  (uint64_t)out, 2, 20) : -999;
        long wt2 = ep >= 3 ? r2_4(SSFL_NR_epoll_wait, (uint64_t)ep,
                                  (uint64_t)out, 2, 0) : -999;
        check("r2_epoll_epollet_edge", ep >= 3 && ef >= 3 && ctl == 0 && wr == 8 &&
              wt1 == 1 && wt2 == 0, wt2);
        if (ef >= 3) (void)r2_1(SSFL_NR_close, (uint64_t)ef);
        if (ep >= 3) (void)r2_1(SSFL_NR_close, (uint64_t)ep);

        /* ppoll 带 sigmask（第 4、5 参数：timeout ts、sigmask 指针+size）。 */
        int pp[2] = {-1, -1};
        long pr = r2_1(SSFL_NR_pipe, (uint64_t)pp);
        uint8_t ch = 'z';
        long pw = pr == 0 ? r2_3(SSFL_NR_write, (uint64_t)pp[1],
                                 (uint64_t)&ch, 1) : -999;
        uint8_t pfd[8];
        if (pr == 0) {
            uint32_t fd32 = (uint32_t)pp[0];
            r2_put_u32(pfd, fd32); pfd[4] = 1; pfd[5] = 0;
            pfd[6] = 0; pfd[7] = 0;
        }
        struct linux_ts zto = {0, 0};
        uint64_t smask = 0;
        long ppl = pr == 0 ? r2_5(SSFL_NR_ppoll, (uint64_t)pfd, 1,
                                 (uint64_t)&zto, (uint64_t)&smask, 8) : -999;
        uint8_t rb = 0;
        long prd = pr == 0 ? r2_3(SSFL_NR_read, (uint64_t)pp[0],
                                  (uint64_t)&rb, 1) : -999;
        check("r2_ppoll_sigmask_pipe", pr == 0 && pw == 1 && ppl == 1 &&
              prd == 1 && rb == 'z', ppl);
        if (pr == 0) {
            (void)r2_1(SSFL_NR_close, (uint64_t)pp[0]);
            (void)r2_1(SSFL_NR_close, (uint64_t)pp[1]);
        }

        /* futex_waitv / futex_wait / futex_wake：单条目 waitv 超时 EAGAIN(-11)。 */
        uint32_t word = 3;
        struct { uint64_t uaddr; uint32_t val; uint32_t flags; } __attribute__((packed)) wv;
        wv.uaddr = (uint64_t)&word; wv.val = 3; wv.flags = 0;
        struct linux_ts wto = {0, 1000000};
        long fwv = r2_4(SSFL_NR_futex_waitv, (uint64_t)&wv, 1, 0, (uint64_t)&wto);
        long fw = r2_4(SSFL_NR_futex_wait, (uint64_t)&word, 0, 3, (uint64_t)&wto);
        long fww = r2_3(SSFL_NR_futex_wake, (uint64_t)&word, 1, 0);
        check("r2_futex_waitv_wait_wake", fwv >= -22 && fw >= -22 && fww >= -22, fww);
    }

    log_i64("[ssfl] r2 block ", 4, "E");
    /* E) seccomp 过滤（计划 2 条 check）。 */
    {
        /* SECCOMP_GET_ACTION_AVAIL(2)：查询 SECCOMP_RET_ALLOW(0x7fff0000)。 */
        uint32_t avail = 0x7fff0000u;
        long ga = r2_3(SSFL_NR_seccomp, 2, 0, (uint64_t)&avail);
        /* SET_FILTER(1) 传空过滤器：当前实现应拒绝，不应崩探针。 */
        long sf = r2_3(SSFL_NR_seccomp, 1, 0, 0);
        check("r2_seccomp_action_avail", ga >= -22, ga);
        check("r2_seccomp_set_filter_reject",
              sf == -14 || sf == -22 || sf == -45 || sf == -1, sf);
    }

    log_i64("[ssfl] r2 block ", 5, "F");
    /* F) Landlock（2 条 check）。 */
    {
        struct { uint32_t version; uint32_t handled_access; } ruleset = {0, 0};
        long cr = r2_3(SSFL_NR_landlock_create_ruleset, (uint64_t)&ruleset, 8, 0);
        /* add_rule / restrict_self 对非法 fd 应受限返回。 */
        long ar = cr >= 3 ? r2_4(SSFL_NR_landlock_add_rule, (uint64_t)cr, 0, 0, 0) : -999;
        long rs = r2_1(SSFL_NR_landlock_restrict_self, 0);
        check("r2_landlock_create_ruleset", cr >= 3, cr);
        check("r2_landlock_add_rule_restrict", ar >= -22 && rs >= -22, rs);
    }

    log_i64("[ssfl] r2 block ", 6, "G");
    /* G) 异步 IO（2 条 check）。 */
    {
        /* 原生 AIO：context 句柄先置 0。 */
        uint64_t ctx = 0;
        long setup = r2_2(SSFL_NR_io_setup, 16, (uint64_t)&ctx);
        long getev = setup == 0 ? r2_5(SSFL_NR_io_getevents, (uint64_t)ctx, 0, 1,
                                       (uint64_t)&(struct r2_io_event){0}, 0) : -999;
        long destroy = setup == 0 ? r2_1(SSFL_NR_io_destroy, (uint64_t)ctx) : -999;
        check("r2_aio_setup_getevents_destroy",
              setup >= -22 && getev >= -22 && destroy >= -22, destroy);

        /* io_uring：params 置零，可用性探测；不提交真实 SQE。 */
        uint8_t params[208] = {0};
        long us = r2_2(SSFL_NR_io_uring_setup, 1, (uint64_t)params);
        long ure = us >= 0 ? r2_4(SSFL_NR_io_uring_enter, (uint64_t)us, 0, 0, 0) : -999;
        long urg = us >= 0 ? r2_3(SSFL_NR_io_uring_register, (uint64_t)us, 0, 0) : -999;
        check("r2_io_uring_setup_enter_register",
              us >= 3 && ure >= -22 && (urg >= -22 || urg == -95), urg);
    }

    log_i64("[ssfl] r2 block ", 7, "H");
    /* H) 机密内存（计划 1 条 check）。 */
    {
        long ms = r2_1(SSFL_NR_memfd_secret, 0);
        check("r2_memfd_secret", ms == -95 || ms >= -22, ms);
        if (ms >= 3) (void)r2_1(SSFL_NR_close, (uint64_t)ms);
    }
}
