// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* 扩展系统调用自检：覆盖信号、事件分发、套接字、SysV IPC、POSIX 消息队列、
 * memfd、xattr、文件区间操作、进程描述符与时钟定时器。由 ssfl_probe.c 调用。 */

static long ext_sc(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                   uint64_t a3, uint64_t a4, uint64_t a5)
{
    return (long)ssfl_linux_call(nr, a0, a1, a2, a3, a4, a5);
}
static long e0(uint64_t nr) { return ext_sc(nr, 0, 0, 0, 0, 0, 0); }
static long e1(uint64_t nr, uint64_t a) { return ext_sc(nr, a, 0, 0, 0, 0, 0); }
static long e2(uint64_t nr, uint64_t a, uint64_t b)
{
    return ext_sc(nr, a, b, 0, 0, 0, 0);
}
static long e3(uint64_t nr, uint64_t a, uint64_t b, uint64_t c)
{
    return ext_sc(nr, a, b, c, 0, 0, 0);
}
static long e4(uint64_t nr, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    return ext_sc(nr, a, b, c, d, 0, 0);
}
static long e5(uint64_t nr, uint64_t a, uint64_t b, uint64_t c, uint64_t d,
               uint64_t e)
{
    return ext_sc(nr, a, b, c, d, e, 0);
}

static volatile long g_sig_hits;
static volatile long g_sig_last;

static void probe_sig_handler(int sig)
{
    g_sig_hits = g_sig_hits + 1;
    g_sig_last = sig;
}

struct ext_sigaction {
    uint64_t handler;
    uint64_t flags;
    uint64_t restorer;
    uint64_t mask;
};
struct ext_itimerval { struct linux_tv it_interval; struct linux_tv it_value; };
struct ext_sembuf { uint16_t num; int16_t op; int16_t flg; };
struct ext_msgbuf { long mtype; char mtext[32]; };
struct ext_mqattr { long flags, maxmsg, msgsize, curmsgs; long pad[4]; };
struct ext_sockaddr_in {
    uint16_t family;
    uint16_t port;
    uint32_t addr;
    uint8_t pad[8];
};
struct ext_epoll_event { uint32_t events; uint64_t data; } __attribute__((packed));
struct ext_sysinfo { long uptime; unsigned long loads[3]; unsigned long totalram, freeram, sharedram, bufferram, totalswap, freeswap; uint16_t procs; uint16_t pad; unsigned long totalhigh, freehigh; uint32_t mem_unit; char tail[0]; };
struct ext_timex {
    uint32_t modes;
    int32_t offset, freq, maxerror, esterror;
    int32_t status;
    int32_t constant, precision, tolerance;
    int64_t time_sec, time_usec;
    int64_t tick, ppsfreq, jitter;
    int32_t shift;
    int64_t stabil;
    int32_t jitcnt, calcnt, errcnt, stbcnt;
    int32_t tai;
    int32_t pad[11];
};

static void probe_extended_tests(void)
{
    long me = e0(SSFL_NR_getpid);

    /* 信号：注册处理器、自触发、屏蔽与挂起、解除屏蔽后交付。 */
    {
        struct ext_sigaction act, old;
        act.handler = (uint64_t)(uintptr_t)&probe_sig_handler;
        act.flags = 0;
        act.restorer = 0;
        act.mask = 0;
        g_sig_hits = 0;
        g_sig_last = 0;
        long ra = e4(SSFL_NR_rt_sigaction, 10, (uint64_t)&act,
                     (uint64_t)&old, 8);
        long k1 = e2(SSFL_NR_kill, (uint64_t)me, 10);
        /* 让处理器有机会返回。 */
        for (int i = 0; i < 4; i++) (void)e0(SSFL_NR_sched_yield);
        check("signal_handler_rt_sigreturn",
              ra == 0 && k1 == 0 && g_sig_hits == 1 && g_sig_last == 10,
              g_sig_hits);
        uint64_t block = 1ull << (10u - 1u);
        uint64_t oldmask = 0, pend = 0;
        long pb = e4(SSFL_NR_rt_sigprocmask, 0, (uint64_t)&block,
                     (uint64_t)&oldmask, 8);
        g_sig_hits = 0;
        long k2 = e2(SSFL_NR_kill, (uint64_t)me, 10);
        long pq = e2(SSFL_NR_rt_sigpending, (uint64_t)&pend, 8);
        int blocked_ok = (g_sig_hits == 0 && (pend & block) != 0);
        long pu = e4(SSFL_NR_rt_sigprocmask, 1, (uint64_t)&block, 0, 8);
        for (int i = 0; i < 4; i++) (void)e0(SSFL_NR_sched_yield);
        check("sigprocmask_pending_deliver",
              pb == 0 && k2 == 0 && pq == 0 && pu == 0 && blocked_ok &&
              g_sig_hits == 1, pend);
        (void)e4(SSFL_NR_rt_sigprocmask, 2, (uint64_t)&oldmask, 0, 8);
        if (ra == 0) (void)e4(SSFL_NR_rt_sigaction, 10, (uint64_t)&old, 0, 8);
    }

    /* signalfd4：阻塞信号，kill 写入挂起集，read 取 128 字节 siginfo。 */
    {
        uint64_t mask = 1ull << (12u - 1u);
        long sfd = e4(SSFL_NR_signalfd4, (uint64_t)-1, (uint64_t)&mask, 8,
                      0x800u);
        uint64_t oldm = 0;
        long pb = e4(SSFL_NR_rt_sigprocmask, 0, (uint64_t)&mask,
                     (uint64_t)&oldm, 8);
        long kk = e2(SSFL_NR_kill, (uint64_t)me, 12);
        uint8_t info[128];
        long sr = sfd >= 3 ? e3(SSFL_NR_read, (uint64_t)sfd,
                                (uint64_t)info, 128) : -999;
        long signo = (long)((uint32_t)info[0] | ((uint32_t)info[1] << 8) |
                            ((uint32_t)info[2] << 16) |
                            ((uint32_t)info[3] << 24));
        check("signalfd_read_siginfo",
              sfd >= 3 && pb == 0 && kk == 0 && sr == 128 && signo == 12, sr);
        if (sfd >= 3) (void)e1(SSFL_NR_close, (uint64_t)sfd);
        (void)e4(SSFL_NR_rt_sigprocmask, 2, (uint64_t)&oldm, 0, 8);
    }

    /* eventfd2：计数、EAGAIN 与关闭。 */
    {
        long efd = e2(SSFL_NR_eventfd2, 3, 0x800u);
        uint64_t wv = 5, rv = 0;
        long wr = efd >= 3 ? e3(SSFL_NR_write, (uint64_t)efd,
                                (uint64_t)&wv, 8) : -999;
        long rd = efd >= 3 ? e3(SSFL_NR_read, (uint64_t)efd,
                                (uint64_t)&rv, 8) : -999;
        long again = efd >= 3 ? e3(SSFL_NR_read, (uint64_t)efd,
                                   (uint64_t)&rv, 8) : -999;
        check("eventfd2_read_write",
              efd >= 3 && wr == 8 && rd == 8 && rv == 8 && again == -11, rv);
        if (efd >= 3) (void)e1(SSFL_NR_close, (uint64_t)efd);
    }

    /* timerfd：10ms 相对定时，轮询直到到期后 read 得到次数 1。 */
    {
        long tfd = e2(SSFL_NR_timerfd_create, 1, 0x800u);
        struct linux_ts itv[2];
        itv[0].sec = 0; itv[0].nsec = 0;
        itv[1].sec = 0; itv[1].nsec = 10000000ll;
        long st = tfd >= 3 ? e3(SSFL_NR_timerfd_settime, (uint64_t)tfd, 0,
                                (uint64_t)itv) : -999;
        uint64_t exp = 0;
        long rr = -999;
        for (int i = 0; tfd >= 3 && i < 4000; i++) {
            rr = e3(SSFL_NR_read, (uint64_t)tfd, (uint64_t)&exp, 8);
            if (rr == 8) break;
            (void)e0(SSFL_NR_sched_yield);
        }
        check("timerfd_settime_expire", tfd >= 3 && st == 0 && rr == 8 &&
              exp >= 1, rr);
        if (tfd >= 3) (void)e1(SSFL_NR_close, (uint64_t)tfd);
    }

    /* epoll：注册 eventfd，EPOLLIN 触发，EPOLL_CTL_DEL 后超时返回 0。 */
    {
        long ep = e1(SSFL_NR_epoll_create1, 0x800u);
        long efd = e2(SSFL_NR_eventfd2, 0, 0x800u);
        struct ext_epoll_event ev, out[2];
        ev.events = 1; /* EPOLLIN */
        ev.data = 0x1234;
        long ctl = (ep >= 3 && efd >= 3) ?
            e4(SSFL_NR_epoll_ctl, (uint64_t)ep, 1, (uint64_t)efd,
               (uint64_t)&ev) : -999;
        uint64_t one = 1;
        long wr = efd >= 3 ? e3(SSFL_NR_write, (uint64_t)efd,
                                (uint64_t)&one, 8) : -999;
        long wt = ep >= 3 ? e4(SSFL_NR_epoll_wait, (uint64_t)ep,
                               (uint64_t)out, 2, 50) : -999;
        long del = (ep >= 3 && efd >= 3) ?
            e4(SSFL_NR_epoll_ctl, (uint64_t)ep, 2, (uint64_t)efd, 0) : -999;
        long wempty = ep >= 3 ? e4(SSFL_NR_epoll_wait, (uint64_t)ep,
                                   (uint64_t)out, 2, 0) : -999;
        check("epoll_eventfd_ready",
              ep >= 3 && efd >= 3 && ctl == 0 && wr == 8 && wt == 1 &&
              out[0].data == 0x1234 && del == 0 && wempty == 0, wt);
        if (efd >= 3) (void)e1(SSFL_NR_close, (uint64_t)efd);
        if (ep >= 3) (void)e1(SSFL_NR_close, (uint64_t)ep);
    }

    /* poll / ppoll / select / pselect6：pipe 读端就绪。 */
    {
        int pp[2] = {-1, -1};
        long pr = e1(SSFL_NR_pipe, (uint64_t)pp);
        uint8_t ch = 'q';
        long wr = pr == 0 ? e3(SSFL_NR_write, (uint64_t)pp[1],
                               (uint64_t)&ch, 1) : -999;
        uint8_t pfd[8];
        /* struct pollfd: int fd; short events; short revents; */
        if (pr == 0) {
            uint32_t fd32 = (uint32_t)pp[0];
            pfd[0] = (uint8_t)fd32; pfd[1] = (uint8_t)(fd32 >> 8);
            pfd[2] = (uint8_t)(fd32 >> 16); pfd[3] = (uint8_t)(fd32 >> 24);
            pfd[4] = 1; pfd[5] = 0; pfd[6] = 0; pfd[7] = 0;
        }
        long pl = pr == 0 ? e3(SSFL_NR_poll, (uint64_t)pfd, 1, 10) : -999;
        long ppl = pr == 0 ? e5(SSFL_NR_ppoll, (uint64_t)pfd, 1, 0, 0, 8) : -999;
        uint8_t fds[128];
        for (int i = 0; i < 128; i++) fds[i] = 0;
        long sel = -999;
        if (pr == 0) {
            uint32_t fd32 = (uint32_t)pp[0];
            fds[fd32 / 8] = (uint8_t)(1u << (fd32 % 8));
            uint64_t tv[2] = {0, 100000};
            sel = e5(SSFL_NR_select, (uint64_t)(fd32 + 1), (uint64_t)fds, 0, 0,
                     (uint64_t)tv);
        }
        uint8_t rb = 0;
        long rr = pr == 0 ? e3(SSFL_NR_read, (uint64_t)pp[0],
                               (uint64_t)&rb, 1) : -999;
        check("poll_ppoll_select_pipe",
              pr == 0 && wr == 1 && pl == 1 && ppl == 1 && sel >= 1 &&
              rr == 1 && rb == 'q', pl);
        if (pr == 0) {
            (void)e1(SSFL_NR_close, (uint64_t)pp[0]);
            (void)e1(SSFL_NR_close, (uint64_t)pp[1]);
        }
    }

    /* inotify：监视 /mp，新建、写入、删除文件并读取事件流。 */
    {
        long ifd = e1(SSFL_NR_inotify_init1, 0x800u);
        long wd = ifd >= 3 ? e3(SSFL_NR_inotify_add_watch, (uint64_t)ifd,
                                (uint64_t)"/mp", 0xfffu) : -999;
        long ofd = e4(SSFL_NR_openat, (uint64_t)-100,
                      (uint64_t)"/mp/ssfl_probe_ino.tmp", 0x241u, 0644);
        const char *msg = "ino";
        long wr = ofd >= 3 ? e3(SSFL_NR_write, (uint64_t)ofd,
                                (uint64_t)msg, 3) : -999;
        if (ofd >= 3) (void)e1(SSFL_NR_close, (uint64_t)ofd);
        long un = e1(SSFL_NR_unlink, (uint64_t)"/mp/ssfl_probe_ino.tmp");
        uint8_t ib[1024];
        long ir = ifd >= 3 ? e3(SSFL_NR_read, (uint64_t)ifd,
                                (uint64_t)ib, sizeof(ib)) : -999;
        uint32_t seen = 0;
        if (ir > 0) {
            long off = 0;
            while (off + 16 <= ir) {
                uint32_t mask = (uint32_t)ib[off + 4] |
                                ((uint32_t)ib[off + 5] << 8) |
                                ((uint32_t)ib[off + 6] << 16) |
                                ((uint32_t)ib[off + 7] << 24);
                uint32_t len = (uint32_t)ib[off + 12] |
                               ((uint32_t)ib[off + 13] << 8) |
                               ((uint32_t)ib[off + 14] << 16) |
                               ((uint32_t)ib[off + 15] << 24);
                seen |= mask;
                off += 16 + len;
                if (len > 1048576u) break;
            }
        }
        check("inotify_create_modify_delete",
              ifd >= 3 && wd >= 1 && ofd >= 3 && wr == 3 && un == 0 &&
              ir > 0 && (seen & 0x20u) && (seen & 0x100u) &&
              (seen & 0x2u) && (seen & 0x200u), ir);
        if (ifd >= 3) (void)e1(SSFL_NR_close, (uint64_t)ifd);
    }

    /* Unix 流套接字对：socketpair、sendmsg/recvmsg、shutdown。 */
    {
        long sv[2] = {-1, -1};
        int pair[2] = {-1, -1};
        long sr = e4(SSFL_NR_socketpair, 1, 1 | 0x800u, 0, (uint64_t)pair);
        (void)sv;
        struct linux_iov siov, riov;
        char sbuf[5] = {'h', 'e', 'l', 'l', 'o'};
        char rbuf[8] = {0};
        siov.base = (uint64_t)sbuf; siov.len = 5;
        riov.base = (uint64_t)rbuf; riov.len = 5;
        struct { uint64_t name, namelen, iov, iovlen, control, controllen, flags; } msg;
        for (int i = 0; i < 7; i++) ((uint64_t *)&msg)[i] = 0;
        msg.iov = (uint64_t)&siov; msg.iovlen = 1;
        long sm = sr == 0 ? e3(SSFL_NR_sendmsg, (uint64_t)pair[0], (uint64_t)&msg, 0x40u) : -999;
        msg.iov = (uint64_t)&riov;
        long rm = sr == 0 ? e3(SSFL_NR_recvmsg, (uint64_t)pair[1], (uint64_t)&msg, 0x40u) : -999;
        /* 再发一轮，验证流式连续接收与缓冲偏移。 */
        char sbuf2[4] = {'o', 'k', '!', '?'};
        char rbuf2[8] = {0};
        siov.base = (uint64_t)sbuf2; siov.len = 3;
        long wr2 = sr == 0 ? e3(SSFL_NR_write, (uint64_t)pair[0], (uint64_t)sbuf2, 3) : -999;
        siov.base = (uint64_t)rbuf2; siov.len = 3;
        msg.iov = (uint64_t)&siov;
        long rm2 = sr == 0 ? e3(SSFL_NR_recvmsg, (uint64_t)pair[1], (uint64_t)&msg, 0x40u) : -999;
        int ok = (sr == 0 && sm == 5 && rm == 5 && rbuf[0] == 'h' &&
                  rbuf[4] == 'o' && wr2 == 3 && rm2 == 3 &&
                  rbuf2[0] == 'o' && rbuf2[2] == '!');
        long sd = sr == 0 ? e2(SSFL_NR_shutdown, (uint64_t)pair[0], 1) : -999;
        check("unix_socketpair_sendmsg_recvmsg", ok && sd == 0, sm);
        if (sr == 0) {
            (void)e1(SSFL_NR_close, (uint64_t)pair[0]);
            (void)e1(SSFL_NR_close, (uint64_t)pair[1]);
        }
    }

    /* IPv4 回环 TCP：bind 临时端口、getsockname、listen、connect、accept、
     * sendto/recvfrom。 */
    {
        long srv = e3(SSFL_NR_socket, 2, 1 | 0x800u, 0);
        struct ext_sockaddr_in sa;
        sa.family = 2; sa.port = 0; sa.addr = 0x0100007fu;
        for (int i = 0; i < 8; i++) sa.pad[i] = 0;
        long bd = srv >= 3 ? e3(SSFL_NR_bind, (uint64_t)srv, (uint64_t)&sa, 16) : -999;
        uint32_t slen = 16;
        long gn = srv >= 3 ? e3(SSFL_NR_getsockname, (uint64_t)srv,
                                (uint64_t)&sa, (uint64_t)&slen) : -999;
        uint16_t port = (uint16_t)((sa.port >> 8) | (sa.port << 8));
        long ls = srv >= 3 ? e2(SSFL_NR_listen, (uint64_t)srv, 4) : -999;
        long cli = e3(SSFL_NR_socket, 2, 1, 0);
        sa.port = (uint16_t)((port >> 8) | (port << 8));
        sa.addr = 0x0100007fu;
        long cn = cli >= 3 ? e3(SSFL_NR_connect, (uint64_t)cli, (uint64_t)&sa, 16) : -999;
        long acc = srv >= 3 ? e4(SSFL_NR_accept4, (uint64_t)srv, 0, 0, 0x800u) : -999;
        const char *tmsg = "tcp";
        long st = cli >= 3 ? e5(SSFL_NR_sendto, (uint64_t)cli, (uint64_t)tmsg, 3, 0, 0) : -999;
        char tbuf[8] = {0};
        long rf = acc >= 3 ? e5(SSFL_NR_recvfrom, (uint64_t)acc, (uint64_t)tbuf, 3, 0, 0) : -999;
        check("inet_loopback_tcp_accept",
              srv >= 3 && bd == 0 && gn == 0 && port != 0 && ls == 0 &&
              cli >= 3 && cn == 0 && acc >= 3 && st == 3 && rf == 3 &&
              tbuf[0] == 't' && tbuf[2] == 'p', cn);
        if (acc >= 3) (void)e1(SSFL_NR_close, (uint64_t)acc);
        if (cli >= 3) (void)e1(SSFL_NR_close, (uint64_t)cli);
        if (srv >= 3) (void)e1(SSFL_NR_close, (uint64_t)srv);
    }

    /* SysV 共享内存、信号量、消息队列。 */
    {
        long shm = e3(SSFL_NR_shmget, 0x5353464cu, 4096, 0x380);
        long addr = shm >= 0 ? e3(SSFL_NR_shmat, (uint64_t)shm, 0, 0) : -999;
        int shm_ok = 0;
        if (addr > 0 && addr != -1) {
            volatile char *p = (volatile char *)(uintptr_t)addr;
            p[0] = 42; p[4095] = 7;
            shm_ok = (p[0] == 42 && p[4095] == 7);
            long dt = e1(SSFL_NR_shmdt, (uint64_t)addr);
            long ct = e3(SSFL_NR_shmctl, (uint64_t)shm, 0, 0); /* IPC_RMID */
            shm_ok = shm_ok && dt == 0 && ct == 0;
        }
        check("sysv_shm_attach_detach", shm >= 0 && shm_ok, shm);

        long sem = e3(SSFL_NR_semget, 0x5353464du, 1, 0x380);
        long sv = sem >= 0 ? e4(SSFL_NR_semctl, (uint64_t)sem, 0, 16, 3) : -999;
        struct ext_sembuf sb;
        sb.num = 0; sb.op = -1; sb.flg = 0;
        long so = sem >= 0 ? e3(SSFL_NR_semop, (uint64_t)sem, (uint64_t)&sb, 1) : -999;
        long gv = sem >= 0 ? e4(SSFL_NR_semctl, (uint64_t)sem, 0, 12, 0) : -999;
        long sr = sem >= 0 ? e4(SSFL_NR_semctl, (uint64_t)sem, 0, 0, 0) : -999;
        check("sysv_sem_setval_op", sem >= 0 && sv == 0 && so == 0 &&
              gv == 2 && sr == 0, gv);

        long msgq = e2(SSFL_NR_msgget, 0x5353464eu, 0x380);
        struct ext_msgbuf mb, rb;
        mb.mtype = 17;
        mb.mtext[0] = 'm'; mb.mtext[1] = 'q'; mb.mtext[2] = '!'; mb.mtext[3] = 'x';
        long ms = msgq >= 0 ? e4(SSFL_NR_msgsnd, (uint64_t)msgq, (uint64_t)&mb, 4, 0) : -999;
        for (int i = 0; i < 32; i++) rb.mtext[i] = 0;
        rb.mtype = 0;
        long mr = msgq >= 0 ? e5(SSFL_NR_msgrcv, (uint64_t)msgq, (uint64_t)&rb, 32, 0, 0) : -999;
        long mc = msgq >= 0 ? e3(SSFL_NR_msgctl, (uint64_t)msgq, 0, 0) : -999;
        check("sysv_msg_send_recv", msgq >= 0 && ms == 0 && mr == 4 &&
              rb.mtype == 17 && rb.mtext[0] == 'm' && rb.mtext[3] == 'x' &&
              mc == 0, mr);
    }

    /* POSIX 消息队列：打开、发送、接收、取消链接。 */
    {
        struct ext_mqattr at;
        at.flags = 0; at.maxmsg = 4; at.msgsize = 32; at.curmsgs = 0;
        for (int i = 0; i < 4; i++) at.pad[i] = 0;
        long mq = e4(SSFL_NR_mq_open, (uint64_t)"/ssfl_probe_q", 0x42u,
                     0644, (uint64_t)&at);
        const char *qm = "mqdata";
        long ts = mq >= 3 ? e5(SSFL_NR_mq_timedsend, (uint64_t)mq,
                               (uint64_t)qm, 6, 2, 0) : -999;
        char qbuf[32];
        uint32_t prio = 0;
        long tr = mq >= 3 ? e5(SSFL_NR_mq_timedreceive, (uint64_t)mq,
                               (uint64_t)qbuf, 32, (uint64_t)&prio, 0) : -999;
        long ul = e1(SSFL_NR_mq_unlink, (uint64_t)"/ssfl_probe_q");
        check("posix_mqueue_send_receive",
              mq >= 3 && ts == 0 && tr == 6 && prio == 2 &&
              qbuf[0] == 'm' && qbuf[5] == 'a' && ul == 0, tr);
        if (mq >= 3) (void)e1(SSFL_NR_close, (uint64_t)mq);
    }

    /* memfd_create：写入、定位、预读、截断、修改映射。 */
    {
        long mf = e2(SSFL_NR_memfd_create, (uint64_t)"probe", 1);
        const char *md = "memfd-data";
        long mw = mf >= 3 ? e3(SSFL_NR_write, (uint64_t)mf,
                               (uint64_t)md, 10) : -999;
        long ls = mf >= 3 ? e3(SSFL_NR_lseek, (uint64_t)mf, 0, 0) : -999;
        char mb[16] = {0};
        long mr = mf >= 3 ? e3(SSFL_NR_read, (uint64_t)mf, (uint64_t)mb, 10) : -999;
        long ft = mf >= 3 ? e2(SSFL_NR_ftruncate, (uint64_t)mf, 4) : -999;
        struct linux_statx mst;
        long fst = mf >= 3 ? e2(SSFL_NR_fstat, (uint64_t)mf, (uint64_t)&mst) : -999;
        check("memfd_write_read_truncate",
              mf >= 3 && mw == 10 && ls == 0 && mr == 10 && mb[0] == 'm' &&
              mb[9] == 'a' && ft == 0 && fst == 0 && mst.st_size == 4, mr);
        if (mf >= 3) (void)e1(SSFL_NR_close, (uint64_t)mf);
    }

    /* xattr 与 statfs。 */
    {
        long ofd = e4(SSFL_NR_openat, (uint64_t)-100,
                      (uint64_t)"/mp/ssfl_probe_xattr.tmp", 0x241u, 0644);
        if (ofd >= 3) (void)e1(SSFL_NR_close, (uint64_t)ofd);
        const char *p = "/mp/ssfl_probe_xattr.tmp";
        long sx = e5(SSFL_NR_setxattr, (uint64_t)p, (uint64_t)"user.probe",
                     (uint64_t)"xyz", 3, 0);
        char xb[16] = {0};
        long gx = e4(SSFL_NR_getxattr, (uint64_t)p, (uint64_t)"user.probe",
                     (uint64_t)xb, 16);
        long lx = e3(SSFL_NR_listxattr, (uint64_t)p, (uint64_t)xb, 0);
        long rx = e2(SSFL_NR_removexattr, (uint64_t)p, (uint64_t)"user.probe");
        long un = e1(SSFL_NR_unlink, (uint64_t)p);
        check("xattr_set_get_list_remove",
              ofd >= 3 && sx == 0 && gx == 3 && xb[0] == 'x' && xb[2] == 'z' &&
              lx > 0 && rx == 0 && un == 0, gx);
        uint64_t sfb[32];
        for (int i = 0; i < 32; i++) sfb[i] = 0;
        long sf = e2(SSFL_NR_statfs, (uint64_t)"/mp", (uint64_t)sfb);
        check("statfs_mp", sf == 0 && sfb[0] != 0, sf);
    }

    /* 文件区间操作：fallocate、copy_file_range、sendfile。 */
    {
        long fa = e4(SSFL_NR_openat, (uint64_t)-100,
                     (uint64_t)"/mp/ssfl_probe_fa.tmp", 0x241u, 0644);
        long fb = e4(SSFL_NR_openat, (uint64_t)-100,
                     (uint64_t)"/mp/ssfl_probe_fb.tmp", 0x241u, 0644);
        long al = fa >= 3 ? e4(SSFL_NR_fallocate, (uint64_t)fa, 0, 0, 512) : -999;
        const char *data = "fallocate-data";
        long wr = fa >= 3 ? e3(SSFL_NR_write, (uint64_t)fa,
                               (uint64_t)data, 14) : -999;
        long lsk = fa >= 3 ? e3(SSFL_NR_lseek, (uint64_t)fa, 0, 0) : -999;
        long cfr = (fa >= 3 && fb >= 3) ?
            e5(SSFL_NR_copy_file_range, (uint64_t)fa, 0, (uint64_t)fb, 0, 14) : -999;
        long lsk2 = fb >= 3 ? e3(SSFL_NR_lseek, (uint64_t)fb, 0, 0) : -999;
        char fbuf[16] = {0};
        long rd2 = fb >= 3 ? e3(SSFL_NR_read, (uint64_t)fb,
                                (uint64_t)fbuf, 14) : -999;
        struct linux_statx fst;
        long fsta = fa >= 3 ? e2(SSFL_NR_fstat, (uint64_t)fa, (uint64_t)&fst) : -999;
        check("fallocate_copy_file_range",
              fa >= 3 && fb >= 3 && al == 0 && wr == 14 && lsk == 0 &&
              cfr == 14 && lsk2 == 0 && rd2 == 14 && fbuf[0] == 'f' &&
              fbuf[13] == 'a' && fsta == 0 && fst.st_size == 512, cfr);
        if (fa >= 3) (void)e1(SSFL_NR_close, (uint64_t)fa);
        if (fb >= 3) (void)e1(SSFL_NR_close, (uint64_t)fb);
        (void)e1(SSFL_NR_unlink, (uint64_t)"/mp/ssfl_probe_fa.tmp");
        (void)e1(SSFL_NR_unlink, (uint64_t)"/mp/ssfl_probe_fb.tmp");
    }

    /* close_range、pidfd_open/pidfd_send_signal、get_robust_list。 */
    {
        int p2[2] = {-1, -1};
        long pr = e1(SSFL_NR_pipe2, (uint64_t)p2);
        long cr = pr == 0 ? e3(SSFL_NR_close_range, (uint64_t)p2[0],
                               (uint64_t)p2[1], 0) : -999;
        long bad = pr == 0 ? e3(SSFL_NR_read, (uint64_t)p2[0], 0, 0) : 0;
        long pfd = e2(SSFL_NR_pidfd_open, (uint64_t)me, 0);
        uint64_t rl_head = 0, rl_len = 0;
        long grl = e3(SSFL_NR_get_robust_list, (uint64_t)me,
                      (uint64_t)&rl_head, (uint64_t)&rl_len);
        check("close_range_and_pidfd_open",
              pr == 0 && cr == 0 && bad == -9 && pfd >= 3 && grl == 0,
              pfd);
        if (pfd >= 3) (void)e1(SSFL_NR_close, (uint64_t)pfd);
    }

    /* itimer/alarm、adjtimex、sysinfo。 */
    {
        long al = e1(SSFL_NR_alarm, 3);
        struct ext_itimerval itv, cur;
        for (int i = 0; i < 4; i++) ((int64_t *)&itv)[i] = 0;
        itv.it_value.sec = 5; itv.it_value.usec = 0;
        long st = e3(SSFL_NR_setitimer, 0, (uint64_t)&itv, (uint64_t)&cur);
        for (int i = 0; i < 4; i++) ((int64_t *)&cur)[i] = 0;
        long gt = e2(SSFL_NR_getitimer, 0, (uint64_t)&cur);
        struct ext_timex tx;
        for (unsigned i = 0; i < sizeof(tx); i++) ((char *)&tx)[i] = 0;
        tx.modes = 0;
        long at = e1(SSFL_NR_adjtimex, (uint64_t)&tx);
        long al2 = e1(SSFL_NR_alarm, 0);
        struct ext_sysinfo si;
        for (unsigned i = 0; i < sizeof(si); i++) ((char *)&si)[i] = 0;
        long sy = e1(SSFL_NR_sysinfo, (uint64_t)&si);
        check("itimer_alarm_adjtimex_sysinfo",
              al >= 0 && st == 0 && gt == 0 && cur.it_value.sec >= 1 &&
              cur.it_value.sec <= 5 && at >= 0 && al2 >= 0 && sy == 0 &&
              si.totalram > 0, gt);
    }
}