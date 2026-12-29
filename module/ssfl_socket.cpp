// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 套接字：AF_UNIX 本机流/数据报、socketpair，以及 AF_INET/AF_INET6
 * 的环回 TCP/UDP 端点。外部网络收发不在兼容层内，回环之外的目的地址返回
 * ENETUNREACH，环回连接、监听、队列和整组 socket 选项按 Linux 语义实现。 */
#include "ssfl_internal.h"

namespace {

constexpr int32_t kMaxSocks = 36;
constexpr int32_t kMaxPairs = 20;
constexpr int32_t kMaxRxPkts = 8;
constexpr int32_t kRingCap = 2048;
constexpr int32_t kPktMax = 512;
constexpr int32_t kMaxAddrs = 128;
constexpr int32_t kMaxPending = 10;
/* 单条 SCM_RIGHTS 消息最多携带的附属 fd 数；待接收附属消息队列长度。 */
constexpr int32_t kMaxAncPerMsg = 8;
constexpr int32_t kMaxAncMsgs = 8;
constexpr uint32_t kSolSocket = 1u;
constexpr uint32_t kScmRights = 1u;
/* SOL_SOCKET 选项编号（Linux x86_64）。 */
constexpr uint32_t kSoReuseAddr = 2u;
constexpr uint32_t kSoType = 3u;
constexpr uint32_t kSoError = 4u;
constexpr uint32_t kSoBroadcast = 6u;
constexpr uint32_t kSoRcvbuf = 7u;
constexpr uint32_t kSoSndbuf = 8u;
constexpr uint32_t kSoKeepalive = 9u;
constexpr uint32_t kSoLinger = 13u;
constexpr uint32_t kSoReusePort = 15u;
constexpr uint32_t kSoPeerCred = 17u;
constexpr uint32_t kSoAcceptConn = 30u;
constexpr uint32_t kSoProtocol = 38u;
constexpr uint32_t kSoDomain = 39u;
/* IPPROTO_TCP 选项。 */
constexpr uint32_t kTcpNoDelay = 1u;
constexpr uint32_t kIpProtoTcp = 6u;
/* Linux x86_64 cmsghdr：cmsg_len(size_t=8) + cmsg_level(int) + cmsg_type(int)，
 * 数据从偏移 16 开始；传一个 int fd 的 CMSG_LEN=20、CMSG_SPACE=24。 */
constexpr uint32_t kCmsgHdrLen = 16u;
constexpr uint32_t kCmsgBufMax = 256u;
constexpr uint32_t kSoRcvTimeo = 20u;
constexpr uint32_t kSoSndTimeo = 21u;

static uint32_t cmsg_align(uint32_t len) { return (len + 7u) & ~7u; }
static uint32_t cmsg_len(uint32_t fd_n) { return kCmsgHdrLen + 4u * fd_n; }
static uint32_t cmsg_space(uint32_t fd_n) { return cmsg_align(cmsg_len(fd_n)); }

constexpr uint16_t kAfUnix = 1;
constexpr uint16_t kAfInet = 2;
constexpr uint16_t kAfInet6 = 10;
constexpr int32_t kSockStream = 1;
constexpr int32_t kSockDgram = 2;
constexpr int32_t kSockRaw = 3;
constexpr int32_t kSockNonblock = 04000;
constexpr int32_t kSockCloexec = 02000000;
constexpr uint32_t kShutRd = 1u;
constexpr uint32_t kShutWr = 2u;
constexpr uint32_t kMsgPeek = 2u;
constexpr uint32_t kMsgDontwait = 0x40u;
constexpr uint32_t kMsgTrunc = 0x20u;

struct ssfl_sock_ring {
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    uint8_t data[kRingCap];
};

struct ssfl_sock_pair {
    int32_t used;
    int32_t refs;
    uint32_t shut[2]; /* bit0 读端关闭，bit1 写端关闭，按端点方向记录 */
    ssfl_sock_ring dir[2]; /* dir[s] 保存 side s 发往对端的数据 */
};

struct ssfl_sock_pkt {
    uint32_t len;
    uint32_t addr_len;
    uint8_t addr[kMaxAddrs];
    uint8_t data[kPktMax];
};

/* SCM_RIGHTS 待接收附属对象：一条消息为一批 fds。队列中的每条记录持有目标
 * 对象的一份额外引用，接收时把引用转移给调用者新建的 fd；socket 销毁时整体
 * 释放，不泄漏、不双重释放。 */
struct ssfl_sock_anc_batch {
    int32_t count;
    ssfl_fd_meta meta[kMaxAncPerMsg];
};

struct ssfl_sock_obj {
    int32_t used;
    int32_t refs;
    uint16_t domain;
    uint16_t type;
    uint16_t protocol;
    uint32_t flags; /* 套接字行为标志 */
    int32_t pair_id;
    int32_t side;
    int32_t listening;
    int32_t backlog;
    int32_t pending[kMaxPending];
    int32_t pending_head;
    int32_t pending_count;
    uint32_t shut;
    uint32_t local_len;
    uint32_t peer_len;
    uint8_t local[kMaxAddrs];
    uint8_t peer[kMaxAddrs];
    uint32_t sock_opts; /* SO_REUSEADDR/REUSEPORT 等位掩码 */
    int32_t rcv_to_ms;  /* SO_RCVTIMEO，0 表示阻塞到数据就绪 */
    int32_t snd_to_ms;  /* SO_SNDTIMEO，0 表示阻塞到可写空间 */
    uint32_t rcvbuf;    /* SO_RCVBUF 请求值 */
    uint32_t sndbuf;    /* SO_SNDBUF 请求值 */
    uint32_t keepalive; /* SO_KEEPALIVE */
    uint32_t broadcast;  /* SO_BROADCAST */
    uint32_t nodelay;    /* TCP_NODELAY */
    int32_t linger_onoff;/* SO_LINGER.l_onoff */
    int32_t linger_linger;/* SO_LINGER.l_linger */
    int32_t so_error;   /* SO_ERROR 待读错误，读取后清除 */
    uint32_t rx_head;
    uint32_t rx_count;
    ssfl_sock_pkt pkts[kMaxRxPkts];
    ssfl_sock_anc_batch anc[kMaxAncMsgs];
    int32_t anc_head;
    int32_t anc_count;
};

ssfl_sock_pair g_pairs[kMaxPairs];
ssfl_sock_obj g_socks[kMaxSocks];
uint16_t g_ephemeral_port = 40000;

uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

struct addr_view {
    uint16_t family;
    uint16_t port;
    uint8_t ip4[4];
    uint8_t ip6[16];
    const char *unix_path;
    uint32_t unix_len;
};

bool addr_parse(const uint8_t *raw, uint32_t len, addr_view *out)
{
    ssfl_memset(out, 0, sizeof(*out));
    if (!raw || len < 2u) return false;
    out->family = rd16(raw);
    if (out->family == kAfInet) {
        if (len < 16u) return false;
        out->port = (uint16_t)((uint16_t)raw[2] << 8 | raw[3]);
        ssfl_memcpy(out->ip4, raw + 4, 4u);
        return true;
    }
    if (out->family == kAfInet6) {
        if (len < 28u) return false;
        out->port = (uint16_t)((uint16_t)raw[2] << 8 | raw[3]);
        ssfl_memcpy(out->ip6, raw + 8, 16u);
        return true;
    }
    if (out->family == kAfUnix) {
        if (len < 2u) return false;
        out->unix_path = (const char *)(raw + 2);
        out->unix_len = len - 2u;
        if (out->unix_len > 108u) out->unix_len = 108u;
        return true;
    }
    return false;
}

bool ipv4_loopback(const uint8_t *ip)
{
    return ip[0] == 127u;
}
bool ipv4_any(const uint8_t *ip)
{
    return ip[0] == 0u && ip[1] == 0u && ip[2] == 0u && ip[3] == 0u;
}
bool ipv6_loopback(const uint8_t *ip)
{
    for (int i = 0; i < 15; i++) if (ip[i] != 0) return false;
    return ip[15] == 1u;
}
bool ipv6_any(const uint8_t *ip)
{
    for (int i = 0; i < 16; i++) if (ip[i] != 0) return false;
    return true;
}

void addr_build_any(uint8_t *raw, uint32_t *len, uint16_t domain, uint16_t port)
{
    ssfl_memset(raw, 0, kMaxAddrs);
    if (domain == kAfInet) {
        wr16(raw, kAfInet);
        raw[2] = (uint8_t)(port >> 8); raw[3] = (uint8_t)port;
        raw[4] = 127u; raw[7] = 1u;
        *len = 16u;
    } else if (domain == kAfInet6) {
        wr16(raw, kAfInet6);
        raw[2] = (uint8_t)(port >> 8); raw[3] = (uint8_t)port;
        raw[23] = 1u;
        *len = 28u;
    } else {
        wr16(raw, kAfUnix);
        *len = 2u;
    }
}

bool addr_equal(const uint8_t *a, uint32_t alen, const uint8_t *b, uint32_t blen)
{
    if (alen < 2u || blen < 2u) return false;
    uint16_t fa = rd16(a), fb = rd16(b);
    if (fa != fb) return false;
    if (fa == kAfInet) {
        if (alen < 8u || blen < 8u) return false;
        if (a[2] != b[2] || a[3] != b[3]) return false;
        bool aa = ipv4_any(a + 4), ba = ipv4_any(b + 4);
        if (aa || ba) return true;
        return ssfl_memcmp(a + 4, b + 4, 4) == 0;
    }
    if (fa == kAfInet6) {
        if (alen < 24u || blen < 24u) return false;
        if (a[2] != b[2] || a[3] != b[3]) return false;
        bool aa = ipv6_any(a + 8), ba = ipv6_any(b + 8);
        if (aa || ba) return true;
        return ssfl_memcmp(a + 8, b + 8, 16) == 0;
    }
    if (fa == kAfUnix) {
        uint32_t la = alen - 2u, lb = blen - 2u;
        if (la > 108u) la = 108u;
        if (lb > 108u) lb = 108u;
        if (la != lb) return false;
        for (uint32_t i = 0; i < la; i++) if (a[2 + i] != b[2 + i]) return false;
        return true;
    }
    return false;
}

uint16_t addr_port(const uint8_t *raw, uint32_t len)
{
    addr_view v;
    if (!addr_parse(raw, len, &v)) return 0;
    return v.port;
}

bool addr_is_loopback(const addr_view *v)
{
    if (v->family == kAfInet) return ipv4_loopback(v->ip4) || ipv4_any(v->ip4);
    if (v->family == kAfInet6) return ipv6_loopback(v->ip6) || ipv6_any(v->ip6);
    return true;
}

uint32_t ring_free(const ssfl_sock_ring *r) { return (uint32_t)kRingCap - r->count; }

void ring_write(ssfl_sock_ring *r, const uint8_t *data, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        r->data[r->tail] = data[i];
        r->tail = (r->tail + 1u) % (uint32_t)kRingCap;
    }
    r->count += n;
}
void ring_read(ssfl_sock_ring *r, uint8_t *data, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        data[i] = r->data[r->head];
        r->head = (r->head + 1u) % (uint32_t)kRingCap;
    }
    r->count -= n;
}
void ring_peek_copy(const ssfl_sock_ring *r, uint8_t *data, uint32_t n)
{
    uint32_t h = r->head;
    for (uint32_t i = 0; i < n; i++) {
        data[i] = r->data[h];
        h = (h + 1u) % (uint32_t)kRingCap;
    }
}

int32_t sock_alloc_obj_locked(uint16_t domain, uint16_t type, uint16_t protocol)
{
    for (int32_t i = 0; i < kMaxSocks; i++) {
        if (!g_socks[i].used) {
            ssfl_memset(&g_socks[i], 0, sizeof(g_socks[i]));
            g_socks[i].used = 1;
            g_socks[i].refs = 1;
            g_socks[i].domain = domain;
            g_socks[i].type = type;
            g_socks[i].protocol = protocol;
            g_socks[i].pair_id = -1;
            g_socks[i].rcvbuf = 65536u;
            g_socks[i].sndbuf = 65536u;
            return i;
        }
    }
    return -1;
}

int32_t pair_alloc_locked()
{
    for (int32_t i = 0; i < kMaxPairs; i++) {
        if (!g_pairs[i].used) {
            ssfl_memset(&g_pairs[i], 0, sizeof(g_pairs[i]));
            g_pairs[i].used = 1;
            return i;
        }
    }
    return -1;
}

int32_t install_sock_fd(uint16_t domain, uint16_t type, uint16_t protocol,
                        int32_t obj_id, uint32_t open_flags)
{
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_SOCKET;
    m.obj_id = obj_id;
    m.flags = (open_flags & kLinuxO_NONBLOCK) | kLinuxO_RDWR;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "socket:[?]");
    (void)domain; (void)type; (void)protocol;
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, (uint32_t)(open_flags & kLinuxO_CLOEXEC), &lfd);
    return rc < 0 ? rc : lfd;
}

int32_t sock_find_bound_locked(uint16_t domain, uint16_t type, const uint8_t *addr,
                               uint32_t len, bool listening)
{
    for (int32_t i = 0; i < kMaxSocks; i++) {
        ssfl_sock_obj *s = &g_socks[i];
        if (!s->used || s->domain != domain || s->type != type) continue;
        if (listening && !s->listening) continue;
        if (listening && !s->listening) continue;
        if (s->local_len == 0) continue;
        if (addr_equal(s->local, s->local_len, addr, len)) return i;
    }
    return -1;
}

bool port_in_use_locked(uint16_t domain, uint16_t type, uint16_t port)
{
    if (port == 0) return false;
    for (int32_t i = 0; i < kMaxSocks; i++) {
        ssfl_sock_obj *s = &g_socks[i];
        if (!s->used || s->domain != domain || s->type != type ||
            s->local_len < 4u) continue;
        if (addr_port(s->local, s->local_len) == port) return true;
    }
    return false;
}

uint16_t alloc_ephemeral_port_locked(uint16_t domain, uint16_t type)
{
    for (int i = 0; i < 1000; i++) {
        uint16_t p = g_ephemeral_port++;
        if (g_ephemeral_port < 40000u) g_ephemeral_port = 40000u;
        if (!port_in_use_locked(domain, type, p)) return p;
    }
    return 0;
}

/* 可经 SCM_RIGHTS 传递的对象类型：与 dup/close 的引用管理集合一致。 */
static bool sock_kind_passable(uint8_t kind)
{
    return kind == SSFL_VK_MEMFD || kind == SSFL_VK_EVENTFD ||
           kind == SSFL_VK_TIMERFD || kind == SSFL_VK_EPOLL ||
           kind == SSFL_VK_SIGNALFD || kind == SSFL_VK_INOTIFY ||
           kind == SSFL_VK_MQ || kind == SSFL_VK_SOCKET;
}

/* 回收已安装但尚未交付给调用者的附属 fd，避免错误路径泄漏描述符。 */
static void close_installed_fds(int32_t *fds, int32_t n)
{
    for (int32_t j = 0; j < n; j++)
        if (fds[j] >= 0) (void)ssfl_close_common((uint64_t)fds[j]);
}

/* 存在未阻塞的待决信号时返回 true：阻塞等待循环据此退出并回 EINTR。 */
static bool sock_pending_interrupt(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return false;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    bool intr = p && (p->sig_pending & ~p->sig_blocked & ~kSigUnblockable) != 0;
    ssfl_unlock(fl);
    return intr;
}

/* 记录待读 SO_ERROR；只保留首个未读错误。调用方已持锁。 */
static void sock_record_error_locked(ssfl_sock_obj *s, int32_t err)
{
    if (s && s->so_error == 0) s->so_error = err;
}

int32_t sock_find_peer_locked(int32_t id)
{
    ssfl_sock_obj *s = &g_socks[id];
    if (s->pair_id < 0) return -1;
    for (int32_t j = 0; j < kMaxSocks; j++) {
        if (j == id) continue;
        ssfl_sock_obj *o = &g_socks[j];
        if (o->used && o->pair_id == s->pair_id && o->side != s->side) return j;
    }
    return -1;
}

void sock_anc_drop_all_locked(ssfl_sock_obj *s)
{
    for (int32_t b = 0; b < kMaxAncMsgs; b++) {
        ssfl_sock_anc_batch *batch = &s->anc[b];
        for (int32_t i = 0; i < batch->count; i++) {
            ssfl_extra_close(batch->meta[i].kind, batch->meta[i].obj_id);
        }
        ssfl_memset(batch, 0, sizeof(*batch));
    }
    s->anc_head = 0;
    s->anc_count = 0;
}

/* 把一批附属 fd 引用挂到对端队列。调用方已在锁内。 */
bool sock_anc_push_locked(ssfl_sock_obj *peer,
                          const ssfl_fd_meta *metas, int32_t count)
{
    if (count <= 0 || count > kMaxAncPerMsg) return false;
    if (peer->anc_count >= kMaxAncMsgs) return false;
    int32_t slot = (peer->anc_head + peer->anc_count) % kMaxAncMsgs;
    ssfl_sock_anc_batch *batch = &peer->anc[slot];
    batch->count = count;
    for (int32_t i = 0; i < count; i++) {
        batch->meta[i] = metas[i];
        ssfl_extra_ref(metas[i].kind, metas[i].obj_id, 1);
    }
    peer->anc_count++;
    return true;
}

/* 弹出一条附属消息。调用方已在锁内；引用所有权转移给调用者。 */
bool sock_anc_pop_locked(ssfl_sock_obj *s, ssfl_sock_anc_batch *out)
{
    if (s->anc_count <= 0) return false;
    ssfl_sock_anc_batch *batch = &s->anc[s->anc_head];
    *out = *batch;
    ssfl_memset(batch, 0, sizeof(*batch));
    s->anc_head = (s->anc_head + 1) % kMaxAncMsgs;
    s->anc_count--;
    return true;
}

void sock_obj_unref_locked(int32_t id)
{
    if (id < 0 || id >= kMaxSocks) return;
    ssfl_sock_obj *s = &g_socks[id];
    if (!s->used) return;
    if (--s->refs > 0) return;
    if (s->pair_id >= 0 && s->pair_id < kMaxPairs) {
        ssfl_sock_pair *p = &g_pairs[s->pair_id];
        if (p->used && p->refs > 0) {
            p->refs--;
            if (p->refs == 0) {
                p->used = 0;
                p->refs = 0;
            }
        }
    }
    if (s->listening) {
        for (int32_t i = 0; i < s->pending_count; i++) {
            int32_t o = s->pending[(s->pending_head + i) % kMaxPending];
            if (o >= 0) sock_obj_unref_locked(o);
        }
    }
    sock_anc_drop_all_locked(s);
    s->used = 0;
    s->refs = 0;
}

int32_t sock_meta_obj(const ssfl_fd_meta *m)
{
    if (!m || m->kind != SSFL_VK_SOCKET) return -1;
    if (m->obj_id < 0 || m->obj_id >= kMaxSocks) return -1;
    if (!g_socks[m->obj_id].used) return -1;
    return m->obj_id;
}

uint64_t sock_stat_impl(const ssfl_fd_meta *m, ssfl_stat *st)
{
    if (!m || m->obj_id < 0 || m->obj_id >= kMaxSocks) return 0;
    uint64_t ino = 0x520000ull + (uint64_t)m->obj_id;
    ssfl_fill_stat_full(st, 0140000u | 0777u, 0, ino, 1u, 0u);
    st->st_blksize = 4096;
    return 1;
}

uint64_t sock_recv_stream(int32_t obj_id, uint64_t ubuf, uint64_t len,
                          uint64_t flags, bool nonblock)
{
    ssfl_sock_obj *so = &g_socks[obj_id];
    if (so->pair_id < 0) return (uint64_t)(int64_t)-ENOTCONN;
    if (so->shut & kShutRd) return 0;
    int32_t to_ms = so->rcv_to_ms;
    uint64_t start = ssfl_now_ms();
    uint8_t tmp[kRingCap];
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_sock_obj *s = &g_socks[obj_id];
        ssfl_sock_pair *p = (s->pair_id >= 0 && s->pair_id < kMaxPairs)
                            ? &g_pairs[s->pair_id] : nullptr;
        if (!s->used || !p || !p->used) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-ENOTCONN;
        }
        ssfl_sock_ring *in = &p->dir[s->side ^ 1];
        if (in->count > 0) {
            uint32_t n = in->count;
            if (n > len) n = (uint32_t)len;
            if (n > (uint32_t)kRingCap) n = kRingCap;
            if (flags & kMsgPeek) ring_peek_copy(in, tmp, n);
            else ring_read(in, tmp, n);
            ssfl_unlock(fl);
            if (!ssfl_copy_to_user(ubuf, tmp, n)) return (uint64_t)(int64_t)-EFAULT;
            return n;
        }
        bool peer_gone = p->refs <= 1 || (p->shut[s->side ^ 1] & kShutWr) != 0;
        ssfl_unlock(fl);
        if (peer_gone) return 0;
        if (nonblock || (flags & kMsgDontwait)) return (uint64_t)(int64_t)-EAGAIN;
        if (to_ms > 0 && ssfl_now_ms() - start >= (uint64_t)to_ms)
            return (uint64_t)(int64_t)-EAGAIN;
        if (sock_pending_interrupt()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
}

uint64_t sock_send_stream(int32_t obj_id, const uint8_t *data, uint64_t len,
                          bool nonblock)
{
    int32_t to_ms = g_socks[obj_id].snd_to_ms;
    uint64_t start = ssfl_now_ms();
    uint64_t done = 0;
    while (done < len) {
        uint64_t fl = ssfl_lock();
        ssfl_sock_obj *s = &g_socks[obj_id];
        ssfl_sock_pair *p = (s->pair_id >= 0 && s->pair_id < kMaxPairs)
                            ? &g_pairs[s->pair_id] : nullptr;
        if (!s->used || !p || !p->used) {
            ssfl_unlock(fl);
            return done > 0 ? done : (uint64_t)(int64_t)-ENOTCONN;
        }
        if ((s->shut & kShutWr) || (p->shut[s->side ^ 1] & kShutRd) || p->refs <= 1) {
            sock_record_error_locked(s, EPIPE);
            ssfl_unlock(fl);
            return done > 0 ? done : (uint64_t)(int64_t)-EPIPE;
        }
        ssfl_sock_ring *out = &p->dir[s->side];
        uint32_t space = ring_free(out);
        if (space > 0) {
            uint32_t n = (uint64_t)space < (len - done) ? space : (uint32_t)(len - done);
            ring_write(out, data + done, n);
            done += n;
            ssfl_unlock(fl);
            if (done >= len) break;
            continue;
        }
        ssfl_unlock(fl);
        if (nonblock) return done > 0 ? done : (uint64_t)(int64_t)-EAGAIN;
        if (to_ms > 0 && ssfl_now_ms() - start >= (uint64_t)to_ms)
            return done > 0 ? done : (uint64_t)(int64_t)-EAGAIN;
        if (sock_pending_interrupt()) return done > 0 ? done : (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
    return done;
}

uint64_t sock_send_pkt(int32_t obj_id, const uint8_t *data, uint64_t len,
                       const uint8_t *addr, uint32_t addr_len)
{
    if (!addr || addr_len < 2u) return (uint64_t)(int64_t)-EDESTADDRREQ;
    addr_view dv;
    if (!addr_parse(addr, addr_len, &dv)) return (uint64_t)(int64_t)-EINVAL;
    ssfl_sock_obj *self = &g_socks[obj_id];
    if (dv.family != self->domain) return (uint64_t)(int64_t)-EAFNOSUPPORT;
    if (self->domain == kAfInet || self->domain == kAfInet6) {
        if (!addr_is_loopback(&dv)) return (uint64_t)(int64_t)-ENETUNREACH;
    }
    if (self->local_len == 0) {
        /* 自动绑定临时端口。 */
        uint64_t fl = ssfl_lock();
        if (self->local_len == 0) {
            uint16_t p = alloc_ephemeral_port_locked(self->domain, self->type);
            addr_build_any(self->local, &self->local_len, self->domain, p);
            if (self->domain == kAfInet) {
                self->local[4] = 127u; self->local[7] = 1u;
            } else if (self->domain == kAfInet6) {
                self->local[23] = 1u;
            }
        }
        ssfl_unlock(fl);
    }
    if (len > (uint64_t)kPktMax) return (uint64_t)(int64_t)-EMSGSIZE;
    uint64_t fl = ssfl_lock();
    int32_t dst = -1;
    for (int32_t i = 0; i < kMaxSocks; i++) {
        ssfl_sock_obj *s = &g_socks[i];
        if (!s->used || i == obj_id || s->domain != self->domain) continue;
        if (s->type != kSockDgram || s->local_len == 0) continue;
        if (addr_equal(s->local, s->local_len, addr, addr_len)) { dst = i; break; }
    }
    if (dst >= 0) {
        ssfl_sock_obj *d = &g_socks[dst];
        if (d->rx_count < kMaxRxPkts) {
            ssfl_sock_pkt *pkt = &d->pkts[(d->rx_head + d->rx_count) % kMaxRxPkts];
            pkt->len = (uint32_t)len;
            pkt->addr_len = self->local_len > kMaxAddrs ? kMaxAddrs : self->local_len;
            ssfl_memcpy(pkt->addr, self->local, pkt->addr_len);
            if (len) ssfl_memcpy(pkt->data, data, len);
            d->rx_count++;
        }
        ssfl_unlock(fl);
        return len;
    }
    ssfl_unlock(fl);
    /* UDP 语义：无人接收的环回数据报丢弃并报告成功。 */
    return len;
}

uint64_t sock_recv_pkt(int32_t obj_id, uint64_t ubuf, uint64_t len,
                       uint64_t flags, uint64_t uaddr, uint64_t ualen,
                       bool nonblock)
{
    uint8_t tmp[kPktMax];
    uint8_t src[kMaxAddrs];
    uint32_t src_len = 0;
    uint32_t pkt_len = 0;
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_sock_obj *s = &g_socks[obj_id];
        if (!s->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
        if (s->rx_count > 0) {
            ssfl_sock_pkt *pkt = &s->pkts[s->rx_head];
            pkt_len = pkt->len;
            src_len = pkt->addr_len;
            ssfl_memcpy(src, pkt->addr, src_len);
            uint32_t copy = pkt_len;
            if (copy > kPktMax) copy = kPktMax;
            ssfl_memcpy(tmp, pkt->data, copy);
            if (!(flags & kMsgPeek)) {
                s->rx_head = (s->rx_head + 1u) % kMaxRxPkts;
                s->rx_count--;
            }
            ssfl_unlock(fl);
            break;
        }
        ssfl_unlock(fl);
        if (nonblock || (flags & kMsgDontwait)) return (uint64_t)(int64_t)-EAGAIN;
        if (sock_pending_interrupt()) return (uint64_t)(int64_t)-EINTR;
        Schedule::Yield();
    }
    uint64_t copy = pkt_len < len ? pkt_len : len;
    if (copy > (uint64_t)kPktMax) copy = kPktMax;
    if (copy && !ssfl_copy_to_user(ubuf, tmp, copy)) return (uint64_t)(int64_t)-EFAULT;
    if (uaddr && ualen >= 4u) {
        uint32_t alen = 0;
        if (ssfl_copy_from_user(&alen, ualen, 4u) && alen > 0) {
            uint32_t put = alen < src_len ? alen : src_len;
            if (put && !ssfl_copy_to_user(uaddr, src, put))
                return (uint64_t)(int64_t)-EFAULT;
            alen = src_len;
            (void)ssfl_copy_to_user(ualen, &alen, 4u);
        }
    }
    if ((flags & kMsgTrunc) && pkt_len > len) return pkt_len;
    return copy;
}

} // namespace

uint64_t ssfl_socket_common(uint64_t domain_raw, uint64_t type_raw, uint64_t proto_raw)
{
    uint16_t domain = (uint16_t)domain_raw;
    uint32_t full_type = (uint32_t)type_raw;
    int32_t type = (int32_t)(full_type & 0xfu);
    uint32_t extra = full_type & ~0xfu;
    uint16_t proto = (uint16_t)proto_raw;
    if (extra & ~(uint32_t)(kSockNonblock | kSockCloexec))
        return (uint64_t)(int64_t)-EINVAL;
    if (domain != kAfUnix && domain != kAfInet && domain != kAfInet6)
        return (uint64_t)(int64_t)-EAFNOSUPPORT;
    if (type != kSockStream && type != kSockDgram)
        return (uint64_t)(int64_t)-ESOCKTNOSUPPORT;
    if (domain == kAfUnix && proto != 0) return (uint64_t)(int64_t)-EPROTONOSUPPORT;
    if (domain != kAfUnix) {
        if (proto == 0) proto = type == kSockStream ? 6u : 17u;
        if (type == kSockStream && proto != 6u) return (uint64_t)(int64_t)-EPROTONOSUPPORT;
        if (type == kSockDgram && proto != 17u) return (uint64_t)(int64_t)-EPROTONOSUPPORT;
    }
    uint64_t fl = ssfl_lock();
    int32_t id = sock_alloc_obj_locked(domain, (uint16_t)type, proto);
    ssfl_unlock(fl);
    if (id < 0) return (uint64_t)(int64_t)-EMFILE;
    uint32_t open_flags = extra & (kLinuxO_NONBLOCK | kLinuxO_CLOEXEC);
    int32_t lfd = install_sock_fd(domain, (uint16_t)type, proto, id, open_flags);
    if (lfd < 0) {
        fl = ssfl_lock();
        sock_obj_unref_locked(id);
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)lfd;
    }
    return (uint64_t)lfd;
}

uint64_t ssfl_bind_common(uint64_t fd, uint64_t uaddr, uint64_t alen)
{
    if (alen < 2u || alen > kMaxAddrs) return (uint64_t)(int64_t)-EINVAL;
    if (!uaddr) return (uint64_t)(int64_t)-EFAULT;
    uint8_t raw[kMaxAddrs];
    if (!ssfl_copy_from_user(raw, uaddr, alen)) return (uint64_t)(int64_t)-EFAULT;
    addr_view av;
    if (!addr_parse(raw, (uint32_t)alen, &av)) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    ssfl_sock_obj *s = &g_socks[id];
    if (s->local_len != 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    if (av.family != s->domain) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EAFNOSUPPORT; }
    if (s->domain != kAfUnix && !addr_is_loopback(&av)) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EADDRNOTAVAIL;
    }
    if (av.port == 0 && s->domain != kAfUnix) {
        av.port = alloc_ephemeral_port_locked(s->domain, s->type);
        raw[2] = (uint8_t)(av.port >> 8);
        raw[3] = (uint8_t)av.port;
    }
    if (s->domain != kAfUnix) {
        for (int32_t i = 0; i < kMaxSocks; i++) {
            if (i == id || !g_socks[i].used || g_socks[i].domain != s->domain ||
                g_socks[i].type != s->type || g_socks[i].local_len == 0) continue;
            if (addr_port(g_socks[i].local, g_socks[i].local_len) == av.port &&
                !(g_socks[i].sock_opts & 1u)) {
                ssfl_unlock(fl);
                return (uint64_t)(int64_t)-EADDRINUSE;
            }
        }
        /* 写回绑定地址时把通配地址转换成环回地址，便于回环路由匹配。 */
        if (s->domain == kAfInet) {
            raw[4] = 127u; raw[5] = 0; raw[6] = 0; raw[7] = 1u;
            av.port = (uint16_t)((uint16_t)raw[2] << 8 | raw[3]);
            uint32_t n = 16u;
            ssfl_memcpy(s->local, raw, n);
            s->local_len = n;
        } else if (s->domain == kAfInet6) {
            for (int i = 8; i < 24; i++) raw[i] = 0;
            raw[23] = 1u;
            uint32_t n = 28u;
            ssfl_memcpy(s->local, raw, n);
            s->local_len = n;
        }
    } else {
        if (av.unix_len == 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
        int32_t busy = sock_find_bound_locked(s->domain, s->type, raw,
                                              (uint32_t)alen, false);
        if (busy >= 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EADDRINUSE; }
        ssfl_memset(s->local, 0, sizeof(s->local));
        ssfl_memcpy(s->local, raw, alen);
        s->local_len = (uint32_t)alen;
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_listen_common(uint64_t fd, uint64_t backlog)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    ssfl_sock_obj *s = &g_socks[id];
    if (s->type != kSockStream) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EOPNOTSUPP; }
    if (s->local_len == 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    if (s->pair_id >= 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    s->listening = 1;
    s->backlog = (int32_t)(backlog > kMaxPending ? kMaxPending : backlog);
    if (s->backlog <= 0) s->backlog = 1;
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_connect_common(uint64_t fd, uint64_t uaddr, uint64_t alen)
{
    if (alen < 2u || alen > kMaxAddrs) return (uint64_t)(int64_t)-EINVAL;
    if (!uaddr) return (uint64_t)(int64_t)-EFAULT;
    uint8_t raw[kMaxAddrs];
    if (!ssfl_copy_from_user(raw, uaddr, alen)) return (uint64_t)(int64_t)-EFAULT;
    addr_view av;
    if (!addr_parse(raw, (uint32_t)alen, &av)) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    ssfl_sock_obj *s = &g_socks[id];
    if (s->domain != av.family) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EAFNOSUPPORT; }
    if (s->pair_id >= 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EISCONN; }
    if (av.family == kAfInet || av.family == kAfInet6) {
        if (!addr_is_loopback(&av)) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-ENETUNREACH;
        }
        if (av.port == 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ECONNREFUSED; }
    }
    if (s->type == kSockDgram) {
        ssfl_memcpy(s->peer, raw, alen);
        s->peer_len = (uint32_t)alen;
        if (s->local_len == 0) {
            uint16_t p = alloc_ephemeral_port_locked(s->domain, s->type);
            addr_build_any(s->local, &s->local_len, s->domain, p);
            if (s->domain == kAfInet) { s->local[4] = 127u; s->local[7] = 1u; }
            else if (s->domain == kAfInet6) s->local[23] = 1u;
        }
        ssfl_unlock(fl);
        return 0;
    }
    int32_t li = sock_find_bound_locked(s->domain, kSockStream, raw, (uint32_t)alen, true);
    if (li < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ECONNREFUSED; }
    ssfl_sock_obj *l = &g_socks[li];
    int32_t pending = l->pending_count;
    int32_t backlog = l->backlog > 0 ? l->backlog : 1;
    if (pending >= backlog) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EAGAIN; }
    int32_t pid = pair_alloc_locked();
    if (pid < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EMFILE; }
    int32_t server_obj = -1;
    int32_t client_obj = -1;
    /* 客户端 side=0，服务端 side=1。 */
    client_obj = sock_alloc_obj_locked(s->domain, kSockStream, s->protocol);
    server_obj = sock_alloc_obj_locked(s->domain, kSockStream, s->protocol);
    if (client_obj < 0 || server_obj < 0) {
        if (client_obj >= 0) sock_obj_unref_locked(client_obj);
        if (server_obj >= 0) sock_obj_unref_locked(server_obj);
        g_pairs[pid].used = 0;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EMFILE;
    }
    g_pairs[pid].refs = 2;
    ssfl_sock_obj *cl = &g_socks[client_obj];
    ssfl_sock_obj *sv = &g_socks[server_obj];
    cl->pair_id = pid;
    cl->side = 0;
    cl->local_len = s->local_len;
    ssfl_memcpy(cl->local, s->local, s->local_len);
    cl->peer_len = l->local_len;
    ssfl_memcpy(cl->peer, l->local, l->local_len);
    sv->pair_id = pid;
    sv->side = 1;
    sv->local_len = l->local_len;
    ssfl_memcpy(sv->local, l->local, l->local_len);
    sv->peer_len = cl->local_len;
    ssfl_memcpy(sv->peer, cl->local, cl->local_len);
    l->pending[(l->pending_head + l->pending_count) % kMaxPending] = server_obj;
    l->pending_count++;
    /* 把 fd 指向的 socket 对象换成客户端端点：释放原始未连接对象引用，
     * 在原描述符表项上直接接管端点对象，fd 编号保持不变。 */
    int32_t me = ssfl_cur_pid();
    ssfl_proc_state *ps = ssfl_proc_find_locked(me, false);
    ssfl_fd_entry *fe = ps ? ssfl_fd_locked(ps, (int32_t)fd) : nullptr;
    if (fe) fe->obj_id = client_obj;
    sock_obj_unref_locked(id);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_accept_common(uint64_t fd, uint64_t uaddr, uint64_t ualen,
                            uint64_t flags, bool is4)
{
    if (flags & ~(uint64_t)(kLinuxO_NONBLOCK | kLinuxO_CLOEXEC))
        return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    ssfl_sock_obj *s = &g_socks[id];
    if (!s->listening) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
    if (s->pending_count == 0) {
        bool nonblock = (m.flags & kLinuxO_NONBLOCK) != 0;
        ssfl_unlock(fl);
        if (nonblock) return (uint64_t)(int64_t)-EAGAIN;
        for (;;) {
            Schedule::Yield();
            fl = ssfl_lock();
            s = &g_socks[id];
            if (s->pending_count > 0) break;
            bool nb = (m.flags & kLinuxO_NONBLOCK) != 0;
            ssfl_unlock(fl);
            if (nb) return (uint64_t)(int64_t)-EAGAIN;
        }
    }
    int32_t obj = s->pending[s->pending_head];
    s->pending_head = (s->pending_head + 1) % kMaxPending;
    s->pending_count--;
    if (obj < 0 || !g_socks[obj].used) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ECONNABORTED;
    }
    uint8_t peer[kMaxAddrs];
    uint32_t peer_len = g_socks[obj].peer_len;
    ssfl_memcpy(peer, g_socks[obj].peer, peer_len);
    ssfl_unlock(fl);
    if (uaddr && ualen) {
        uint32_t cap = 0;
        if (ssfl_copy_from_user(&cap, ualen, 4u)) {
            uint32_t put = cap < peer_len ? cap : peer_len;
            if (put && !ssfl_copy_to_user(uaddr, peer, put))
                return (uint64_t)(int64_t)-EFAULT;
            (void)ssfl_copy_to_user(ualen, &peer_len, 4u);
        }
    }
    ssfl_fd_meta nm;
    ssfl_memset(&nm, 0, sizeof(nm));
    nm.kind = SSFL_VK_SOCKET;
    nm.obj_id = obj;
    nm.flags = kLinuxO_RDWR | (is4 ? ((uint32_t)flags & kLinuxO_NONBLOCK) : 0u);
    ssfl_strcpy_cap(nm.vpath, sizeof(nm.vpath), "socket:[?]");
    int32_t lfd = -1;
    rc = ssfl_alloc_fd_meta(&nm, is4 ? ((uint32_t)flags & (kLinuxO_NONBLOCK | kLinuxO_CLOEXEC)) : 0u, &lfd);
    if (rc < 0) {
        fl = ssfl_lock();
        sock_obj_unref_locked(obj);
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)rc;
    }
    return (uint64_t)lfd;
}

uint64_t ssfl_getsockname_common(uint64_t fd, uint64_t uaddr, uint64_t alen)
{
    if (!uaddr || !alen) return (uint64_t)(int64_t)-EFAULT;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    uint8_t raw[kMaxAddrs];
    uint32_t len = g_socks[id].local_len;
    ssfl_memcpy(raw, g_socks[id].local, len);
    uint16_t domain = g_socks[id].domain;
    ssfl_unlock(fl);
    if (len == 0) addr_build_any(raw, &len, domain, 0);
    uint32_t cap = 0;
    if (!ssfl_copy_from_user(&cap, alen, 4u)) return (uint64_t)(int64_t)-EFAULT;
    uint32_t put = cap < len ? cap : len;
    if (put && !ssfl_copy_to_user(uaddr, raw, put)) return (uint64_t)(int64_t)-EFAULT;
    if (!ssfl_copy_to_user(alen, &len, 4u)) return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_getpeername_common(uint64_t fd, uint64_t uaddr, uint64_t alen)
{
    if (!uaddr || !alen) return (uint64_t)(int64_t)-EFAULT;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    uint32_t len = g_socks[id].peer_len;
    uint8_t raw[kMaxAddrs];
    ssfl_memcpy(raw, g_socks[id].peer, len);
    ssfl_unlock(fl);
    if (len == 0) return (uint64_t)(int64_t)-ENOTCONN;
    uint32_t cap = 0;
    if (!ssfl_copy_from_user(&cap, alen, 4u)) return (uint64_t)(int64_t)-EFAULT;
    uint32_t put = cap < len ? cap : len;
    if (put && !ssfl_copy_to_user(uaddr, raw, put)) return (uint64_t)(int64_t)-EFAULT;
    if (!ssfl_copy_to_user(alen, &len, 4u)) return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t sock_send_common_impl(int32_t obj_id, uint64_t ubuf, uint64_t len,
                               uint64_t flags, uint64_t uaddr, uint64_t ualen)
{
    if (len > 65536u) return (uint64_t)(int64_t)-EMSGSIZE;
    ssfl_fd_meta m;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    bool nonblock = false;
    {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        if (p) {
            for (int32_t i = 3; i < kMaxFd; i++) {
                if (p->fds[i].used && p->fds[i].kind == SSFL_VK_SOCKET &&
                    p->fds[i].obj_id == obj_id) {
                    nonblock = (p->fds[i].flags & kLinuxO_NONBLOCK) != 0;
                    break;
                }
            }
        }
        ssfl_unlock(fl);
    }
    if (flags & kMsgDontwait) nonblock = true;
    (void)m;
    ssfl_sock_obj *s = &g_socks[obj_id];
    if (!s->used) return (uint64_t)(int64_t)-EBADF;
    uint8_t kbuf[512];
    if (s->type == kSockDgram) {
        if (len > (uint64_t)kPktMax) return (uint64_t)(int64_t)-EMSGSIZE;
        uint8_t pkt[kPktMax];
        if (len && !ssfl_copy_from_user(pkt, ubuf, len)) return (uint64_t)(int64_t)-EFAULT;
        uint8_t dst_raw[kMaxAddrs];
        uint32_t dst_len = 0;
        if (uaddr) {
            uint32_t cap = (uint32_t)ualen;
            if (cap == 0) return (uint64_t)(int64_t)-EINVAL;
            if (cap > kMaxAddrs) cap = kMaxAddrs;
            if (!ssfl_copy_from_user(dst_raw, uaddr, cap))
                return (uint64_t)(int64_t)-EFAULT;
            dst_len = cap;
        } else {
            uint64_t fl = ssfl_lock();
            dst_len = s->peer_len;
            ssfl_memcpy(dst_raw, s->peer, dst_len);
            ssfl_unlock(fl);
        }
        if (dst_len == 0) return (uint64_t)(int64_t)-EDESTADDRREQ;
        return sock_send_pkt(obj_id, pkt, len, dst_raw, dst_len);
    }
    uint64_t done = 0;
    while (done < len) {
        uint64_t n = len - done;
        if (n > sizeof(kbuf)) n = sizeof(kbuf);
        if (!ssfl_copy_from_user(kbuf, ubuf + done, n))
            return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
        uint64_t r = sock_send_stream(obj_id, kbuf, n, nonblock);
        if ((int64_t)r < 0) return done > 0 ? done : r;
        done += r;
        if (r < n) break;
    }
    return done;
}

uint64_t sock_recv_common_impl(int32_t obj_id, uint64_t ubuf, uint64_t len,
                               uint64_t flags, uint64_t uaddr, uint64_t ualen)
{
    bool nonblock = (flags & kMsgDontwait) != 0;
    int32_t pid = ssfl_cur_pid();
    if (pid >= 0) {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        if (p) {
            for (int32_t i = 3; i < kMaxFd; i++) {
                if (p->fds[i].used && p->fds[i].kind == SSFL_VK_SOCKET &&
                    p->fds[i].obj_id == obj_id) {
                    nonblock = nonblock || (p->fds[i].flags & kLinuxO_NONBLOCK);
                    break;
                }
            }
        }
        ssfl_unlock(fl);
    }
    if (!g_socks[obj_id].used) return (uint64_t)(int64_t)-EBADF;
    if (g_socks[obj_id].type == kSockDgram)
        return sock_recv_pkt(obj_id, ubuf, len, flags, uaddr, ualen, nonblock);
    if (uaddr && ualen) {
        uint32_t z = 0;
        (void)ssfl_copy_to_user(ualen, &z, 4u);
    }
    if (len > (uint64_t)kRingCap * 8u) len = (uint64_t)kRingCap * 8u;
    return sock_recv_stream(obj_id, ubuf, len, flags, nonblock);
}

uint64_t ssfl_sendto_common(uint64_t fd, uint64_t buf, uint64_t len,
                            uint64_t flags, uint64_t addr, uint64_t alen)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    if (m.flags & kLinuxO_RDONLY) return (uint64_t)(int64_t)-EBADF;
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    ssfl_unlock(fl);
    if (id < 0) return (uint64_t)(int64_t)-EBADF;
    return sock_send_common_impl(id, buf, len, flags, addr, alen);
}

uint64_t ssfl_recvfrom_common(uint64_t fd, uint64_t buf, uint64_t len,
                              uint64_t flags, uint64_t addr, uint64_t alen)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    if ((m.flags & kLinuxO_ACCMODE) == kLinuxO_WRONLY)
        return (uint64_t)(int64_t)-EBADF;
    return sock_recv_common_impl(m.obj_id, buf, len, flags, addr, alen);
}

/* 内核缓冲版本：sendmsg/recvmsg 已经在栈上暂存了用户数据，不能把这块内核
 * 地址再交给面向用户指针的拷贝函数。 */
static uint64_t sock_send_kernel_buf(int32_t obj_id, const uint8_t *data,
                                     uint64_t len, uint64_t flags,
                                     const uint8_t *dst, uint32_t dst_len,
                                     bool nonblock)
{
    if (obj_id < 0 || obj_id >= kMaxSocks || !g_socks[obj_id].used)
        return (uint64_t)(int64_t)-EBADF;
    if (g_socks[obj_id].type == kSockDgram) {
        if (len > (uint64_t)kPktMax) return (uint64_t)(int64_t)-EMSGSIZE;
        uint8_t peer[kMaxAddrs];
        uint32_t plen = dst_len;
        if (dst && plen) {
            if (plen > kMaxAddrs) return (uint64_t)(int64_t)-EINVAL;
            ssfl_memcpy(peer, dst, plen);
        } else {
            uint64_t fl = ssfl_lock();
            plen = g_socks[obj_id].peer_len;
            ssfl_memcpy(peer, g_socks[obj_id].peer, plen);
            ssfl_unlock(fl);
        }
        if (plen == 0) return (uint64_t)(int64_t)-EDESTADDRREQ;
        return sock_send_pkt(obj_id, data, len, peer, plen);
    }
    if (nonblock || (flags & kMsgDontwait))
        return sock_send_stream(obj_id, data, len, true);
    return sock_send_stream(obj_id, data, len, false);
}

static uint64_t sock_recv_kernel_buf(int32_t obj_id, uint8_t *out,
                                     uint64_t len, uint64_t flags,
                                     uint8_t *src, uint32_t *src_len,
                                     bool nonblock)
{
    if (obj_id < 0 || obj_id >= kMaxSocks || !g_socks[obj_id].used)
        return (uint64_t)(int64_t)-EBADF;
    if (g_socks[obj_id].type == kSockDgram) {
        for (;;) {
            uint64_t fl = ssfl_lock();
            ssfl_sock_obj *s = &g_socks[obj_id];
            if (!s->used) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
            if (s->rx_count > 0) {
                ssfl_sock_pkt *pkt = &s->pkts[s->rx_head];
                uint32_t plen = pkt->len;
                uint32_t alen = pkt->addr_len;
                uint32_t copy = plen;
                if (copy > (uint32_t)len) copy = (uint32_t)len;
                if (copy > (uint32_t)kPktMax) copy = kPktMax;
                if (len > 0) ssfl_memcpy(out, pkt->data, copy);
                if (src && src_len) {
                    if (alen > kMaxAddrs) alen = kMaxAddrs;
                    ssfl_memcpy(src, pkt->addr, alen);
                    *src_len = alen;
                }
                if (!(flags & kMsgPeek)) {
                    s->rx_head = (s->rx_head + 1u) % kMaxRxPkts;
                    s->rx_count--;
                }
                ssfl_unlock(fl);
                if ((flags & kMsgTrunc) && plen > (uint32_t)len) return plen;
                return copy;
            }
            ssfl_unlock(fl);
            if (nonblock || (flags & kMsgDontwait))
                return (uint64_t)(int64_t)-EAGAIN;
            Schedule::Yield();
        }
    }
    ssfl_sock_obj *so = &g_socks[obj_id];
    if (so->pair_id < 0) return (uint64_t)(int64_t)-ENOTCONN;
    if (so->shut & kShutRd) return 0;
    uint8_t tmp[kRingCap];
    for (;;) {
        uint64_t fl = ssfl_lock();
        ssfl_sock_obj *s = &g_socks[obj_id];
        ssfl_sock_pair *p = (s->pair_id >= 0 && s->pair_id < kMaxPairs)
                            ? &g_pairs[s->pair_id] : nullptr;
        if (!s->used || !p || !p->used) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-ENOTCONN;
        }
        ssfl_sock_ring *in = &p->dir[s->side ^ 1];
        if (in->count > 0) {
            uint32_t n = in->count;
            if (n > len) n = (uint32_t)len;
            if (n > (uint32_t)kRingCap) n = kRingCap;
            if (flags & kMsgPeek) ring_peek_copy(in, tmp, n);
            else ring_read(in, tmp, n);
            ssfl_unlock(fl);
            if (n) ssfl_memcpy(out, tmp, n);
            return n;
        }
        bool peer_gone = p->refs <= 1 || (p->shut[s->side ^ 1] & kShutWr) != 0;
        ssfl_unlock(fl);
        if (peer_gone) return 0;
        if (nonblock || (flags & kMsgDontwait))
            return (uint64_t)(int64_t)-EAGAIN;
        Schedule::Yield();
    }
}

uint64_t ssfl_sendmsg_common(uint64_t fd, uint64_t umsg, uint64_t flags)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint8_t hdr[56];
    if (!ssfl_copy_from_user(hdr, umsg, sizeof(hdr))) return (uint64_t)(int64_t)-EFAULT;
    uint64_t name = 0, iovp = 0, iovlen = 0;
    uint32_t namelen = 0;
    uint64_t control = 0, controllen = 0;
    ssfl_memcpy(&name, hdr + 0, 8u);
    ssfl_memcpy(&namelen, hdr + 8, 4u);
    ssfl_memcpy(&iovp, hdr + 16, 8u);
    ssfl_memcpy(&iovlen, hdr + 24, 8u);
    ssfl_memcpy(&control, hdr + 32, 8u);
    ssfl_memcpy(&controllen, hdr + 40, 8u);
    if (iovlen > 64u) return (uint64_t)(int64_t)-EINVAL;
    uint8_t data[4096];
    uint64_t total = 0;
    for (uint64_t i = 0; i < iovlen; i++) {
        ssfl_iovec iov;
        if (!ssfl_copy_from_user(&iov, iovp + i * 16u, 16u))
            return (uint64_t)(int64_t)-EFAULT;
        if (iov.iov_len == 0) continue;
        if (total + iov.iov_len > sizeof(data)) return (uint64_t)(int64_t)-EMSGSIZE;
        if (!ssfl_copy_from_user(data + total, iov.iov_base, iov.iov_len))
            return (uint64_t)(int64_t)-EFAULT;
        total += iov.iov_len;
    }
    /* 解析 SCM_RIGHTS 附属 fd：遍历 cmsg 链，识别 SOL_SOCKET/SCM_RIGHTS，其余
     * cmsg 按无附属数据处理。先在调用者 fd 表上取到对象快照与类型，逐个校验
     * 可传递；非法/不可传递 fd 直接返回错误，不挂入对端队列。 */
    ssfl_fd_meta pend_meta[kMaxAncPerMsg];
    int32_t pend_count = 0;
    if (control) {
        if (controllen > kCmsgBufMax) return (uint64_t)(int64_t)-EMSGSIZE;
        uint8_t cmsg[kCmsgBufMax];
        if (controllen > 0 && !ssfl_copy_from_user(cmsg, control, (uint32_t)controllen))
            return (uint64_t)(int64_t)-EFAULT;
        uint32_t off = 0;
        while (off + kCmsgHdrLen <= controllen) {
            uint64_t clen = 0;
            uint32_t level = 0, ctype = 0;
            ssfl_memcpy(&clen, cmsg + off, 8u);
            ssfl_memcpy(&level, cmsg + off + 8u, 4u);
            ssfl_memcpy(&ctype, cmsg + off + 12u, 4u);
            if (clen < kCmsgHdrLen || off + clen > controllen)
                return (uint64_t)(int64_t)-EINVAL;
            if (level == kSolSocket && ctype == kScmRights) {
                uint32_t fd_n = (uint32_t)(clen - kCmsgHdrLen) / 4u;
                if (fd_n == 0 || clen < cmsg_len(fd_n))
                    return (uint64_t)(int64_t)-EINVAL;
                if (pend_count + (int32_t)fd_n > kMaxAncPerMsg)
                    return (uint64_t)(int64_t)-EMSGSIZE;
                for (uint32_t j = 0; j < fd_n; j++) {
                    int32_t anc_fd = -1;
                    ssfl_memcpy(&anc_fd, cmsg + off + 16u + 4u * j, 4u);
                    ssfl_fd_meta one;
                    int32_t arc = ssfl_fd_snapshot(anc_fd, &one);
                    if (arc < 0) return (uint64_t)(int64_t)arc;
                    if (!sock_kind_passable(one.kind))
                        return (uint64_t)(int64_t)-EINVAL;
                    pend_meta[pend_count++] = one;
                }
            }
            off += cmsg_align((uint32_t)clen);
        }
    }
    uint8_t dst_raw[kMaxAddrs];
    uint32_t dst_len = 0;
    if (name && namelen) {
        if (namelen > kMaxAddrs) return (uint64_t)(int64_t)-EINVAL;
        if (!ssfl_copy_from_user(dst_raw, name, namelen))
            return (uint64_t)(int64_t)-EFAULT;
        dst_len = namelen;
    }
    bool nonblock = (m.flags & kLinuxO_NONBLOCK) != 0 ||
                    (flags & kMsgDontwait) != 0;
    uint64_t r = sock_send_kernel_buf(m.obj_id, data, total, flags,
                                      dst_len ? dst_raw : nullptr, dst_len, nonblock);
    if ((int64_t)r < 0) return r;
    /* 数据被内核接收后再把附属对象引用挂到对端 socket 的待接收队列。 */
    if (pend_count > 0) {
        uint64_t fl = ssfl_lock();
        int32_t peer = sock_find_peer_locked(m.obj_id);
        if (peer < 0 || !g_socks[peer].used) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-ENOTCONN;
        }
        if (!sock_anc_push_locked(&g_socks[peer], pend_meta, pend_count)) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EMFILE;
        }
        ssfl_unlock(fl);
    }
    return r;
}

uint64_t ssfl_recvmsg_common(uint64_t fd, uint64_t umsg, uint64_t flags)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint8_t hdr[56];
    if (!ssfl_copy_from_user(hdr, umsg, sizeof(hdr))) return (uint64_t)(int64_t)-EFAULT;
    uint64_t name = 0, iovp = 0, iovlen = 0;
    uint32_t cap_namelen = 0;
    uint64_t control = 0, controllen = 0;
    ssfl_memcpy(&name, hdr + 0, 8u);
    ssfl_memcpy(&cap_namelen, hdr + 8, 4u);
    ssfl_memcpy(&iovp, hdr + 16, 8u);
    ssfl_memcpy(&iovlen, hdr + 24, 8u);
    ssfl_memcpy(&control, hdr + 32, 8u);
    ssfl_memcpy(&controllen, hdr + 40, 8u);
    if (iovlen > 64u) return (uint64_t)(int64_t)-EINVAL;
    uint8_t data[4096];
    uint8_t src[kMaxAddrs];
    uint32_t src_len = 0;
    bool nonblock = (m.flags & kLinuxO_NONBLOCK) != 0 ||
                    (flags & kMsgDontwait) != 0;
    uint64_t got = sock_recv_kernel_buf(m.obj_id, data, sizeof(data), flags,
                                        src, &src_len, nonblock);
    if ((int64_t)got < 0) return got;
    /* 弹出本端待接收的附属 fd（若有）。队列记录已持有一份引用，此处把该引用
     * 转移给调用者新建的 fd，不再额外 +1；中途分配失败则回收已建 fd 与剩余引用。 */
    ssfl_sock_anc_batch batch;
    bool have_anc = false;
    int32_t newfds[kMaxAncPerMsg];
    int32_t alloc_count = 0;
    for (int32_t i = 0; i < kMaxAncPerMsg; i++) newfds[i] = -1;
    if (control && controllen > 0) {
        uint64_t fl = ssfl_lock();
        have_anc = sock_anc_pop_locked(&g_socks[m.obj_id], &batch);
        ssfl_unlock(fl);
        if (have_anc) {
            for (int32_t i = 0; i < batch.count; i++) {
                int32_t nfd = -1;
                int32_t arc = ssfl_alloc_fd_meta(&batch.meta[i],
                                                 batch.meta[i].flags, &nfd);
                if (arc < 0) {
                    for (int32_t j = i; j < batch.count; j++) {
                        fl = ssfl_lock();
                        ssfl_extra_close(batch.meta[j].kind, batch.meta[j].obj_id);
                        ssfl_unlock(fl);
                    }
                    for (int32_t j = 0; j < alloc_count; j++)
                        (void)ssfl_close_common((uint64_t)newfds[j]);
                    return (uint64_t)(int64_t)arc;
                }
                newfds[i] = nfd;
                alloc_count++;
            }
        }
    }
    uint32_t out_namelen = 0;
    if (name && cap_namelen && m.kind == SSFL_VK_SOCKET) {
        uint32_t put = cap_namelen < src_len ? cap_namelen : src_len;
        if (put && !ssfl_copy_to_user(name, src, put)) {
            close_installed_fds(newfds, alloc_count);
            return (uint64_t)(int64_t)-EFAULT;
        }
        out_namelen = src_len;
    }
    uint64_t left = got;
    uint64_t off = 0;
    for (uint64_t i = 0; i < iovlen && left > 0; i++) {
        ssfl_iovec iov;
        if (!ssfl_copy_from_user(&iov, iovp + i * 16u, 16u)) {
            close_installed_fds(newfds, alloc_count);
            return (uint64_t)(int64_t)-EFAULT;
        }
        uint64_t n = iov.iov_len < left ? iov.iov_len : left;
        if (n && !ssfl_copy_to_user(iov.iov_base, data + off, n)) {
            close_installed_fds(newfds, alloc_count);
            return (uint64_t)(int64_t)-EFAULT;
        }
        off += n;
        left -= n;
    }
    uint32_t out_controllen = 0;
    uint32_t msg_flags = 0;
    if (have_anc && control) {
        uint32_t need = cmsg_space(4u * (uint32_t)batch.count);
        if (controllen >= need) {
            uint8_t cmsg[kCmsgBufMax];
            ssfl_memset(cmsg, 0, need);
            uint64_t clen = cmsg_len(4u * (uint32_t)batch.count);
            uint32_t level = kSolSocket;
            uint32_t ctype = kScmRights;
            ssfl_memcpy(cmsg + 0, &clen, 8u);
            ssfl_memcpy(cmsg + 8u, &level, 4u);
            ssfl_memcpy(cmsg + 12u, &ctype, 4u);
            for (int32_t i = 0; i < batch.count; i++)
                ssfl_memcpy(cmsg + 16u + 4u * (uint32_t)i, &newfds[i], 4u);
            if (!ssfl_copy_to_user(control, cmsg, need)) {
                close_installed_fds(newfds, alloc_count);
                return (uint64_t)(int64_t)-EFAULT;
            }
            out_controllen = need;
        } else {
            /* 控制缓冲不足：释放已安装的附属 fd（引用随之归还对象），
             * msg_controllen 写 0，置 MSG_CTRUNC，不泄漏描述符与引用。 */
            for (int32_t j = 0; j < alloc_count; j++)
                (void)ssfl_close_common((uint64_t)newfds[j]);
            msg_flags |= kMsgTrunc;
        }
    }
    ssfl_memcpy(hdr + 8, &out_namelen, 4u);
    ssfl_memcpy(hdr + 40, &out_controllen, 4u);
    ssfl_memcpy(hdr + 48, &msg_flags, 4u);
    (void)ssfl_copy_to_user(umsg, hdr, sizeof(hdr));
    return got;
}

uint64_t ssfl_shutdown_common(uint64_t fd, uint64_t how)
{
    if (how > 2u) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    ssfl_sock_obj *s = &g_socks[id];
    if (s->pair_id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOTCONN; }
    if (how == 0 || how == 2) s->shut |= kShutRd;
    if (how == 1 || how == 2) {
        s->shut |= kShutWr;
        if (s->pair_id < kMaxPairs && g_pairs[s->pair_id].used)
            g_pairs[s->pair_id].shut[s->side] |= kShutWr;
    }
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_socketpair_common(uint64_t domain_raw, uint64_t type_raw,
                                uint64_t proto_raw, uint64_t sv)
{
    uint16_t domain = (uint16_t)domain_raw;
    int32_t type = (int32_t)((uint32_t)type_raw & 0xfu);
    uint32_t extra = (uint32_t)type_raw & ~0xfu;
    if (domain != kAfUnix) return (uint64_t)(int64_t)-EAFNOSUPPORT;
    if (type != kSockStream && type != kSockDgram)
        return (uint64_t)(int64_t)-ESOCKTNOSUPPORT;
    if (proto_raw != 0) return (uint64_t)(int64_t)-EPROTONOSUPPORT;
    if (extra & ~(uint32_t)(kSockNonblock | kSockCloexec))
        return (uint64_t)(int64_t)-EINVAL;
    if (!sv) return (uint64_t)(int64_t)-EFAULT;
    uint64_t fl = ssfl_lock();
    int32_t pid = pair_alloc_locked();
    int32_t a = sock_alloc_obj_locked(domain, (uint16_t)type, 0);
    int32_t b = sock_alloc_obj_locked(domain, (uint16_t)type, 0);
    if (pid < 0 || a < 0 || b < 0) {
        if (a >= 0) { g_socks[a].used = 0; g_socks[a].refs = 0; }
        if (b >= 0) { g_socks[b].used = 0; g_socks[b].refs = 0; }
        if (pid >= 0) g_pairs[pid].used = 0;
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EMFILE;
    }
    g_pairs[pid].refs = 2;
    g_socks[a].pair_id = pid;
    g_socks[a].side = 0;
    g_socks[b].pair_id = pid;
    g_socks[b].side = 1;
    ssfl_unlock(fl);
    uint32_t open_flags = extra & (kLinuxO_NONBLOCK | kLinuxO_CLOEXEC);
    int32_t fa = install_sock_fd(domain, (uint16_t)type, 0, a, open_flags);
    int32_t fb = install_sock_fd(domain, (uint16_t)type, 0, b, open_flags);
    if (fa < 0 || fb < 0) {
        if (fa >= 0) (void)ssfl_close_common((uint64_t)fa);
        if (fb >= 0) (void)ssfl_close_common((uint64_t)fb);
        return (uint64_t)(int64_t)(fa < 0 ? fa : fb);
    }
    int32_t pair[2] = {fa, fb};
    if (!ssfl_copy_to_user(sv, pair, sizeof(pair))) {
        (void)ssfl_close_common((uint64_t)fa);
        (void)ssfl_close_common((uint64_t)fb);
        return (uint64_t)(int64_t)-EFAULT;
    }
    return 0;
}

uint64_t ssfl_setsockopt_common(uint64_t fd, uint64_t level, uint64_t opt,
                                uint64_t val, uint64_t len)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    if (len > 128u) return (uint64_t)(int64_t)-EINVAL;
    uint32_t uival = 0;
    if (len >= 4u) {
        if (!val || !ssfl_copy_from_user(&uival, val, 4u))
            return (uint64_t)(int64_t)-EFAULT;
    } else if (len != 0u) {
        return (uint64_t)(int64_t)-EINVAL;
    }
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    ssfl_sock_obj *s = &g_socks[id];
    if (level == kSolSocket) {
        switch ((uint32_t)opt) {
        case kSoReuseAddr:
            if (uival) s->sock_opts |= 1u; else s->sock_opts &= ~1u;
            ssfl_unlock(fl); return 0;
        case kSoReusePort:
            if (uival) s->sock_opts |= 2u; else s->sock_opts &= ~2u;
            ssfl_unlock(fl); return 0;
        case kSoBroadcast:
            s->broadcast = uival ? 1u : 0u;
            ssfl_unlock(fl); return 0;
        case kSoKeepalive:
            s->keepalive = uival ? 1u : 0u;
            ssfl_unlock(fl); return 0;
        case kSoRcvbuf:
            if (len != 4u) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
            s->rcvbuf = uival;
            ssfl_unlock(fl); return 0;
        case kSoSndbuf:
            if (len != 4u) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
            s->sndbuf = uival;
            ssfl_unlock(fl); return 0;
        case kSoLinger: {
            if (len != 8u) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
            int32_t onoff = 0, linger = 0;
            if (!val || !ssfl_copy_from_user(&onoff, val, 4u) ||
                !ssfl_copy_from_user(&linger, val + 4u, 4u)) {
                ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT;
            }
            s->linger_onoff = onoff;
            s->linger_linger = linger;
            ssfl_unlock(fl); return 0;
        }
        case kSoRcvTimeo: case kSoSndTimeo: {
            if (len != 16u) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL; }
            int64_t tv_sec = 0, tv_usec = 0;
            if (!val || !ssfl_copy_from_user(&tv_sec, val, 8u) ||
                !ssfl_copy_from_user(&tv_usec, val + 8u, 8u)) {
                ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT;
            }
            if (tv_sec < 0 || tv_usec < 0 || tv_usec >= 1000000ll) {
                ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL;
            }
            int64_t ms = tv_sec * 1000ll + tv_usec / 1000ll;
            if (ms > 0x7fffffffll) ms = 0x7fffffffll;
            if (opt == kSoRcvTimeo) s->rcv_to_ms = (int32_t)ms;
            else s->snd_to_ms = (int32_t)ms;
            ssfl_unlock(fl); return 0;
        }
        /* 只读选项：SO_TYPE/SO_ERROR/SO_ACCEPTCONN/SO_PROTOCOL/SO_DOMAIN。 */
        case kSoType: case kSoError: case kSoAcceptConn:
        case kSoProtocol: case kSoDomain: case kSoPeerCred:
            ssfl_unlock(fl); return (uint64_t)(int64_t)-EINVAL;
        default:
            ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOPROTOOPT;
        }
    }
    if (level == kIpProtoTcp) {
        if (opt == kTcpNoDelay) {
            s->nodelay = uival ? 1u : 0u;
            ssfl_unlock(fl); return 0;
        }
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENOPROTOOPT;
    }
    /* IP/IPV6 层选项在纯回环兼容栈内不落地：接受调用但不改变状态。 */
    if (level == 0u || level == 41u) { ssfl_unlock(fl); return 0; }
    ssfl_unlock(fl);
    return (uint64_t)(int64_t)-ENOPROTOOPT;
}

uint64_t ssfl_getsockopt_common(uint64_t fd, uint64_t level, uint64_t opt,
                                uint64_t val, uint64_t len_ptr)
{
    if (!len_ptr) return (uint64_t)(int64_t)-EFAULT;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot((int32_t)fd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.kind != SSFL_VK_SOCKET) return (uint64_t)(int64_t)-ENOTSOCK;
    uint32_t cap = 0;
    if (!ssfl_copy_from_user(&cap, len_ptr, 4u)) return (uint64_t)(int64_t)-EFAULT;
    if (cap < 4u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t fl = ssfl_lock();
    int32_t id = sock_meta_obj(&m);
    if (id < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF; }
    ssfl_sock_obj *s = &g_socks[id];
    bool ok = true;
    bool is_tv = false;
    bool is_linger = false;
    int32_t out = 0;
    int32_t to_ms = 0;
    int32_t l_on = 0, l_ling = 0;
    if (level == kSolSocket) {
        switch ((uint32_t)opt) {
        case kSoReuseAddr: out = (s->sock_opts & 1u) ? 1 : 0; break;
        case kSoReusePort: out = (s->sock_opts & 2u) ? 1 : 0; break;
        case kSoType: out = (int32_t)s->type; break;
        case kSoError:
            out = s->so_error;
            s->so_error = 0; /* SO_ERROR 读取后清除 */
            break;
        case kSoBroadcast: out = (int32_t)s->broadcast; break;
        case kSoRcvbuf: out = (int32_t)s->rcvbuf; break;
        case kSoSndbuf: out = (int32_t)s->sndbuf; break;
        case kSoKeepalive: out = (int32_t)s->keepalive; break;
        case kSoLinger:
            is_linger = true;
            l_on = s->linger_onoff;
            l_ling = s->linger_linger;
            break;
        case kSoAcceptConn: out = s->listening ? 1 : 0; break;
        case kSoProtocol: out = (int32_t)s->protocol; break;
        case kSoDomain: out = (int32_t)s->domain; break;
        case kSoRcvTimeo: to_ms = s->rcv_to_ms; is_tv = true; break;
        case kSoSndTimeo: to_ms = s->snd_to_ms; is_tv = true; break;
        case kSoPeerCred: ok = false; break; /* 无凭据对象可回读 */
        default: ok = false; break;
        }
    } else if (level == kIpProtoTcp && opt == kTcpNoDelay) {
        out = (int32_t)s->nodelay;
    } else if (level == 0u || level == 41u) {
        out = 0;
    } else {
        ok = false;
    }
    ssfl_unlock(fl);
    if (!ok) return (uint64_t)(int64_t)-ENOPROTOOPT;
    if (is_tv) {
        if (cap < 16u) return (uint64_t)(int64_t)-EINVAL;
        int64_t tv_sec = to_ms / 1000;
        int64_t tv_usec = (to_ms % 1000) * 1000;
        if (!ssfl_copy_to_user(val, &tv_sec, 8u) ||
            !ssfl_copy_to_user(val + 8u, &tv_usec, 8u))
            return (uint64_t)(int64_t)-EFAULT;
        uint32_t outlen = 16u;
        if (!ssfl_copy_to_user(len_ptr, &outlen, 4u))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    if (is_linger) {
        if (cap < 8u) return (uint64_t)(int64_t)-EINVAL;
        if (!ssfl_copy_to_user(val, &l_on, 4u) ||
            !ssfl_copy_to_user(val + 4u, &l_ling, 4u))
            return (uint64_t)(int64_t)-EFAULT;
        uint32_t outlen = 8u;
        if (!ssfl_copy_to_user(len_ptr, &outlen, 4u))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    uint32_t outlen = 4u;
    if (!ssfl_copy_to_user(val, &out, 4u) ||
        !ssfl_copy_to_user(len_ptr, &outlen, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_sendmmsg_common(uint64_t fd, uint64_t ummsg, uint64_t vlen, uint64_t flags)
{
    if (vlen > 1024u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t done = 0;
    for (uint64_t i = 0; i < vlen; i++) {
        uint64_t base = ummsg + i * 64u;
        uint64_t msgp = base;
        long r = (long)ssfl_sendmsg_common(fd, msgp, flags);
        if (r < 0) {
            if (done == 0) return (uint64_t)r;
            break;
        }
        uint32_t n = (uint32_t)r;
        if (!ssfl_copy_to_user(base + 56u, &n, 4u)) return (uint64_t)(int64_t)-EFAULT;
        done++;
    }
    return done;
}

uint64_t ssfl_recvmmsg_common(uint64_t fd, uint64_t ummsg, uint64_t vlen,
                              uint64_t flags, uint64_t timeout)
{
    (void)timeout;
    if (vlen > 1024u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t done = 0;
    for (uint64_t i = 0; i < vlen; i++) {
        uint64_t base = ummsg + i * 64u;
        long r = (long)ssfl_recvmsg_common(fd, base, flags);
        if (r < 0) {
            if (done == 0) return (uint64_t)r;
            break;
        }
        uint32_t n = (uint32_t)r;
        if (!ssfl_copy_to_user(base + 56u, &n, 4u)) return (uint64_t)(int64_t)-EFAULT;
        done++;
        if (r == 0) continue;
    }
    return done;
}

bool ssfl_sock_read(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                    uint64_t *out)
{
    int32_t id = sock_meta_obj(m);
    if (id < 0) { *out = (uint64_t)(int64_t)-EBADF; return true; }
    if (g_socks[id].type == kSockDgram) {
        *out = sock_recv_pkt(id, ubuf, count, 0, 0, 0,
                             (m->flags & kLinuxO_NONBLOCK) != 0);
    } else {
        *out = sock_recv_stream(id, ubuf, count, 0,
                                (m->flags & kLinuxO_NONBLOCK) != 0);
    }
    return true;
}

bool ssfl_sock_write(const ssfl_fd_meta *m, uint64_t ubuf, uint64_t count,
                     uint64_t *out)
{
    int32_t id = sock_meta_obj(m);
    if (id < 0) { *out = (uint64_t)(int64_t)-EBADF; return true; }
    if (g_socks[id].type == kSockDgram) {
        uint8_t dst[kMaxAddrs];
        uint32_t dl = g_socks[id].peer_len;
        ssfl_memcpy(dst, g_socks[id].peer, dl);
        if (dl == 0) { *out = (uint64_t)(int64_t)-EDESTADDRREQ; return true; }
        uint8_t data[kPktMax];
        if (count > (uint64_t)kPktMax) count = kPktMax;
        if (count && !ssfl_copy_from_user(data, ubuf, count)) {
            *out = (uint64_t)(int64_t)-EFAULT;
            return true;
        }
        *out = sock_send_pkt(id, data, count, dst, dl);
    } else {
        uint8_t data[512];
        uint64_t done = 0;
        bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0;
        while (done < count) {
            uint64_t n = count - done;
            if (n > sizeof(data)) n = sizeof(data);
            if (!ssfl_copy_from_user(data, ubuf + done, n)) {
                *out = done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
                return true;
            }
            uint64_t r = sock_send_stream(id, data, n, nonblock);
            if ((int64_t)r < 0) { *out = done > 0 ? done : r; return true; }
            done += r;
            if (r < n) break;
        }
        *out = done;
    }
    return true;
}

bool ssfl_sock_stat(const ssfl_fd_meta *m, ssfl_stat *st)
{
    return sock_stat_impl(m, st) != 0;
}

void ssfl_sock_close(int32_t id)
{
    sock_obj_unref_locked(id);
}

void ssfl_sock_ref(int32_t id, int32_t delta)
{
    if (id >= 0 && id < kMaxSocks && g_socks[id].used) g_socks[id].refs += delta;
}

uint32_t ssfl_sock_poll(const ssfl_fd_meta *m, uint32_t events)
{
    int32_t id = sock_meta_obj(m);
    if (id < 0) return kPollNval;
    uint64_t fl = ssfl_lock();
    ssfl_sock_obj *s = &g_socks[id];
    uint32_t rev = 0;
    if (!s->used) { ssfl_unlock(fl); return kPollNval; }
    if (s->listening) {
        if (s->pending_count > 0) rev |= kPollIn;
    } else if (s->pair_id >= 0 && s->pair_id < kMaxPairs &&
               g_pairs[s->pair_id].used) {
        ssfl_sock_pair *p = &g_pairs[s->pair_id];
        ssfl_sock_ring *in = &p->dir[s->side ^ 1];
        ssfl_sock_ring *out = &p->dir[s->side];
        if (in->count > 0) rev |= kPollIn;
        if (p->refs <= 1 || (p->shut[s->side ^ 1] & kShutWr)) rev |= kPollHup | kPollIn;
        if (!(s->shut & kShutWr) && p->refs > 1 && ring_free(out) > 0)
            rev |= kPollOut;
    } else if (s->type == kSockDgram) {
        if (s->rx_count > 0) rev |= kPollIn;
        rev |= kPollOut;
    } else {
        rev |= kPollOut;
    }
    ssfl_unlock(fl);
    uint32_t err = rev & (kPollErr | kPollHup | kPollRdhup);
    return err | (rev & events);
}

uint64_t ssfl_sock_ioctl(const ssfl_fd_meta *m, uint64_t req, uint64_t arg, bool *handled)
{
    (void)arg;
    if (req == 0x5421u || req == 0x5450u) { /* FIONBIO / SIOCOUTQ 兼容 */
        *handled = true;
        return 0;
    }
    if (req == 0x8913u) { /* SIOCGIFCONF 类查询直接空表 */
        *handled = true;
        return 0;
    }
    *handled = false;
    (void)m;
    return 0;
}