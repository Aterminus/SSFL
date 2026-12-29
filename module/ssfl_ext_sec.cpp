// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 安全/过滤族扩展单元。
 *
 * 覆盖编号（eco=1 Linux x86_64 ABI）：
 *   317 seccomp                 经典 BPF 过滤器解释器 + 每进程过滤链
 *   444/445/446 landlock        规则集对象、路径规则挂载、restrict_self 快照
 *   459/460/461 LSM             本地 LSM 上下文与最小可用模块列表
 *   321 bpf                     HASH/ARRAY map 对象表与 lookup/update/delete
 *   298 perf_event_open         软件事件对象（真实时间基计数，不伪造硬件计数）
 *   300/301 fanotify            诚实受限（无 fs notify 挂接点；监控走 inotify）
 *   303/304 name/open_by_handle 文件句柄对象表与句柄回打开
 *
 * 边界说明：本单元不新增 fd 类别；map/perf/landlock 规则集描述符挂到本地
 * fd 表（kind=SSFL_VK_NONE, obj_id=本地对象号）。read/ioctl/close 的具体
 * 路由需要 entries/vfs/ipc 增加新 kind 后接线；对象生命周期在进程退出
 * 时由 ssfl_ext_sec_release_pid 回收。
 */
#include "ssfl_internal.h"

/* ==========================================================================
 * 常量（Linux x86_64 ABI 镜像）
 * ========================================================================== */

/* seccomp op */
#define K_SECCOMP_SET_MODE_STRICT   0u
#define K_SECCOMP_SET_MODE_FILTER   1u
#define K_SECCOMP_GET_ACTION_AVAIL  2u
#define K_SECCOMP_GET_NOTIF_SIZES   3u

/* seccomp 返回动作（高 16 位） */
#define K_SECCOMP_RET_KILL_PROCESS  0x80000000u
#define K_SECCOMP_RET_KILL_THREAD   0x00000000u
#define K_SECCOMP_RET_TRAP          0x00030000u
#define K_SECCOMP_RET_ERRNO         0x00050000u
#define K_SECCOMP_RET_LOG           0x7ffc0000u
#define K_SECCOMP_RET_ALLOW         0x7fff0000u
#define K_SECCOMP_RET_ACTION_MASK   0xffff0000u
#define K_SECCOMP_RET_ERRNO_MASK    0x0000ffffu

#define K_AUDIT_ARCH_X86_64         0xc000003eu
#define K_SIGSYS                    31

/* 经典 BPF 指令字段 */
#define K_BPF_CLASS(code)  ((code) & 0x07u)
#define K_BPF_SIZE(code)   ((code) & 0x18u)
#define K_BPF_MODE(code)   ((code) & 0x60u)
#define K_BPF_SRC(code)    ((code) & 0x08u)
#define K_BPF_OP(code)     ((code) & 0xf0u)

#define K_BPF_LD    0x00u
#define K_BPF_LDX   0x01u
#define K_BPF_ST    0x02u
#define K_BPF_STX   0x03u
#define K_BPF_ALU   0x04u
#define K_BPF_JMP   0x05u
#define K_BPF_RET   0x06u
#define K_BPF_MISC  0x07u

#define K_BPF_W     0x00u
#define K_BPF_H     0x08u
#define K_BPF_B     0x10u

#define K_BPF_IMM   0x00u
#define K_BPF_ABS   0x20u
#define K_BPF_IND   0x40u
#define K_BPF_MEM   0x60u

#define K_BPF_K     0x00u
#define K_BPF_X     0x08u

#define K_BPF_ADD   0x00u
#define K_BPF_SUB   0x10u
#define K_BPF_MUL   0x20u
#define K_BPF_DIV   0x30u
#define K_BPF_OR    0x40u
#define K_BPF_AND   0x50u
#define K_BPF_LSH   0x60u
#define K_BPF_RSH   0x70u
#define K_BPF_NEG   0x80u

#define K_BPF_JA    0x00u
#define K_BPF_JEQ   0x10u
#define K_BPF_JGT   0x20u
#define K_BPF_JGE   0x30u
#define K_BPF_JSET  0x40u
#define K_BPF_JNE   0x50u

#define K_BPF_MEM_WORDS 16u

/* BPF 命令 */
#define K_BPF_MAP_CREATE        0u
#define K_BPF_MAP_LOOKUP_ELEM   1u
#define K_BPF_MAP_UPDATE_ELEM   2u
#define K_BPF_MAP_DELETE_ELEM   3u
#define K_BPF_MAP_GET_NEXT_ID   4u
#define K_BPF_PROG_LOAD         5u
#define K_BPF_MAP_GET_NEXT_KEY  6u

#define K_BPF_MAP_TYPE_HASH 1u
#define K_BPF_MAP_TYPE_ARRAY 2u

#define K_BPF_ANY      0u
#define K_BPF_NOEXIST  1u
#define K_BPF_EXIST    2u

/* perf 类型 */
#define K_PERF_TYPE_HARDWARE  0u
#define K_PERF_TYPE_SOFTWARE  1u
/* 软件事件 config */
#define K_PERF_SW_CPU_CLOCK       0u
#define K_PERF_SW_TASK_CLOCK      1u
#define K_PERF_SW_PAGE_FAULTS     2u
#define K_PERF_SW_CONTEXT_SWITCH  3u
#define K_PERF_SW_CPU_MIGRATIONS 4u
#define K_PERF_SW_FAULTS_MIN      5u
#define K_PERF_SW_FAULTS_MAJ      6u
#define K_PERF_SW_ALIGNMENT_FAULT 7u
#define K_PERF_SW_EMULATION_FAULT 8u
#define K_PERF_SW_DUMMY           9u

/* landlock 文件系统访问位（ABI v1 子集） */
#define K_LL_ACCESS_READ_FILE    0x0001u
#define K_LL_ACCESS_WRITE_FILE   0x0002u
#define K_LL_ACCESS_READ_DIR     0x0004u
#define K_LL_ACCESS_WRITE_DIR    0x0008u
#define K_LL_ACCESS_REMOVE_DIR   0x0010u
#define K_LL_ACCESS_REMOVE_FILE 0x0020u
#define K_LL_ACCESS_MAKE_CHAR    0x0040u
#define K_LL_ACCESS_MAKE_DIR     0x0080u
#define K_LL_ACCESS_MAKE_REG     0x0100u
#define K_LL_ACCESS_MAKE_SOCK    0x0200u
#define K_LL_ACCESS_MAKE_FIFO    0x0400u
#define K_LL_ACCESS_MAKE_BLOCK   0x0800u
#define K_LL_ACCESS_MAKE_SYM     0x1000u
#define K_LL_ACCESS_READ_LINK     0x2000u
#define K_LL_ACCESS_TRUNCATE     0x4000u
#define K_LL_ACCESS_RELEASE      0x8000u

#define K_LL_RULE_PATH_BENEATH 0u

#define K_MAX_SEC_PROC   16u
#define K_MAX_MAP         16u
#define K_MAX_PERF        16u
#define K_MAX_LL          8u
#define K_MAX_HANDLE      16u
#define K_MAX_MAP_ENT    64u
#define K_MAP_KEY_SZ     64u
#define K_MAP_VAL_SZ     64u
#define K_LL_RULES_MAX   16u

/* ==========================================================================
 * 本地对象结构
 * ========================================================================== */

struct k_bpf_insn {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
};

struct k_seccomp_data {
    uint32_t nr;
    uint32_t arch;
    uint64_t ip;
    uint64_t args[6];
};

struct k_ll_rule {
    char     vpath[kPathMax];
    uint32_t access;
};

enum k_sec_mode {
    K_SEC_MODE_NONE = 0,
    K_SEC_MODE_STRICT = 1,
    K_SEC_MODE_FILTER = 2,
};

struct k_sec_chain {
    int32_t  pid;
    uint32_t mode;
    uint32_t killed;
    k_bpf_insn *prog;
    uint32_t  prog_len;
    /* landlock 生效快照（restrict_self 后挂到本进程） */
    uint32_t ll_restricted;
    uint32_t ll_access;
    uint32_t ll_nrule;
    k_ll_rule ll_rules[K_LL_RULES_MAX];
};

struct k_bpf_map {
    int32_t  used;
    int32_t  owner;
    uint32_t type;
    uint32_t key_sz;
    uint32_t val_sz;
    uint32_t max_ent;
    uint32_t n;
    uint8_t  keys[K_MAX_MAP_ENT][K_MAP_KEY_SZ];
    uint8_t  vals[K_MAX_MAP_ENT][K_MAP_VAL_SZ];
    uint32_t key_len[K_MAX_MAP_ENT];
};

struct k_perf_obj {
    int32_t  used;
    int32_t  owner;
    uint32_t type;
    uint64_t config;
    uint64_t base_ns;
};

struct k_ll_ruleset {
    int32_t  used;
    int32_t  owner;
    uint32_t access_fs;
    uint32_t nrule;
    k_ll_rule rules[K_LL_RULES_MAX];
};

struct k_handle_obj {
    int32_t  used;
    int32_t  owner;
    uint64_t ino;
    uint64_t gen;
    char     vpath[kPathMax];
};

static k_sec_chain   g_sec_chains[K_MAX_SEC_PROC];
static k_bpf_map     g_bpf_maps[K_MAX_MAP];
static k_perf_obj    g_perf_objs[K_MAX_PERF];
static k_ll_ruleset  g_ll_sets[K_MAX_LL];
static k_handle_obj   g_handles[K_MAX_HANDLE];

/* ==========================================================================
 * 内部辅助
 * ========================================================================== */

static k_sec_chain *sec_chain_find_locked(int32_t pid, bool create)
{
    if (pid < 0) return nullptr;
    k_sec_chain *free_slot = nullptr;
    for (uint32_t i = 0; i < K_MAX_SEC_PROC; i++) {
        if (g_sec_chains[i].pid == pid && g_sec_chains[i].mode != K_SEC_MODE_NONE)
            return &g_sec_chains[i];
        if (g_sec_chains[i].mode == K_SEC_MODE_NONE && !free_slot)
            free_slot = &g_sec_chains[i];
    }
    if (!create || !free_slot) return nullptr;
    ssfl_memset(free_slot, 0, sizeof(*free_slot));
    free_slot->pid = pid;
    return free_slot;
}

static void sec_chain_free_prog(k_sec_chain *c)
{
    if (c->prog) { kfree(c->prog); c->prog = nullptr; }
    c->prog_len = 0;
}

/* 经典 BPF 静态校验：指令数、跳转边界、返回指令、非法立即数/越界加载。 */
static int32_t sec_bpf_validate(const k_bpf_insn *ins, uint32_t len)
{
    if (len == 0 || len > 4096u) return -EINVAL;
    for (uint32_t i = 0; i < len; i++) {
        uint16_t code = ins[i].code;
        uint8_t cls = (uint8_t)K_BPF_CLASS(code);
        switch (cls) {
        case K_BPF_RET:
            break;
        case K_BPF_JMP: {
            uint8_t op = (uint8_t)K_BPF_OP(code);
            if (op != K_BPF_JA && op != K_BPF_JEQ && op != K_BPF_JGT &&
                op != K_BPF_JGE && op != K_BPF_JSET && op != K_BPF_JNE)
                return -EINVAL;
            uint32_t t_jt = i + 1u + ins[i].jt;
            uint32_t t_jf = i + 1u + ins[i].jf;
            if (t_jt >= len || t_jf >= len) return -EINVAL;
            break;
        }
        case K_BPF_LD:
        case K_BPF_LDX: {
            uint8_t mode = (uint8_t)K_BPF_MODE(code);
            if (mode == K_BPF_ABS || mode == K_BPF_IND) {
                /* seccomp_data 可访问字段偏移：nr/arch/ip/args[0..5] */
                static const uint32_t offs[] = {
                    0u, 4u, 8u, 16u, 24u, 32u, 40u, 48u, 56u
                };
                bool ok = false;
                for (uint32_t q = 0; q < sizeof(offs) / sizeof(offs[0]); q++)
                    if (ins[i].k == offs[q]) { ok = true; break; }
                if (!ok) return -EINVAL;
                if (K_BPF_SIZE(code) == K_BPF_H) return -EINVAL;
            } else if (mode == K_BPF_MEM) {
                if (ins[i].k >= K_BPF_MEM_WORDS) return -EINVAL;
            } else {
                return -EINVAL;
            }
            break;
        }
        case K_BPF_ST:
        case K_BPF_STX:
            if (K_BPF_MODE(code) != K_BPF_MEM || ins[i].k >= K_BPF_MEM_WORDS)
                return -EINVAL;
            break;
        case K_BPF_ALU:
            if (K_BPF_SRC(code) == K_BPF_K && K_BPF_OP(code) == K_BPF_DIV &&
                ins[i].k == 0u)
                return -EINVAL;
            break;
        default:
            return -EINVAL;
        }
    }
    /* 末条指令必须是 RET（与 Linux 校验一致）。 */
    if (K_BPF_CLASS(ins[len - 1u].code) != K_BPF_RET) return -EINVAL;
    return 0;
}

/* 经典 BPF 解释器。返回动作值；A/X/16 字 scratch 为本地状态。 */
static uint32_t sec_bpf_exec(const k_bpf_insn *ins, uint32_t len,
                             const k_seccomp_data *d)
{
    uint64_t A = 0, X = 0;
    uint64_t mem[K_BPF_MEM_WORDS];
    ssfl_memset(mem, 0, sizeof(mem));
    uint32_t pc = 0;
    for (uint32_t guard = 0; guard < len + 16u; guard++) {
        if (pc >= len) return K_SECCOMP_RET_KILL_THREAD;
        const k_bpf_insn *in = &ins[pc];
        uint8_t cls = (uint8_t)K_BPF_CLASS(in->code);
        bool jumped = false;
        switch (cls) {
        case K_BPF_RET:
            return in->k;
        case K_BPF_LD:
        case K_BPF_LDX: {
            uint8_t mode = (uint8_t)K_BPF_MODE(in->code);
            uint64_t val = 0;
            if (mode == K_BPF_MEM) {
                val = mem[in->k];
            } else {
                uint32_t off = in->k;
                if (mode == K_BPF_IND) off = 16u + (uint32_t)X * 8u;
                const uint8_t *raw = (const uint8_t *)d;
                if (K_BPF_SIZE(in->code) == K_BPF_B) {
                    val = raw[off];
                } else if (off == 0u) {
                    val = d->nr;
                } else if (off == 4u) {
                    val = d->arch;
                } else if (off == 8u) {
                    val = d->ip;
                } else {
                    uint32_t ai = (off - 16u) / 8u;
                    val = (ai < 6u) ? d->args[ai] : 0u;
                }
            }
            if (cls == K_BPF_LD) A = val; else X = val;
            break;
        }
        case K_BPF_ST:
            mem[in->k] = A;
            break;
        case K_BPF_STX:
            mem[in->k] = X;
            break;
        case K_BPF_ALU: {
            uint64_t src = (K_BPF_SRC(in->code) == K_BPF_X) ? X : (uint64_t)in->k;
            switch (K_BPF_OP(in->code)) {
            case K_BPF_ADD: A += src; break;
            case K_BPF_SUB: A -= src; break;
            case K_BPF_MUL: A *= src; break;
            case K_BPF_DIV: A = src ? A / src : 0u; break;
            case K_BPF_OR:  A |= src; break;
            case K_BPF_AND: A &= src; break;
            case K_BPF_LSH: A <<= src; break;
            case K_BPF_RSH: A >>= src; break;
            case K_BPF_NEG: A = (uint64_t)(-(int64_t)A); break;
            default: return K_SECCOMP_RET_KILL_THREAD;
            }
            break;
        }
        case K_BPF_JMP: {
            uint8_t op = (uint8_t)K_BPF_OP(in->code);
            uint64_t src = (K_BPF_SRC(in->code) == K_BPF_X) ? X : (uint64_t)in->k;
            bool cond = false;
            switch (op) {
            case K_BPF_JA:  cond = true; break;
            case K_BPF_JEQ: cond = A == src; break;
            case K_BPF_JGT: cond = A >  src; break;
            case K_BPF_JGE: cond = A >= src; break;
            case K_BPF_JSET: cond = (A & src) != 0u; break;
            case K_BPF_JNE: cond = A != src; break;
            default: return K_SECCOMP_RET_KILL_THREAD;
            }
            pc = cond ? pc + 1u + in->jt : pc + 1u + in->jf;
            jumped = true;
            break;
        }
        default:
            return K_SECCOMP_RET_KILL_THREAD;
        }
        if (!jumped) pc++;
    }
    return K_SECCOMP_RET_KILL_THREAD;
}

static int32_t map_find(const k_bpf_map *m, const uint8_t *key, uint32_t ksz)
{
    for (uint32_t i = 0; i < m->n; i++) {
        if (m->key_len[i] == ksz &&
            ssfl_memcmp(m->keys[i], key, ksz) == 0)
            return (int32_t)i;
    }
    return -1;
}

/* 本地描述符对象查找：先在锁外快照 fd 取 obj_id，对象表校验由调用方
 * 持 g_lock 完成，避免对非递归自旋锁重入。 */
static int32_t sec_obj_id_by_fd(int32_t owner, int32_t fd)
{
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(fd, &m);
    if (rc < 0 || m.obj_id < 0) return -1;
    return m.obj_id;
}

/* ==========================================================================
 * 导出：seccomp 前置检查与进程退出清理
 * ========================================================================== */

/* 返回 0 放行；负 errno 拒绝。KILL 类动作在内部置 killed 标记，
 * 后续调用返回 -ESRCH；线程/进程终止由上层接线。 */
extern "C" int64_t ssfl_ext_sec_check(uint32_t nr, uint64_t a0, uint64_t a1,
                                       uint64_t a2, uint64_t a3, uint64_t a4,
                                       uint64_t a5)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return -ESRCH;

    uint64_t fl = ssfl_lock();
    k_sec_chain *c = sec_chain_find_locked(pid, false);
    if (c && c->killed) {
        ssfl_unlock(fl);
        return -ESRCH;
    }
    if (!c || c->mode == K_SEC_MODE_NONE) {
        ssfl_unlock(fl);
        return 0;
    }

    if (c->mode == K_SEC_MODE_STRICT) {
        /* 严格模式最小白名单：read/write/rt_sigreturn/exit。 */
        ssfl_unlock(fl);
        if (nr == 0u || nr == 1u || nr == 15u || nr == 60u) return 0;
        return -EPERM;
    }

    k_seccomp_data data;
    data.nr = nr;
    data.arch = K_AUDIT_ARCH_X86_64;
    data.ip = 0u;
    data.args[0] = a0; data.args[1] = a1; data.args[2] = a2;
    data.args[3] = a3; data.args[4] = a4; data.args[5] = a5;

    uint32_t action = sec_bpf_exec(c->prog, c->prog_len, &data);
    uint32_t act = action & K_SECCOMP_RET_ACTION_MASK;
    int32_t pid_sig = pid;
    bool need_trap = (act == K_SECCOMP_RET_TRAP);
    bool need_kill = (act == K_SECCOMP_RET_KILL_THREAD ||
                      act == K_SECCOMP_RET_KILL_PROCESS);
    if (need_kill) c->killed = 1u;
    ssfl_unlock(fl);

    if (need_trap) {
        ssfl_signal_send_pid(pid_sig, K_SIGSYS, 0, 0);
        return -ENOSYS;
    }
    if (need_kill) return -EPERM;
    if (act == K_SECCOMP_RET_ERRNO)
        return -(int32_t)(action & K_SECCOMP_RET_ERRNO_MASK);
    /* ALLOW / LOG 放行；未知动作按拒绝处理。 */
    if (act == K_SECCOMP_RET_ALLOW || act == K_SECCOMP_RET_LOG) return 0;
    return -EPERM;
}

extern "C" void ssfl_ext_sec_release_pid(int32_t pid)
{
    uint64_t fl = ssfl_lock();
    for (uint32_t i = 0; i < K_MAX_SEC_PROC; i++) {
        if (g_sec_chains[i].pid == pid) {
            sec_chain_free_prog(&g_sec_chains[i]);
            ssfl_memset(&g_sec_chains[i], 0, sizeof(g_sec_chains[i]));
        }
    }
    for (uint32_t i = 0; i < K_MAX_MAP; i++)
        if (g_bpf_maps[i].owner == pid) g_bpf_maps[i].used = 0;
    for (uint32_t i = 0; i < K_MAX_PERF; i++)
        if (g_perf_objs[i].owner == pid) g_perf_objs[i].used = 0;
    for (uint32_t i = 0; i < K_MAX_LL; i++)
        if (g_ll_sets[i].owner == pid) g_ll_sets[i].used = 0;
    for (uint32_t i = 0; i < K_MAX_HANDLE; i++)
        if (g_handles[i].owner == pid) g_handles[i].used = 0;
    ssfl_unlock(fl);
}

/* ==========================================================================
 * 导出：landlock 路径访问检查（供 open/access 路径接线）
 * 返回 0 放行，-EACCES 拒绝。
 * ========================================================================== */
extern "C" int32_t ssfl_ext_sec_landlock_check(const char *vpath, uint32_t want)
{
    if (!vpath || !want) return 0;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return -ESRCH;
    uint64_t fl = ssfl_lock();
    k_sec_chain *c = sec_chain_find_locked(pid, false);
    if (!c || !c->ll_restricted) { ssfl_unlock(fl); return 0; }

    int32_t rc = -EACCES;
    for (uint32_t i = 0; i < c->ll_nrule; i++) {
        const k_ll_rule *r = &c->ll_rules[i];
        if ((r->access & want) == 0u) continue;
        size_t rlen = ssfl_strlen(r->vpath);
        bool match = ssfl_streq(vpath, r->vpath) ||
                     (ssfl_has_prefix(vpath, r->vpath) &&
                      (rlen == 1u || vpath[rlen] == '/'));
        if (match) { rc = 0; break; }
    }
    ssfl_unlock(fl);
    return rc;
}

/* ==========================================================================
 * 317 seccomp
 * ========================================================================== */

static uint64_t seccomp_dispatch(uint64_t op, uint64_t flags, uint64_t args)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;

    switch (op) {
    case K_SECCOMP_SET_MODE_STRICT: {
        if (flags != 0u) return (uint64_t)(int64_t)-EINVAL;
        uint64_t fl = ssfl_lock();
        k_sec_chain *c = sec_chain_find_locked(pid, true);
        if (!c) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
        sec_chain_free_prog(c);
        c->mode = K_SEC_MODE_STRICT;
        ssfl_unlock(fl);
        return 0;
    }
    case K_SECCOMP_SET_MODE_FILTER: {
        /* struct sock_fprog { u16 len; u16 pad; u32 pad2; u64 filter; } */
        if (!args) return (uint64_t)(int64_t)-EFAULT;
        uint16_t len = 0;
        uint64_t prog_uptr = 0;
        if (!ssfl_copy_from_user(&len, args, 2u) ||
            !ssfl_copy_from_user(&prog_uptr, args + 8u, 8u))
            return (uint64_t)(int64_t)-EFAULT;
        if (len == 0u || len > 4096u || !prog_uptr)
            return (uint64_t)(int64_t)-EINVAL;
        k_bpf_insn *prog = (k_bpf_insn *)kmalloc((size_t)len * sizeof(k_bpf_insn));
        if (!prog) return (uint64_t)(int64_t)-ENOMEM;
        if (!ssfl_copy_from_user(prog, prog_uptr,
                                 (size_t)len * sizeof(k_bpf_insn))) {
            kfree(prog);
            return (uint64_t)(int64_t)-EFAULT;
        }
        int32_t vc = sec_bpf_validate(prog, len);
        if (vc < 0) { kfree(prog); return (uint64_t)(int64_t)vc; }

        uint64_t fl = ssfl_lock();
        k_sec_chain *c = sec_chain_find_locked(pid, true);
        if (!c) { kfree(prog); ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
        sec_chain_free_prog(c);
        c->prog = prog;
        c->prog_len = len;
        c->mode = K_SEC_MODE_FILTER;
        c->killed = 0u;
        ssfl_unlock(fl);
        return 0;
    }
    case K_SECCOMP_GET_ACTION_AVAIL: {
        if (flags != 0u) return (uint64_t)(int64_t)-EINVAL;
        if (!args) return (uint64_t)(int64_t)-EFAULT;
        uint32_t action = 0;
        if (!ssfl_copy_from_user(&action, args, 4u))
            return (uint64_t)(int64_t)-EFAULT;
        uint32_t act = action & K_SECCOMP_RET_ACTION_MASK;
        /* 本层支持 ALLOW/ERRNO/TRAP/LOG/KILL_THREAD；KILL_PROCESS 退化为
         * 线程终止语义，同样上报可用。 */
        if (act == K_SECCOMP_RET_ALLOW || act == K_SECCOMP_RET_ERRNO ||
            act == K_SECCOMP_RET_TRAP || act == K_SECCOMP_RET_LOG ||
            act == K_SECCOMP_RET_KILL_THREAD ||
            act == K_SECCOMP_RET_KILL_PROCESS)
            return 0;
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    }
    case K_SECCOMP_GET_NOTIF_SIZES: {
        /* 无 notify fd：返回全零尺寸，结构校验由调用方完成。 */
        if (args) {
            uint32_t zeros[4] = { 0, 0, 0, 0 };
            if (!ssfl_copy_to_user(args, zeros, sizeof(zeros)))
                return (uint64_t)(int64_t)-EFAULT;
        }
        return 0;
    }
    default:
        return (uint64_t)(int64_t)-EINVAL;
    }
}

/* ==========================================================================
 * 444/445/446 landlock
 * ========================================================================== */

static int32_t ll_ruleset_alloc(int32_t owner)
{
    for (uint32_t i = 0; i < K_MAX_LL; i++) {
        if (!g_ll_sets[i].used) {
            ssfl_memset(&g_ll_sets[i], 0, sizeof(g_ll_sets[i]));
            g_ll_sets[i].used = 1;
            g_ll_sets[i].owner = owner;
            return (int32_t)i;
        }
    }
    return -EMFILE;
}

static uint64_t landlock_create(uint64_t attr, uint64_t size, uint64_t flags)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    if (flags != 0u) return (uint64_t)(int64_t)-EINVAL;
    uint64_t access_fs_raw = 0;
    if (attr) {
        if (size < 8u) return (uint64_t)(int64_t)-EINVAL;
        if (!ssfl_copy_from_user(&access_fs_raw, attr, 8u))
            return (uint64_t)(int64_t)-EFAULT;
    }
    uint64_t fl = ssfl_lock();
    int32_t id = ll_ruleset_alloc(pid);
    if (id >= 0) g_ll_sets[id].access_fs = (uint32_t)access_fs_raw;
    ssfl_unlock(fl);
    if (id < 0) return (uint64_t)(int64_t)id;
    /* 规则集挂本地 fd；obj_id=规则集号。 */
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_NONE;
    m.obj_id = id;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "anon_inode:landlock");
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, 0u, &lfd);
    return rc < 0 ? (uint64_t)(int64_t)rc : (uint64_t)lfd;
}

static uint64_t landlock_add_rule(uint64_t ruleset_fd, uint64_t rule_type,
                                  uint64_t rule, uint64_t flags)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    if (flags != 0u || rule_type != K_LL_RULE_PATH_BENEATH)
        return (uint64_t)(int64_t)-EINVAL;
    if (!rule) return (uint64_t)(int64_t)-EFAULT;

    uint64_t allowed_access = 0;
    int32_t parent_fd = 0;
    if (!ssfl_copy_from_user(&allowed_access, rule, 8u) ||
        !ssfl_copy_from_user(&parent_fd, rule + 8u, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    int32_t rc = 0;

    int32_t rs_id = sec_obj_id_by_fd(pid, (int32_t)ruleset_fd);
    if (rs_id < 0) return (uint64_t)(int64_t)-EBADF;

    ssfl_fd_meta pm;
    rc = ssfl_fd_snapshot(parent_fd, &pm);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!pm.is_dir) return (uint64_t)(int64_t)-ENOTDIR;

    uint64_t fl = ssfl_lock();
    if (rs_id >= (int32_t)K_MAX_LL || !g_ll_sets[rs_id].used ||
        g_ll_sets[rs_id].owner != pid) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF;
    }
    k_ll_ruleset *rs = &g_ll_sets[rs_id];
    if (rs->nrule >= K_LL_RULES_MAX) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    k_ll_rule *r = &rs->rules[rs->nrule];
    ssfl_strcpy_cap(r->vpath, sizeof(r->vpath), pm.vpath);
    r->access = (uint32_t)allowed_access;
    rs->nrule++;
    ssfl_unlock(fl);
    return 0;
}

static uint64_t landlock_restrict(uint64_t ruleset_fd, uint64_t flags)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    if (flags != 0u) return (uint64_t)(int64_t)-EINVAL;

    int32_t rs_id = sec_obj_id_by_fd(pid, (int32_t)ruleset_fd);
    if (rs_id < 0) return (uint64_t)(int64_t)-EBADF;

    uint64_t fl = ssfl_lock();
    if (rs_id >= (int32_t)K_MAX_LL || !g_ll_sets[rs_id].used ||
        g_ll_sets[rs_id].owner != pid) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF;
    }
    k_ll_ruleset *rs = &g_ll_sets[rs_id];
    k_sec_chain *c = sec_chain_find_locked(pid, true);
    if (!c) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENFILE; }
    c->ll_restricted = 1u;
    c->ll_access = rs->access_fs;
    c->ll_nrule = rs->nrule;
    for (uint32_t i = 0; i < rs->nrule; i++)
        c->ll_rules[i] = rs->rules[i];
    rs->used = 0u; /* 规则集被消费 */
    ssfl_unlock(fl);
    return 0;
}

/* ==========================================================================
 * 459/460/461 LSM
 * ========================================================================== */

/* 本层诚实上报的最小 LSM 集合：capability（内置凭据）与 landlock（本模块
 * 模拟）。其余 LSM（SELinux/AppArmor/Yama）未接入。 */
#define K_LSM_ID_CAPABILITY 0u
#define K_LSM_ID_LANDLOCK   1u
#define K_LSM_ENABLED_MASK  ((1u << K_LSM_ID_CAPABILITY) | (1u << K_LSM_ID_LANDLOCK))

static uint64_t lsm_list_modules(uint64_t sizes_u, uint64_t idset_u, uint64_t size)
{
    (void)size;
    if (!sizes_u || !idset_u) return (uint64_t)(int64_t)-EFAULT;
    uint32_t count = 2u;
    uint64_t mask = K_LSM_ENABLED_MASK;
    if (!ssfl_copy_to_user(sizes_u, &count, sizeof(count)) ||
        !ssfl_copy_to_user(idset_u, &mask, sizeof(mask)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static uint64_t lsm_get_self_attr(uint64_t attr, uint64_t ctx, uint64_t size,
                                  uint64_t flags)
{
    (void)flags;
    /* attr 0 = 当前 LSM 上下文；仅 landlock 本地状态可上报。 */
    if (attr != 0u) return (uint64_t)(int64_t)-EOPNOTSUPP;
    if (!ctx) return (uint64_t)(int64_t)-EFAULT;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    k_sec_chain *c = sec_chain_find_locked(pid, false);
    bool restricted = c && c->ll_restricted;
    ssfl_unlock(fl);
    if (!restricted) return (uint64_t)(int64_t)-ENODATA;
    /* struct lsmcontext { char name[16]; uint64_t flags; } */
    char name[16];
    ssfl_memset(name, 0, sizeof(name));
    ssfl_strcpy_cap(name, sizeof(name), "landlock");
    uint64_t cflags = 0u;
    if (size < 24u) return (uint64_t)(int64_t)-EINVAL;
    if (!ssfl_copy_to_user(ctx, name, sizeof(name)) ||
        !ssfl_copy_to_user(ctx + 16u, &cflags, sizeof(cflags)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

static uint64_t lsm_set_self_attr(uint64_t attr, uint64_t ctx, uint64_t size,
                                  uint64_t flags)
{
    (void)attr; (void)ctx; (void)size; (void)flags;
    /* 用户态不能直接下发 LSM 安全上下文；landlock 经专用规则集接口生效。 */
    return (uint64_t)(int64_t)-EOPNOTSUPP;
}

/* ==========================================================================
 * 321 bpf
 * ========================================================================== */

static int32_t bpf_map_alloc(int32_t owner, uint32_t type, uint32_t key_sz,
                             uint32_t val_sz, uint32_t max_ent)
{
    for (uint32_t i = 0; i < K_MAX_MAP; i++) {
        if (!g_bpf_maps[i].used) {
            ssfl_memset(&g_bpf_maps[i], 0, sizeof(g_bpf_maps[i]));
            g_bpf_maps[i].used = 1;
            g_bpf_maps[i].owner = owner;
            g_bpf_maps[i].type = type;
            g_bpf_maps[i].key_sz = key_sz;
            g_bpf_maps[i].val_sz = val_sz;
            g_bpf_maps[i].max_ent = max_ent;
            return (int32_t)i;
        }
    }
    return -EMFILE;
}

static uint64_t bpf_map_create(uint64_t attr)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint32_t type = 0, key_sz = 0, val_sz = 0, max_ent = 0;
    if (!ssfl_copy_from_user(&type, attr + 0u, 4u) ||
        !ssfl_copy_from_user(&key_sz, attr + 4u, 4u) ||
        !ssfl_copy_from_user(&val_sz, attr + 8u, 4u) ||
        !ssfl_copy_from_user(&max_ent, attr + 12u, 4u))
        return (uint64_t)(int64_t)-EFAULT;
    if (type != K_BPF_MAP_TYPE_HASH && type != K_BPF_MAP_TYPE_ARRAY)
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    if (key_sz == 0 || key_sz > K_MAP_KEY_SZ || val_sz == 0 ||
        val_sz > K_MAP_VAL_SZ || max_ent == 0 || max_ent > K_MAX_MAP_ENT)
        return (uint64_t)(int64_t)-EINVAL;

    uint64_t fl = ssfl_lock();
    int32_t id = bpf_map_alloc(pid, type, key_sz, val_sz, max_ent);
    ssfl_unlock(fl);
    if (id < 0) return (uint64_t)(int64_t)id;

    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_NONE;
    m.obj_id = id;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "anon_inode:bpf-map");
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, 0u, &lfd);
    if (rc < 0) {
        uint64_t l2 = ssfl_lock();
        g_bpf_maps[id].used = 0;
        ssfl_unlock(l2);
    }
    return rc < 0 ? (uint64_t)(int64_t)rc : (uint64_t)lfd;
}

static uint64_t bpf_map_lookup(uint64_t attr)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint32_t map_fd = 0;
    uint64_t key_u = 0, val_u = 0;
    if (!ssfl_copy_from_user(&map_fd, attr + 0u, 4u) ||
        !ssfl_copy_from_user(&key_u, attr + 8u, 8u) ||
        !ssfl_copy_from_user(&val_u, attr + 16u, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    int32_t id = sec_obj_id_by_fd(pid, (int32_t)map_fd);

    uint64_t fl = ssfl_lock();
    if (id < 0 || id >= (int32_t)K_MAX_MAP || !g_bpf_maps[id].used ||
        g_bpf_maps[id].owner != pid) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF;
    }
    k_bpf_map *m = &g_bpf_maps[id];
    uint8_t key[K_MAP_KEY_SZ];
    if (!ssfl_copy_from_user(key, key_u, m->key_sz)) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT;
    }
    int32_t slot = map_find(m, key, m->key_sz);
    if (slot < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
    if (val_u && !ssfl_copy_to_user(val_u, m->vals[slot], m->val_sz)) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT;
    }
    ssfl_unlock(fl);
    return 0;
}

static uint64_t bpf_map_update(uint64_t attr)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint32_t map_fd = 0, flags = 0;
    uint64_t key_u = 0, val_u = 0;
    if (!ssfl_copy_from_user(&map_fd, attr + 0u, 4u) ||
        !ssfl_copy_from_user(&key_u, attr + 8u, 8u) ||
        !ssfl_copy_from_user(&val_u, attr + 16u, 8u) ||
        !ssfl_copy_from_user(&flags, attr + 32u, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    int32_t id = sec_obj_id_by_fd(pid, (int32_t)map_fd);

    uint64_t fl = ssfl_lock();
    if (id < 0 || id >= (int32_t)K_MAX_MAP || !g_bpf_maps[id].used ||
        g_bpf_maps[id].owner != pid) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF;
    }
    k_bpf_map *m = &g_bpf_maps[id];
    uint8_t key[K_MAP_KEY_SZ], val[K_MAP_VAL_SZ];
    if (!ssfl_copy_from_user(key, key_u, m->key_sz) ||
        !ssfl_copy_from_user(val, val_u, m->val_sz)) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT;
    }
    int32_t slot = map_find(m, key, m->key_sz);
    if (slot < 0) {
        if (flags == K_BPF_EXIST) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
        if (m->n >= m->max_ent) { ssfl_unlock(fl); return (uint64_t)(int64_t)-E2BIG; }
        slot = (int32_t)m->n++;
        ssfl_memcpy(m->keys[slot], key, m->key_sz);
        m->key_len[slot] = m->key_sz;
    } else if (flags == K_BPF_NOEXIST) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EEXIST;
    }
    ssfl_memcpy(m->vals[slot], val, m->val_sz);
    ssfl_unlock(fl);
    return 0;
}

static uint64_t bpf_map_delete(uint64_t attr)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint32_t map_fd = 0;
    uint64_t key_u = 0;
    if (!ssfl_copy_from_user(&map_fd, attr + 0u, 4u) ||
        !ssfl_copy_from_user(&key_u, attr + 8u, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    int32_t id = sec_obj_id_by_fd(pid, (int32_t)map_fd);

    uint64_t fl = ssfl_lock();
    if (id < 0 || id >= (int32_t)K_MAX_MAP || !g_bpf_maps[id].used ||
        g_bpf_maps[id].owner != pid) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EBADF;
    }
    k_bpf_map *m = &g_bpf_maps[id];
    uint8_t key[K_MAP_KEY_SZ];
    if (!ssfl_copy_from_user(key, key_u, m->key_sz)) {
        ssfl_unlock(fl); return (uint64_t)(int64_t)-EFAULT;
    }
    int32_t slot = map_find(m, key, m->key_sz);
    if (slot < 0) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ENOENT; }
    int32_t last = (int32_t)m->n - 1;
    if (slot != last) {
        ssfl_memcpy(m->keys[slot], m->keys[last], K_MAP_KEY_SZ);
        ssfl_memcpy(m->vals[slot], m->vals[last], K_MAP_VAL_SZ);
        m->key_len[slot] = m->key_len[last];
    }
    m->n--;
    ssfl_unlock(fl);
    return 0;
}

static uint64_t bpf_dispatch(uint64_t cmd, uint64_t attr, uint64_t attr_size)
{
    (void)attr_size;
    if (!attr) return (uint64_t)(int64_t)-EFAULT;
    switch (cmd) {
    case K_BPF_MAP_CREATE:  return bpf_map_create(attr);
    case K_BPF_MAP_LOOKUP_ELEM: return bpf_map_lookup(attr);
    case K_BPF_MAP_UPDATE_ELEM: return bpf_map_update(attr);
    case K_BPF_MAP_DELETE_ELEM: return bpf_map_delete(attr);
    case K_BPF_MAP_GET_NEXT_ID:
    case K_BPF_MAP_GET_NEXT_KEY:
        /* 遍历接口未实现：对象表真实存在，遍历序号/键迭代留边界。 */
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    case K_BPF_PROG_LOAD: {
        /* 无 BPF 验证器与 JIT：程序对象不落地执行。 */
        uint32_t prog_type = 0, insn_cnt = 0;
        uint64_t insn_ptr = 0;
        if (!ssfl_copy_from_user(&prog_type, attr + 0u, 4u) ||
            !ssfl_copy_from_user(&insn_cnt, attr + 4u, 4u) ||
            !ssfl_copy_from_user(&insn_ptr, attr + 8u, 8u))
            return (uint64_t)(int64_t)-EFAULT;
        (void)prog_type; (void)insn_cnt; (void)insn_ptr;
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    }
    default:
        return (uint64_t)(int64_t)-EINVAL;
    }
}

/* ==========================================================================
 * 298 perf_event_open
 * ========================================================================== */

static uint64_t perf_open(uint64_t attr_u, uint64_t pid, uint64_t cpu,
                          uint64_t group_fd, uint64_t flags)
{
    (void)pid; (void)cpu; (void)group_fd; (void)flags;
    if (!attr_u) return (uint64_t)(int64_t)-EFAULT;
    uint32_t type = 0, size = 0;
    uint64_t config = 0;
    if (!ssfl_copy_from_user(&type, attr_u + 0u, 4u) ||
        !ssfl_copy_from_user(&size, attr_u + 4u, 4u) ||
        !ssfl_copy_from_user(&config, attr_u + 8u, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    if (size < 16u) return (uint64_t)(int64_t)-EINVAL;

    /* 无 PMU：硬件事件不可用；仅软件事件建对象，时间基读真实单调时钟。 */
    if (type != K_PERF_TYPE_SOFTWARE)
        return (uint64_t)(int64_t)-EOPNOTSUPP;
    if (config != K_PERF_SW_CPU_CLOCK && config != K_PERF_SW_TASK_CLOCK &&
        config != K_PERF_SW_PAGE_FAULTS && config != K_PERF_SW_CONTEXT_SWITCH &&
        config != K_PERF_SW_CPU_MIGRATIONS && config != K_PERF_SW_FAULTS_MIN &&
        config != K_PERF_SW_FAULTS_MAJ && config != K_PERF_SW_ALIGNMENT_FAULT &&
        config != K_PERF_SW_EMULATION_FAULT && config != K_PERF_SW_DUMMY)
        return (uint64_t)(int64_t)-EOPNOTSUPP;

    int32_t cur = ssfl_cur_pid();
    if (cur < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (uint32_t i = 0; i < K_MAX_PERF; i++) {
        if (!g_perf_objs[i].used) { id = (int32_t)i; break; }
    }
    if (id >= 0) {
        ssfl_memset(&g_perf_objs[id], 0, sizeof(g_perf_objs[id]));
        g_perf_objs[id].used = 1;
        g_perf_objs[id].owner = cur;
        g_perf_objs[id].type = type;
        g_perf_objs[id].config = config;
        g_perf_objs[id].base_ns = ssfl_rtc_unix() * 1000000000ull;
    }
    ssfl_unlock(fl);
    if (id < 0) return (uint64_t)(int64_t)-EMFILE;

    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.kind = SSFL_VK_NONE;
    m.obj_id = id;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), "anon_inode:perf_event");
    int32_t lfd = -1;
    int32_t rc = ssfl_alloc_fd_meta(&m, 0u, &lfd);
    if (rc < 0) {
        uint64_t l2 = ssfl_lock();
        g_perf_objs[id].used = 0;
        ssfl_unlock(l2);
    }
    return rc < 0 ? (uint64_t)(int64_t)rc : (uint64_t)lfd;
}

/* ==========================================================================
 * 300/301 fanotify：诚实受限
 * ========================================================================== */
/* VFS 没有可挂接的 fs notify 回调点；真实监控走 inotify（253/254/255）。
 * fanotify 组句柄可在后续接线时映射到 inotify 实例。 */

/* ==========================================================================
 * 303/304 文件句柄
 * ========================================================================== */

static uint64_t name_to_handle_at(uint64_t dirfd, uint64_t path_u,
                                 uint64_t handle_u, uint64_t mount_id_u,
                                 uint64_t flags)
{
    (void)flags;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(path_u, (int32_t)dirfd, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    ssfl_stat st;
    rc = ssfl_stat_from_pathinfo(&pi, true, &st);
    if (rc < 0) return (uint64_t)(int64_t)rc;

    uint64_t ino = st.st_ino;
    uint64_t gen = ssfl_hash_path(pi.vpath);

    uint64_t fl = ssfl_lock();
    int32_t id = -1;
    for (uint32_t i = 0; i < K_MAX_HANDLE; i++) {
        if (!g_handles[i].used) { id = (int32_t)i; break; }
    }
    if (id >= 0) {
        ssfl_memset(&g_handles[id], 0, sizeof(g_handles[id]));
        g_handles[id].used = 1;
        g_handles[id].owner = pid;
        g_handles[id].ino = ino;
        g_handles[id].gen = gen;
        ssfl_strcpy_cap(g_handles[id].vpath, sizeof(g_handles[id].vpath),
                        pi.vpath);
    }
    ssfl_unlock(fl);
    if (id < 0) return (uint64_t)(int64_t)-EMFILE;

    /* struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[]; } */
    if (handle_u) {
        uint32_t bytes = 16u;
        int32_t htype = 1;
        if (!ssfl_copy_to_user(handle_u, &bytes, 4u) ||
            !ssfl_copy_to_user(handle_u + 4u, &htype, 4u) ||
            !ssfl_copy_to_user(handle_u + 8u, &ino, 8u) ||
            !ssfl_copy_to_user(handle_u + 16u, &gen, 8u))
            return (uint64_t)(int64_t)-EFAULT;
    }
    if (mount_id_u) {
        uint64_t mid = 0u;
        if (!ssfl_copy_to_user(mount_id_u, &mid, sizeof(mid)))
            return (uint64_t)(int64_t)-EFAULT;
    }
    return 0;
}

static uint64_t open_by_handle_at(uint64_t dfd, uint64_t handle_u, uint64_t flags)
{
    (void)dfd;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    if (!handle_u) return (uint64_t)(int64_t)-EFAULT;
    uint32_t bytes = 0;
    int32_t htype = 0;
    uint64_t ino = 0, gen = 0;
    if (!ssfl_copy_from_user(&bytes, handle_u, 4u) ||
        !ssfl_copy_from_user(&htype, handle_u + 4u, 4u) ||
        !ssfl_copy_from_user(&ino, handle_u + 8u, 8u) ||
        !ssfl_copy_from_user(&gen, handle_u + 16u, 8u))
        return (uint64_t)(int64_t)-EFAULT;
    if (bytes != 16u || htype != 1) return (uint64_t)(int64_t)-EINVAL;

    uint64_t fl = ssfl_lock();
    k_handle_obj *h = nullptr;
    for (uint32_t i = 0; i < K_MAX_HANDLE; i++) {
        if (g_handles[i].used && g_handles[i].owner == pid &&
            g_handles[i].ino == ino && g_handles[i].gen == gen) {
            h = &g_handles[i]; break;
        }
    }
    if (!h) { ssfl_unlock(fl); return (uint64_t)(int64_t)-ESTALE; }
    char vpath[kPathMax];
    ssfl_strcpy_cap(vpath, sizeof(vpath), h->vpath);
    ssfl_unlock(fl);

    /* 句柄仅在本进程此前解析过的路径缓存内有效；VFS v1 无反向 inode 查表。 */
    ssfl_path_info pi;
    int32_t rc = ssfl_classify_vpath(vpath, &pi);
    if (rc < 0) return (uint64_t)(int64_t)-ESTALE;
    if (pi.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-ENOENT;

    uint32_t uflags = (uint32_t)flags;
    int32_t sky_fd = -1;
    rc = ssfl_vfs->open(pi.rpath, uflags & kVfsFlagMask, &sky_fd);
    if (rc != 0) {
        if (ssfl_real_dir_exists(pi.rpath) == 0) {
            ssfl_fd_meta m;
            ssfl_memset(&m, 0, sizeof(m));
            m.is_dir = 1; m.sky_fd = -1; m.kind = SSFL_VK_REAL;
            ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
            int32_t lfd = -1;
            rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
            return rc < 0 ? (uint64_t)(int64_t)rc : (uint64_t)lfd;
        }
        return (uint64_t)(int64_t)(rc < 0 ? rc : -EIO);
    }
    ssfl_fd_meta m;
    ssfl_memset(&m, 0, sizeof(m));
    m.is_dir = 0; m.sky_fd = sky_fd; m.kind = SSFL_VK_REAL;
    ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
    int32_t lfd = -1;
    rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
    if (rc < 0) ssfl_vfs->close(sky_fd);
    return rc < 0 ? (uint64_t)(int64_t)rc : (uint64_t)lfd;
}

/* ==========================================================================
 * 统一分发入口（Organizer 接线到 eco 表对应编号）
 * ========================================================================== */

extern "C" uint64_t ssfl_ext_sec_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                          uint64_t a2, uint64_t a3, uint64_t a4,
                                          uint64_t a5)
{
    if (!ssfl_ready()) return (uint64_t)(int64_t)-ENOSYS;
    switch (nr) {
    case 317u: return seccomp_dispatch(a0, a1, a2);
    case 444u: return landlock_create(a0, a1, a2);
    case 445u: return landlock_add_rule(a0, a1, a2, a3);
    case 446u: return landlock_restrict(a0, a1);
    case 459u: return lsm_get_self_attr(a0, a1, a2, a3);
    case 460u: return lsm_set_self_attr(a0, a1, a2, a3);
    case 461u: return lsm_list_modules(a0, a1, a2);
    case 321u: return bpf_dispatch(a0, a1, a2);
    case 298u: return perf_open(a0, a1, a2, a3, a4);
    case 300u: return (uint64_t)(int64_t)-EOPNOTSUPP; /* fanotify_init */
    case 301u: return (uint64_t)(int64_t)-EOPNOTSUPP; /* fanotify_mark */
    case 303u: return name_to_handle_at(a0, a1, a2, a3, a4);
    case 304u: return open_by_handle_at(a0, a1, a2);
    default:   return (uint64_t)(int64_t)-ENOSYS;
    }
}
