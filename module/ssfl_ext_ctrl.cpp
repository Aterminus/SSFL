// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 系统控制 / 挂载 / 模块 / 审计类系统调用扩展实现。
 *
 * 本单元只实现任务归属内的调用号；统一入口 ssfl_ext_ctrl_dispatch 由
 * 组织者后续接线到 eco=1 二维表（entries.cpp / syscall_table.cpp 不在本单元
 * 改动范围）。状态与内核契约的对应关系在各条目注释中诚实标注：
 *   - 165/166 经 kernel.fs.vfs 契约的 mount()/umount() 切换真实挂载表；
 *   - 155/161 在 SSFL 虚拟路径层按进程记录根目录视图；根约束由 vfs.cpp 的
 *     resolve_info 经 ssfl_ext_ctrl_get_root 读取并做越界拒绝；
 *   - 其余编号在内核未导出对应子系统/上下文时返回真实 errno，不做固定假成功。
 *
 * 进程生命周期：ssfl_ext_ctrl_on_exit / ssfl_ext_ctrl_on_fork 供进程退出/
 * fork 钩子接线（与 ssfl_ext_proc_on_exit/on_fork 同一调用点）；未接线前，
 * 读取路径以 proc_state 指针做代际校验，退出后陈旧槽位惰性清理。
 */
#include "ssfl_internal.h"

namespace {

/* Linux mount(2) flags（仅列出与本实现判定相关的位）。 */
constexpr uint64_t kMsRemount     = 1u << 5;
constexpr uint64_t kMsBind        = 1u << 12;
constexpr uint64_t kMsMove        = 1u << 13;
constexpr uint64_t kMsRec         = 1u << 14;
constexpr uint64_t kMsShared      = 1u << 17;
constexpr uint64_t kMsPrivate     = 1u << 18;
constexpr uint64_t kMsSlave       = 1u << 19;
constexpr uint64_t kMsUnbindable  = 1u << 20;
/* 当前契约不支持的挂载语义：重挂、绑定、移动、递归传播、共享/私有/从属/不可绑定。 */
constexpr uint64_t kMsUnsupported = kMsRemount | kMsBind | kMsMove | kMsRec |
                                    kMsShared | kMsPrivate | kMsSlave |
                                    kMsUnbindable;

/* umount2(2) flags。 */
constexpr uint64_t kMntForce   = 1u;
constexpr uint64_t kMntDetach  = 2u;
constexpr uint64_t kMntExpire   = 4u;
constexpr uint64_t kUmntUnsupported = kMntForce | kMntDetach | kMntExpire;

/* reboot(2) 命令字与魔数（Linux x86_64）。 */
constexpr uint64_t kRebootMagic1  = 0xfee1deadu;
constexpr uint64_t kRebootRestart    = 0x01234567u;
constexpr uint64_t kRebootHalt        = 0xcdef0123u;
constexpr uint64_t kRebootPowerOff    = 0x4321fedcu;
constexpr uint64_t kRebootRestart2   = 0xa1233456u;
constexpr uint64_t kRebootKexec      = 0x4567fedcu;
constexpr uint64_t kRebootSuspend     = 0xd001fce2u;
constexpr uint64_t kRebootCadOn       = 0x89abcdefu;
constexpr uint64_t kRebootCadOff     = 0x9abcdef0u;

struct ext_ctrl_slot {
    int32_t used;
    int32_t pid;
    /* 记录槽位对应的 proc_state 指针，作为 pid 代际身份；进程退出后槽位惰性清理，
     * pid 被复用时若指针不一致则视为陈旧记录。 */
    ssfl_proc_state *proc_ref;
    char root[kPathMax]; /* 记录的虚拟根路径；空串 = 缺省 "/" */
};

ext_ctrl_slot g_ext[kMaxProc];

static inline uint64_t ext_rc(int64_t e)
{
    return (uint64_t)e;
}

/* 当前进程是否 root（euid==0）；凭据桥接不可用时退回本地状态。 */
static bool ext_is_root(void)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return false;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    bool root = p && p->euid == 0u;
    ssfl_unlock(fl);
    return root;
}

/* 调用方持有 g_lock。按 pid 查槽；create 时绑定当前 proc_state 身份。 */
static ext_ctrl_slot *ext_find_locked(int32_t pid, bool create)
{
    if (pid < 0) return nullptr;
    ext_ctrl_slot *free_slot = nullptr;
    for (int32_t i = 0; i < kMaxProc; i++) {
        if (g_ext[i].used && g_ext[i].pid == pid) return &g_ext[i];
        if (!g_ext[i].used && !free_slot) free_slot = &g_ext[i];
    }
    if (!create || !free_slot) return nullptr;
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    free_slot->pid = pid;
    free_slot->proc_ref = p;
    return free_slot;
}

/* 调用方持有 g_lock。返回经代际校验有效的槽位；无效则惰性清理并返回空。 */
static ext_ctrl_slot *ext_live_locked(int32_t pid)
{
    if (pid < 0) return nullptr;
    for (int32_t i = 0; i < kMaxProc; i++) {
        if (!g_ext[i].used || g_ext[i].pid != pid) continue;
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        if (!p || p != g_ext[i].proc_ref) {
            ssfl_memset(&g_ext[i], 0, sizeof(g_ext[i]));
            return nullptr;
        }
        return &g_ext[i];
    }
    return nullptr;
}

static int32_t ext_cstr(char *dst, uint32_t cap, uint64_t uptr, bool allow_null)
{
    if (uptr == 0) {
        if (allow_null) { dst[0] = '\0'; return 0; }
        return -EFAULT;
    }
    return ssfl_user_cstr(dst, cap, uptr);
}

/* 解析用户路径并要求落点是目录（虚拟目录或真实目录均可）。 */
static int32_t ext_resolve_dir(uint64_t upath, ssfl_path_info *pi)
{
    int32_t rc = ssfl_resolve_info(upath, kAT_FDCWD, pi);
    if (rc < 0) return rc;
    if (pi->kind == SSFL_VK_VDIR) return 0;
    if (pi->kind == SSFL_VK_REAL) {
        if (ssfl_real_dir_exists(pi->rpath) != 0) return -ENOTDIR;
        return 0;
    }
    return -ENOTDIR;
}

/* ------------------------------------------------------------------------ */
/* 165 mount / 166 umount2：转发到 kernel.fs.vfs 契约的挂载表操作。         */
/* 契约 mount(dev_name, mount_point, wpart) 按已注册 MOUNTABLE 实现尝试；   */
/* 本层不解析 fstype，也不维护第二份挂载树。                                */
/* ------------------------------------------------------------------------ */
static uint64_t ext_mount(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                          uint64_t a4)
{
    (void)a4; /* 挂载数据块：契约 v1 不接收 */
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (!ssfl_vfs || !ssfl_vfs->mount) return ext_rc(-EOPNOTSUPP);

    char src[kPathMax], tgt[kPathMax], fstype[kPathMax];
    int32_t rc = ext_cstr(src, sizeof(src), a0, true);
    if (rc < 0) return ext_rc(rc);
    rc = ext_cstr(tgt, sizeof(tgt), a1, false);
    if (rc < 0) return ext_rc(rc);
    rc = ext_cstr(fstype, sizeof(fstype), a2, true);
    if (rc < 0) return ext_rc(rc);
    (void)fstype; /* 契约 v1 的 mount() 不按 fstype 选择后端 */

    ssfl_path_info pi;
    rc = ext_resolve_dir(a1, &pi);
    if (rc < 0) return ext_rc(rc);
    if (a3 & kMsUnsupported) return ext_rc(-EOPNOTSUPP);

    rc = ssfl_vfs->mount(src, pi.rpath, 0u);
    if (rc < 0) return ext_rc(rc);
    return 0;
}

static uint64_t ext_umount2(uint64_t a0, uint64_t a1)
{
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (!ssfl_vfs || !ssfl_vfs->umount) return ext_rc(-EOPNOTSUPP);

    ssfl_path_info pi;
    int32_t rc = ext_resolve_dir(a0, &pi);
    if (rc < 0) return ext_rc(rc);
    if (a1 & kUmntUnsupported) return ext_rc(-EOPNOTSUPP);

    rc = ssfl_vfs->umount(pi.rpath);
    if (rc < 0) return ext_rc(rc);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* 155 pivot_root / 161 chroot：按进程记录虚拟根视图。记录的 vpath 由
 * ssfl_resolve_info 经 ssfl_ext_ctrl_get_root 读取：绝对路径基于该根拼接，
 * 规范化后做前缀边界校验，逃逸到根外的路径拒绝（EACCES）。
 * 局限：fchdir/已打开 fd 不受路径层约束（与 Linux 语义一致）；/proc/self/root
 * 符号链接尚未生成。
 * ------------------------------------------------------------------------ */
static uint64_t ext_pivot_root(uint64_t a0, uint64_t a1)
{
    if (!ext_is_root()) return ext_rc(-EPERM);
    ssfl_path_info npi, opi;
    int32_t rc = ext_resolve_dir(a0, &npi);
    if (rc < 0) return ext_rc(rc);
    rc = ext_resolve_dir(a1, &opi);
    if (rc < 0) return ext_rc(rc);
    if (ssfl_streq(npi.vpath, opi.vpath)) return ext_rc(-EINVAL);

    int32_t pid = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    ext_ctrl_slot *s = ext_find_locked(pid, true);
    if (!s) { ssfl_unlock(fl); return ext_rc(-ENFILE); }
    ssfl_strcpy_cap(s->root, sizeof(s->root), npi.vpath);
    ssfl_unlock(fl);
    return 0;
}

static uint64_t ext_chroot(uint64_t a0)
{
    if (!ext_is_root()) return ext_rc(-EPERM);
    ssfl_path_info pi;
    int32_t rc = ext_resolve_dir(a0, &pi);
    if (rc < 0) return ext_rc(rc);

    int32_t pid = ssfl_cur_pid();
    uint64_t fl = ssfl_lock();
    ext_ctrl_slot *s = ext_find_locked(pid, true);
    if (!s) { ssfl_unlock(fl); return ext_rc(-ENFILE); }
    ssfl_strcpy_cap(s->root, sizeof(s->root), pi.vpath);
    ssfl_unlock(fl);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* 169 reboot：内核未导出重启/关机动作。ACPI 契约（kernel.acpi.v1）明确不    */
/* 提供唤醒/电源管理动作；导出表中也无 reboot/poweroff 符号。校验魔数与命令字 */
/* 后诚实受限，不执行任何重启路径。                                          */
/* ------------------------------------------------------------------------ */
static uint64_t ext_reboot(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    (void)a1; (void)a3;
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (a0 != kRebootMagic1) return ext_rc(-EINVAL);
    switch (a2) {
    case kRebootRestart: case kRebootHalt: case kRebootPowerOff:
    case kRebootRestart2: case kRebootKexec: case kRebootSuspend:
    case kRebootCadOn: case kRebootCadOff:
        return ext_rc(-EOPNOTSUPP);
    default:
        return ext_rc(-EINVAL);
    }
}

/* ------------------------------------------------------------------------ */
/* 167 swapon / 168 swapoff：无交换条子系统。sysinfo 的 totalswap/freeswap   */
/* 恒为 0，VMM 契约未导出换出/换入后端；路径存在性校验后诚实受限。           */
/* ------------------------------------------------------------------------ */
static uint64_t ext_swapon(uint64_t a0, uint64_t a1, bool on)
{
    (void)a1; (void)on;
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (a0 == 0) return ext_rc(-EFAULT);
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(a0, kAT_FDCWD, &pi);
    if (rc < 0) return ext_rc(rc);
    return ext_rc(-EOPNOTSUPP);
}

/* ------------------------------------------------------------------------ */
/* 175 init_module / 176 delete_module / 313 finit_module：模块加载治理。   */
/* 内核 kmod 加载器（kdll inject/eject）经 kernel.dynlink.v1 提供，但：      */
/*   1. SSFL 清单未申请 KMOD_CAP_MODULE_LOAD/UNLOAD，治理层拒绝注入/弹出；   */
/*   2. 无用户态 .ko 镜像读取/校验桥接；                                     */
/*   3. init_module 语义的 Linux ELF 模块与本系统 ET_REL kmod 格式不一致。    */
/* 因此保持受限，参数只做空指针/区间校验。                                    */
/* ------------------------------------------------------------------------ */
static uint64_t ext_init_module(uint64_t a0, uint64_t a1, uint64_t a2)
{
    (void)a2;
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (a0 == 0 || a1 == 0) return ext_rc(-EFAULT);
    return ext_rc(-EOPNOTSUPP);
}

static uint64_t ext_delete_module(uint64_t a0, uint64_t a1)
{
    (void)a1;
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (a0 == 0) return ext_rc(-EFAULT);
    return ext_rc(-EOPNOTSUPP);
}

static uint64_t ext_finit_module(uint64_t a0, uint64_t a1, uint64_t a2)
{
    (void)a0; (void)a1; (void)a2;
    if (!ext_is_root()) return ext_rc(-EPERM);
    return ext_rc(-EOPNOTSUPP);
}

/* 246 kexec_load / 320 kexec_file_load：无 kexec 引导加载子系统。 */
static uint64_t ext_kexec_load(uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3)
{
    (void)a0; (void)a1; (void)a2; (void)a3;
    if (!ext_is_root()) return ext_rc(-EPERM);
    return ext_rc(-EOPNOTSUPP);
}

static uint64_t ext_kexec_file_load(uint64_t a0, uint64_t a1, uint64_t a2,
                                    uint64_t a3)
{
    (void)a0; (void)a1; (void)a2; (void)a3;
    if (!ext_is_root()) return ext_rc(-EPERM);
    return ext_rc(-EOPNOTSUPP);
}

/* 179 quotactl / 443 quotactl_fd：无磁盘配额子系统，VFS 上无配额结构。 */
static uint64_t ext_quotactl(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    (void)a0; (void)a1; (void)a2; (void)a3;
    if (!ext_is_root()) return ext_rc(-EPERM);
    return ext_rc(-EOPNOTSUPP);
}

static uint64_t ext_quotactl_fd(uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3)
{
    (void)a0; (void)a1; (void)a2; (void)a3;
    if (!ext_is_root()) return ext_rc(-EPERM);
    return ext_rc(-EOPNOTSUPP);
}

/* ------------------------------------------------------------------------ */
/* 172 iopl / 173 ioperm：VMM 契约未暴露用户态 I/O 特权上下文（无 TSS       */
/* I/O 位图 / IOPL 座位可由模块编程）。区间做合法校验后诚实受限。            */
/* ------------------------------------------------------------------------ */
static uint64_t ext_iopl(uint64_t a0)
{
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (a0 > 3u) return ext_rc(-EINVAL);
    return ext_rc(-EOPNOTSUPP);
}

static uint64_t ext_ioperm(uint64_t a0, uint64_t a1, uint64_t a2)
{
    (void)a2;
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (a0 > 65535u || a1 > 65535u || a0 + a1 > 65535u) return ext_rc(-EINVAL);
    return ext_rc(-EOPNOTSUPP);
}

/* 154 modify_ldt：VMM 未暴露用户态 LDT；cmd 越界返 EINVAL，否则 EOPNOTSUPP。 */
static uint64_t ext_modify_ldt(uint64_t a0, uint64_t a1, uint64_t a2)
{
    (void)a1; (void)a2;
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (a0 > 2u) return ext_rc(-EINVAL);
    return ext_rc(-EOPNOTSUPP);
}

/* 153 vhangup：proc_t 无控制终端字段，SSFL fd 类型集合中无 tty 节点。 */
static uint64_t ext_vhangup(void)
{
    if (!ext_is_root()) return ext_rc(-EPERM);
    return ext_rc(-EOPNOTSUPP);
}

/* 163 acct：无进程记账记录生产者（无退出记账钩子落盘），开关无法产生记录。 */
static uint64_t ext_acct(uint64_t a0)
{
    (void)a0;
    if (!ext_is_root()) return ext_rc(-EPERM);
    return ext_rc(-EOPNOTSUPP);
}

/* 219 restart_syscall：内核内部重启动调用；SSFL 信号路径不保存可重放的
 * 原始调用帧（ssfl_signal_post 仅回填 rax），无可接力的 syscall 记录。 */
static uint64_t ext_restart_syscall(void)
{
    return ext_rc(-ENOSYS);
}

/* 103 syslog：kprintf 仅出口到串口，内核契约未导出日志环缓冲读取通道。 */
static uint64_t ext_syslog(uint64_t a0, uint64_t a1, uint64_t a2)
{
    (void)a1; (void)a2;
    if (!ext_is_root()) return ext_rc(-EPERM);
    if (a0 > 10u) return ext_rc(-EINVAL);
    return ext_rc(-EOPNOTSUPP);
}

/* ------------------------------------------------------------------------ */
/* 428 open_tree / 429 move_mount / 442 mount_setattr：需要挂载树对象 FD。  */
/* SSFL fd 表无挂载树种类，内核 VFS 契约也未导出挂载树句柄，保持受限。       */
/* ------------------------------------------------------------------------ */
static uint64_t ext_open_tree(uint64_t a0, uint64_t a1, uint64_t a2)
{
    (void)a0; (void)a1; (void)a2;
    return ext_rc(-EOPNOTSUPP);
}

static uint64_t ext_move_mount(uint64_t a0, uint64_t a1, uint64_t a2,
                               uint64_t a3, uint64_t a4)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    return ext_rc(-EOPNOTSUPP);
}

static uint64_t ext_mount_setattr(uint64_t a0, uint64_t a1, uint64_t a2,
                                  uint64_t a3, uint64_t a4)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    return ext_rc(-EOPNOTSUPP);
}

/* 457 statmount：resolve() 可返回单条挂载信息，但 struct statmount 线布局
 * 未在 SSFL 落地；458 listmount：契约无挂载枚举操作。两者保持受限。 */
static uint64_t ext_statmount(uint64_t a0, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4;
    return ext_rc(-EOPNOTSUPP);
}

static uint64_t ext_listmount(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    (void)a0; (void)a1; (void)a2; (void)a3;
    return ext_rc(-EOPNOTSUPP);
}

} // namespace

/* ---- 供 vfs.cpp / 进程钩子调用的跨文件辅助 ---- */

/* 读取 pid 记录的虚拟根路径；空串表示缺省 "/"。代际校验失败时惰性清理。 */
extern "C" int32_t ssfl_ext_ctrl_get_root(int32_t pid, char *buf, uint32_t cap)
{
    if (!buf || cap == 0) return -EINVAL;
    buf[0] = '\0';
    if (pid < 0) return 0;
    uint64_t fl = ssfl_lock();
    ext_ctrl_slot *s = ext_live_locked(pid);
    if (s && s->root[0]) ssfl_strcpy_cap(buf, cap, s->root);
    ssfl_unlock(fl);
    return 0;
}

/* 进程退出钩子：清空该 pid 的根视图记录（供 exit 路径接线）。 */
extern "C" void ssfl_ext_ctrl_on_exit(int32_t pid)
{
    if (pid < 0) return;
    uint64_t fl = ssfl_lock();
    ext_ctrl_slot *s = ext_live_locked(pid);
    if (s) ssfl_memset(s, 0, sizeof(*s));
    ssfl_unlock(fl);
}

/* fork 钩子：子进程继承父进程根视图（供 fork/clone 路径接线）。 */
extern "C" void ssfl_ext_ctrl_on_fork(int32_t child, int32_t parent)
{
    if (child < 0 || parent < 0) return;
    uint64_t fl = ssfl_lock();
    ext_ctrl_slot *src = ext_live_locked(parent);
    ext_ctrl_slot *dst = ext_find_locked(child, true);
    if (dst && src) ssfl_strcpy_cap(dst->root, sizeof(dst->root), src->root);
    ssfl_unlock(fl);
}

extern "C" uint64_t ssfl_ext_ctrl_dispatch(uint32_t nr, uint64_t a0, uint64_t a1,
                                           uint64_t a2, uint64_t a3, uint64_t a4,
                                           uint64_t a5)
{
    if (!ssfl_ready()) return ext_rc(-ENOSYS);
    switch (nr) {
    case 103u: return ext_syslog(a0, a1, a2);
    case 153u: return ext_vhangup();
    case 154u: return ext_modify_ldt(a0, a1, a2);
    case 155u: return ext_pivot_root(a0, a1);
    case 161u: return ext_chroot(a0);
    case 163u: return ext_acct(a0);
    case 165u: return ext_mount(a0, a1, a2, a3, a4);
    case 166u: return ext_umount2(a0, a1);
    case 167u: return ext_swapon(a0, a1, true);
    case 168u: return ext_swapon(a0, a1, false);
    case 169u: return ext_reboot(a0, a1, a2, a3);
    case 172u: return ext_iopl(a0);
    case 173u: return ext_ioperm(a0, a1, a2);
    case 175u: return ext_init_module(a0, a1, a2);
    case 176u: return ext_delete_module(a0, a1);
    case 179u: return ext_quotactl(a0, a1, a2, a3);
    case 219u: return ext_restart_syscall();
    case 246u: return ext_kexec_load(a0, a1, a2, a3);
    case 313u: return ext_finit_module(a0, a1, a2);
    case 320u: return ext_kexec_file_load(a0, a1, a2, a3);
    case 428u: return ext_open_tree(a0, a1, a2);
    case 429u: return ext_move_mount(a0, a1, a2, a3, a4);
    case 442u: return ext_mount_setattr(a0, a1, a2, a3, a4);
    case 443u: return ext_quotactl_fd(a0, a1, a2, a3);
    case 457u: return ext_statmount(a0, a1, a2, a3, a4);
    case 458u: return ext_listmount(a0, a1, a2, a3);
    default: return ext_rc(-ENOSYS);
    }
}
