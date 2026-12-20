// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL Linux 系统调用用户侧头文件。
 *
 * 提供两种入口：
 *   ssfl_linux_direct(nr, a0..a5)  按 Linux x86_64 寄存器约定直接 syscall；
 *   ssfl_linux_call(nr, a0..a5)    自动选择直连或 511 网关；
 *   ssfl_linux_gateway(nr, a0..a5) 强制走 511 网关（rax=511, rbx=nr）。
 *
 * 直连仅对动态槽 128..510 且不与 DOSVM(210..214)、selftest(200) 冲突的
 * Linux 号有效；其余低号与冲突号由网关转发，内核入口机制保持原样。 */
#ifndef _SSFL_LINUX_H_
#define _SSFL_LINUX_H_

#include <stdint.h>

/* Linux x86_64 系统调用号（与 unistd_64.h 对齐）。 */
#define SSFL_NR_read 0u
#define SSFL_NR_write 1u
#define SSFL_NR_open 2u
#define SSFL_NR_close 3u
#define SSFL_NR_stat 4u
#define SSFL_NR_fstat 5u
#define SSFL_NR_lstat 6u
#define SSFL_NR_poll 7u
#define SSFL_NR_lseek 8u
#define SSFL_NR_mmap 9u
#define SSFL_NR_mprotect 10u
#define SSFL_NR_munmap 11u
#define SSFL_NR_brk 12u
#define SSFL_NR_rt_sigaction 13u
#define SSFL_NR_rt_sigprocmask 14u
#define SSFL_NR_rt_sigreturn 15u
#define SSFL_NR_ioctl 16u
#define SSFL_NR_pread64 17u
#define SSFL_NR_pwrite64 18u
#define SSFL_NR_readv 19u
#define SSFL_NR_writev 20u
#define SSFL_NR_access 21u
#define SSFL_NR_pipe 22u
#define SSFL_NR_select 23u
#define SSFL_NR_sched_yield 24u
#define SSFL_NR_mremap 25u
#define SSFL_NR_msync 26u
#define SSFL_NR_mincore 27u
#define SSFL_NR_madvise 28u
#define SSFL_NR_shmget 29u
#define SSFL_NR_shmat 30u
#define SSFL_NR_shmctl 31u
#define SSFL_NR_dup 32u
#define SSFL_NR_dup2 33u
#define SSFL_NR_pause 34u
#define SSFL_NR_nanosleep 35u
#define SSFL_NR_getitimer 36u
#define SSFL_NR_alarm 37u
#define SSFL_NR_setitimer 38u
#define SSFL_NR_getpid 39u
#define SSFL_NR_sendfile 40u
#define SSFL_NR_socket 41u
#define SSFL_NR_connect 42u
#define SSFL_NR_accept 43u
#define SSFL_NR_sendto 44u
#define SSFL_NR_recvfrom 45u
#define SSFL_NR_sendmsg 46u
#define SSFL_NR_recvmsg 47u
#define SSFL_NR_shutdown 48u
#define SSFL_NR_bind 49u
#define SSFL_NR_listen 50u
#define SSFL_NR_getsockname 51u
#define SSFL_NR_getpeername 52u
#define SSFL_NR_socketpair 53u
#define SSFL_NR_setsockopt 54u
#define SSFL_NR_getsockopt 55u
#define SSFL_NR_clone 56u
#define SSFL_NR_fork 57u
#define SSFL_NR_vfork 58u
#define SSFL_NR_execve 59u
#define SSFL_NR_exit 60u
#define SSFL_NR_wait4 61u
#define SSFL_NR_kill 62u
#define SSFL_NR_uname 63u
#define SSFL_NR_semget 64u
#define SSFL_NR_semop 65u
#define SSFL_NR_semctl 66u
#define SSFL_NR_shmdt 67u
#define SSFL_NR_msgget 68u
#define SSFL_NR_msgsnd 69u
#define SSFL_NR_msgrcv 70u
#define SSFL_NR_msgctl 71u
#define SSFL_NR_fcntl 72u
#define SSFL_NR_flock 73u
#define SSFL_NR_fsync 74u
#define SSFL_NR_fdatasync 75u
#define SSFL_NR_truncate 76u
#define SSFL_NR_ftruncate 77u
#define SSFL_NR_getdents 78u
#define SSFL_NR_getcwd 79u
#define SSFL_NR_chdir 80u
#define SSFL_NR_fchdir 81u
#define SSFL_NR_rename 82u
#define SSFL_NR_mkdir 83u
#define SSFL_NR_rmdir 84u
#define SSFL_NR_creat 85u
#define SSFL_NR_link 86u
#define SSFL_NR_unlink 87u
#define SSFL_NR_symlink 88u
#define SSFL_NR_readlink 89u
#define SSFL_NR_chmod 90u
#define SSFL_NR_fchmod 91u
#define SSFL_NR_chown 92u
#define SSFL_NR_fchown 93u
#define SSFL_NR_lchown 94u
#define SSFL_NR_umask 95u
#define SSFL_NR_gettimeofday 96u
#define SSFL_NR_getrlimit 97u
#define SSFL_NR_getrusage 98u
#define SSFL_NR_sysinfo 99u
#define SSFL_NR_times 100u
#define SSFL_NR_ptrace 101u
#define SSFL_NR_getuid 102u
#define SSFL_NR_syslog 103u
#define SSFL_NR_getgid 104u
#define SSFL_NR_setuid 105u
#define SSFL_NR_setgid 106u
#define SSFL_NR_geteuid 107u
#define SSFL_NR_getegid 108u
#define SSFL_NR_setpgid 109u
#define SSFL_NR_getppid 110u
#define SSFL_NR_getpgrp 111u
#define SSFL_NR_setsid 112u
#define SSFL_NR_setreuid 113u
#define SSFL_NR_setregid 114u
#define SSFL_NR_getgroups 115u
#define SSFL_NR_setgroups 116u
#define SSFL_NR_setresuid 117u
#define SSFL_NR_getresuid 118u
#define SSFL_NR_setresgid 119u
#define SSFL_NR_getresgid 120u
#define SSFL_NR_getpgid 121u
#define SSFL_NR_setfsuid 122u
#define SSFL_NR_setfsgid 123u
#define SSFL_NR_getsid 124u
#define SSFL_NR_capget 125u
#define SSFL_NR_capset 126u
#define SSFL_NR_rt_sigpending 127u
#define SSFL_NR_rt_sigtimedwait 128u
#define SSFL_NR_rt_sigqueueinfo 129u
#define SSFL_NR_rt_sigsuspend 130u
#define SSFL_NR_sigaltstack 131u
#define SSFL_NR_utime 132u
#define SSFL_NR_mknod 133u
#define SSFL_NR_uselib 134u
#define SSFL_NR_personality 135u
#define SSFL_NR_ustat 136u
#define SSFL_NR_statfs 137u
#define SSFL_NR_fstatfs 138u
#define SSFL_NR_sysfs 139u
#define SSFL_NR_getpriority 140u
#define SSFL_NR_setpriority 141u
#define SSFL_NR_sched_setparam 142u
#define SSFL_NR_sched_getparam 143u
#define SSFL_NR_sched_setscheduler 144u
#define SSFL_NR_sched_getscheduler 145u
#define SSFL_NR_sched_get_priority_max 146u
#define SSFL_NR_sched_get_priority_min 147u
#define SSFL_NR_sched_rr_get_interval 148u
#define SSFL_NR_mlock 149u
#define SSFL_NR_munlock 150u
#define SSFL_NR_mlockall 151u
#define SSFL_NR_munlockall 152u
#define SSFL_NR_vhangup 153u
#define SSFL_NR_modify_ldt 154u
#define SSFL_NR_pivot_root 155u
#define SSFL_NR__sysctl 156u
#define SSFL_NR_prctl 157u
#define SSFL_NR_arch_prctl 158u
#define SSFL_NR_adjtimex 159u
#define SSFL_NR_setrlimit 160u
#define SSFL_NR_chroot 161u
#define SSFL_NR_sync 162u
#define SSFL_NR_acct 163u
#define SSFL_NR_settimeofday 164u
#define SSFL_NR_mount 165u
#define SSFL_NR_umount2 166u
#define SSFL_NR_swapon 167u
#define SSFL_NR_swapoff 168u
#define SSFL_NR_reboot 169u
#define SSFL_NR_sethostname 170u
#define SSFL_NR_setdomainname 171u
#define SSFL_NR_iopl 172u
#define SSFL_NR_ioperm 173u
#define SSFL_NR_create_module 174u
#define SSFL_NR_init_module 175u
#define SSFL_NR_delete_module 176u
#define SSFL_NR_get_kernel_syms 177u
#define SSFL_NR_query_module 178u
#define SSFL_NR_quotactl 179u
#define SSFL_NR_nfsservctl 180u
#define SSFL_NR_getpmsg 181u
#define SSFL_NR_putpmsg 182u
#define SSFL_NR_afs_syscall 183u
#define SSFL_NR_tuxcall 184u
#define SSFL_NR_security 185u
#define SSFL_NR_gettid 186u
#define SSFL_NR_readahead 187u
#define SSFL_NR_setxattr 188u
#define SSFL_NR_lsetxattr 189u
#define SSFL_NR_fsetxattr 190u
#define SSFL_NR_getxattr 191u
#define SSFL_NR_lgetxattr 192u
#define SSFL_NR_fgetxattr 193u
#define SSFL_NR_listxattr 194u
#define SSFL_NR_llistxattr 195u
#define SSFL_NR_flistxattr 196u
#define SSFL_NR_removexattr 197u
#define SSFL_NR_lremovexattr 198u
#define SSFL_NR_fremovexattr 199u
#define SSFL_NR_tkill 200u
#define SSFL_NR_time 201u
#define SSFL_NR_futex 202u
#define SSFL_NR_sched_setaffinity 203u
#define SSFL_NR_sched_getaffinity 204u
#define SSFL_NR_set_thread_area 205u
#define SSFL_NR_io_setup 206u
#define SSFL_NR_io_destroy 207u
#define SSFL_NR_io_getevents 208u
#define SSFL_NR_io_submit 209u
#define SSFL_NR_io_cancel 210u
#define SSFL_NR_get_thread_area 211u
#define SSFL_NR_lookup_dcookie 212u
#define SSFL_NR_epoll_create 213u
#define SSFL_NR_epoll_ctl_old 214u
#define SSFL_NR_epoll_wait_old 215u
#define SSFL_NR_remap_file_pages 216u
#define SSFL_NR_getdents64 217u
#define SSFL_NR_set_tid_address 218u
#define SSFL_NR_restart_syscall 219u
#define SSFL_NR_semtimedop 220u
#define SSFL_NR_fadvise64 221u
#define SSFL_NR_timer_create 222u
#define SSFL_NR_timer_settime 223u
#define SSFL_NR_timer_gettime 224u
#define SSFL_NR_timer_getoverrun 225u
#define SSFL_NR_timer_delete 226u
#define SSFL_NR_clock_settime 227u
#define SSFL_NR_clock_gettime 228u
#define SSFL_NR_clock_getres 229u
#define SSFL_NR_clock_nanosleep 230u
#define SSFL_NR_exit_group 231u
#define SSFL_NR_epoll_wait 232u
#define SSFL_NR_epoll_ctl 233u
#define SSFL_NR_tgkill 234u
#define SSFL_NR_utimes 235u
#define SSFL_NR_vserver 236u
#define SSFL_NR_mbind 237u
#define SSFL_NR_set_mempolicy 238u
#define SSFL_NR_get_mempolicy 239u
#define SSFL_NR_mq_open 240u
#define SSFL_NR_mq_unlink 241u
#define SSFL_NR_mq_timedsend 242u
#define SSFL_NR_mq_timedreceive 243u
#define SSFL_NR_mq_notify 244u
#define SSFL_NR_mq_getsetattr 245u
#define SSFL_NR_kexec_load 246u
#define SSFL_NR_waitid 247u
#define SSFL_NR_add_key 248u
#define SSFL_NR_request_key 249u
#define SSFL_NR_keyctl 250u
#define SSFL_NR_ioprio_set 251u
#define SSFL_NR_ioprio_get 252u
#define SSFL_NR_inotify_init 253u
#define SSFL_NR_inotify_add_watch 254u
#define SSFL_NR_inotify_rm_watch 255u
#define SSFL_NR_migrate_pages 256u
#define SSFL_NR_openat 257u
#define SSFL_NR_mkdirat 258u
#define SSFL_NR_mknodat 259u
#define SSFL_NR_fchownat 260u
#define SSFL_NR_futimesat 261u
#define SSFL_NR_newfstatat 262u
#define SSFL_NR_unlinkat 263u
#define SSFL_NR_renameat 264u
#define SSFL_NR_linkat 265u
#define SSFL_NR_symlinkat 266u
#define SSFL_NR_readlinkat 267u
#define SSFL_NR_fchmodat 268u
#define SSFL_NR_faccessat 269u
#define SSFL_NR_pselect6 270u
#define SSFL_NR_ppoll 271u
#define SSFL_NR_unshare 272u
#define SSFL_NR_set_robust_list 273u
#define SSFL_NR_get_robust_list 274u
#define SSFL_NR_splice 275u
#define SSFL_NR_tee 276u
#define SSFL_NR_sync_file_range 277u
#define SSFL_NR_vmsplice 278u
#define SSFL_NR_move_pages 279u
#define SSFL_NR_utimensat 280u
#define SSFL_NR_epoll_pwait 281u
#define SSFL_NR_signalfd 282u
#define SSFL_NR_timerfd_create 283u
#define SSFL_NR_eventfd 284u
#define SSFL_NR_fallocate 285u
#define SSFL_NR_timerfd_settime 286u
#define SSFL_NR_timerfd_gettime 287u
#define SSFL_NR_accept4 288u
#define SSFL_NR_signalfd4 289u
#define SSFL_NR_eventfd2 290u
#define SSFL_NR_epoll_create1 291u
#define SSFL_NR_dup3 292u
#define SSFL_NR_pipe2 293u
#define SSFL_NR_inotify_init1 294u
#define SSFL_NR_preadv 295u
#define SSFL_NR_pwritev 296u
#define SSFL_NR_rt_tgsigqueueinfo 297u
#define SSFL_NR_perf_event_open 298u
#define SSFL_NR_recvmmsg 299u
#define SSFL_NR_fanotify_init 300u
#define SSFL_NR_fanotify_mark 301u
#define SSFL_NR_prlimit64 302u
#define SSFL_NR_name_to_handle_at 303u
#define SSFL_NR_open_by_handle_at 304u
#define SSFL_NR_clock_adjtime 305u
#define SSFL_NR_syncfs 306u
#define SSFL_NR_sendmmsg 307u
#define SSFL_NR_setns 308u
#define SSFL_NR_getcpu 309u
#define SSFL_NR_process_vm_readv 310u
#define SSFL_NR_process_vm_writev 311u
#define SSFL_NR_kcmp 312u
#define SSFL_NR_finit_module 313u
#define SSFL_NR_sched_setattr 314u
#define SSFL_NR_sched_getattr 315u
#define SSFL_NR_renameat2 316u
#define SSFL_NR_seccomp 317u
#define SSFL_NR_getrandom 318u
#define SSFL_NR_memfd_create 319u
#define SSFL_NR_kexec_file_load 320u
#define SSFL_NR_bpf 321u
#define SSFL_NR_execveat 322u
#define SSFL_NR_userfaultfd 323u
#define SSFL_NR_membarrier 324u
#define SSFL_NR_mlock2 325u
#define SSFL_NR_copy_file_range 326u
#define SSFL_NR_preadv2 327u
#define SSFL_NR_pwritev2 328u
#define SSFL_NR_pkey_mprotect 329u
#define SSFL_NR_pkey_alloc 330u
#define SSFL_NR_pkey_free 331u
#define SSFL_NR_statx 332u
#define SSFL_NR_io_pgetevents 333u
#define SSFL_NR_rseq 334u
#define SSFL_NR_pidfd_send_signal 424u
#define SSFL_NR_io_uring_setup 425u
#define SSFL_NR_io_uring_enter 426u
#define SSFL_NR_io_uring_register 427u
#define SSFL_NR_open_tree 428u
#define SSFL_NR_move_mount 429u
#define SSFL_NR_fsopen 430u
#define SSFL_NR_fsconfig 431u
#define SSFL_NR_fsmount 432u
#define SSFL_NR_fspick 433u
#define SSFL_NR_pidfd_open 434u
#define SSFL_NR_clone3 435u
#define SSFL_NR_close_range 436u
#define SSFL_NR_openat2 437u
#define SSFL_NR_pidfd_getfd 438u
#define SSFL_NR_faccessat2 439u
#define SSFL_NR_process_madvise 440u
#define SSFL_NR_epoll_pwait2 441u
#define SSFL_NR_mount_setattr 442u
#define SSFL_NR_quotactl_fd 443u
#define SSFL_NR_landlock_create_ruleset 444u
#define SSFL_NR_landlock_add_rule 445u
#define SSFL_NR_landlock_restrict_self 446u
#define SSFL_NR_memfd_secret 447u
#define SSFL_NR_process_mrelease 448u
#define SSFL_NR_futex_waitv 449u
#define SSFL_NR_set_mempolicy_home_node 450u
#define SSFL_NR_cachestat 451u
#define SSFL_NR_fchmodat2 452u
#define SSFL_NR_map_shadow_stack 453u
#define SSFL_NR_futex_wake 454u
#define SSFL_NR_futex_wait 455u
#define SSFL_NR_futex_requeue 456u
#define SSFL_NR_statmount 457u
#define SSFL_NR_listmount 458u
#define SSFL_NR_lsm_get_self_attr 459u
#define SSFL_NR_lsm_set_self_attr 460u
#define SSFL_NR_lsm_list_modules 461u

static inline uint64_t ssfl_linux_direct(uint64_t nr, uint64_t a0,
                                        uint64_t a1, uint64_t a2,
                                        uint64_t a3, uint64_t a4,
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
    return rax;
}

static inline uint64_t ssfl_linux_gateway(uint64_t nr, uint64_t a0,
                                         uint64_t a1, uint64_t a2,
                                         uint64_t a3, uint64_t a4,
                                         uint64_t a5)
{
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8  __asm__("r8")  = a4;
    register uint64_t r9  __asm__("r9")  = a5;
    register uint64_t rbx __asm__("rbx") = nr;
    register uint64_t rax __asm__("rax") = 511u;
    __asm__ volatile("syscall"
        : "+a"(rax)
        : "b"(rbx), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return rax;
}

/* 推荐入口：高号直连；低号、200、210..214、511 走网关。 */
static inline uint64_t ssfl_linux_call(uint64_t nr, uint64_t a0,
                                      uint64_t a1, uint64_t a2,
                                      uint64_t a3, uint64_t a4,
                                      uint64_t a5)
{
    if (nr >= 128u && nr <= 510u && nr != 200u &&
        !(nr >= 210u && nr <= 214u))
        return ssfl_linux_direct(nr, a0, a1, a2, a3, a4, a5);
    return ssfl_linux_gateway(nr, a0, a1, a2, a3, a4, a5);
}

/* 进程描述符 eco 编号：
 *   0 = Skyline 原生系统调用表；1 = Linux 兼容索引（本模块注册）。
 * 切换入口是 Skyline 固定保留槽 33（SYSCALL_ECO）：
 *   a0=0 GET，a0=1 SET(a1=eco)，a0=2 QUERY(a1=eco)。
 * 注意：切到 eco=1 后 rax 按 Linux 调用号解释，不能再调用 33（那是 dup2）。 */
#define SSFL_ECO_NATIVE 0u
#define SSFL_ECO_LINUX  1u
#define SSFL_SKY_NR_ECO 33u

static inline uint64_t ssfl_eco_get(void)
{
    return ssfl_linux_direct(SSFL_SKY_NR_ECO, 0u, 0u, 0u, 0u, 0u, 0u);
}

static inline uint64_t ssfl_eco_set(uint32_t eco)
{
    return ssfl_linux_direct(SSFL_SKY_NR_ECO, 1u, (uint64_t)eco,
                             0u, 0u, 0u, 0u);
}

#endif
