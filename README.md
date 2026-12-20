<!-- SPDX-FileCopyrightText: 2026 Yo-yo-ooo -->
<!-- SPDX-License-Identifier: MIT -->

# SSFL

SSFL 是 SkylineSystem 外挂的 Linux 系统调用兼容层，单独放在这个仓库里，许可为 MIT。它只以 `kernel.ssfl.linux` 模块的形式加载，不修改内核镜像、系统调用号和固定槽位表。

## 目录

```text
SSFL/
├── include/ssfl_linux.h          373 个 Linux 系统调用号常量和调用封装
├── module/ssfl_internal.h        分发器与直接槽表之间的接口
├── module/ssfl_linux.cpp         主模块、进程表、文件描述符表、管道表、虚拟文件地址层、分发器
├── module/ssfl_syscall_table.cpp 239 个动态槽的直接入口
├── tests/ssfl_probe.c            不依赖 libc 的用户态自检探针
├── Makefile
└── LICENSE
```

## 构建

在仓库根目录执行：

```sh
make
make check
```

产物是 `../kernel/bin-x86_64/modules/ssfl_linux.ko`。`make check` 检查 `.ko` 的分配段重定位，只允许 `R_X86_64_64`、`R_X86_64_PC32`、`R_X86_64_PLT32`、`R_X86_64_32`、`R_X86_64_32S`。

主仓库的 `make kernel` 会在 `SSFL/Makefile` 存在时顺带执行这里的构建；干净检出没有 `SSFL/` 目录时自动跳过。`modules-saf` 打包时会把 `kernel/bin-x86_64/modules/*.ko` 全部收进 `modules.saf`，不需要改打包脚本。

## 槽位划分

内核固定系统调用 0 到 31 保持原样，32 是 `sched_ctl` 调试槽，33 是 `SYSCALL_ECO` 调试槽，34 到 63 仍是未定义的保留固定槽，模块不能注册。动态命名空间是 128 到 511。

Linux x86_64 系统调用表一共 373 项。编号大于等于 128 的有 245 项，其中 239 项可以直接注册到动态槽；剩下 6 项避开已有占用：

- 200 留给启动后自检加载的 `vendor.demo.syscall`；
- 210 到 214 留给 DOSVM 的读、进入、阶段、按键、内存五个调用。

这 239 项由 `ssfl_syscall_table.cpp` 里的包装函数注册，日志里的 `direct_slots=239` 就是它们。低号 0 到 127 以及 200、210 到 214 共 134 项走 511 网关：用户态把 `rax` 设为 511，`rbx` 放 Linux 调用号，参数仍按 Linux 的 `rdi`、`rsi`、`rdx`、`r10`、`r8`、`r9` 传。网关从内核的 `syscall_frame_t` 里取 `rbx`，再交给同一个分发函数，所以直连槽和网关槽的行为一致。

`include/ssfl_linux.h` 给出 373 个 `SSFL_NR_*` 常量，以及三个调用入口：`ssfl_linux_direct` 强制走直连槽，`ssfl_linux_gateway` 强制走 511 网关，`ssfl_linux_call` 根据编号自动选择。

## eco 编号路由

进程描述符 `proc_t` 带一个 `eco` 字段，默认 0。0 按 Skyline 原生 `syscall_lists[]` 路由；1 按 Linux 兼容索引路由，分发器由本模块初始化时通过 `KmodEcoRegister` 绑定，所有者是 `kernel.ssfl.linux`。内核入口 `syscall_handler` 读取当前进程的 `eco`，非 0 时把原始 `syscall_frame_t` 交给对应分发器；`ssfl_eco_dispatch` 直接取 `frame->rax` 作为 Linux 调用号，因此进程切到 eco=1 后可以直接使用 Linux 原生调用号（`read=0`、`write=1`、`getpid=39` 等），不会再被 Skyline 固定槽 0 到 31 截走，也不必绕 511 网关。

切换入口是固定槽 33：`a0=0` 查询当前 eco，`a0=1, a1=eco` 设置，`a0=2, a1=eco` 查询编号是否可用。目标 eco 未注册时返回 `-ENOSYS`。`fork` 和 `sys_load` 创建的新进程继承父进程的 `eco`。`ssfl_linux.h` 里的 `ssfl_eco_get()` 和 `ssfl_eco_set()` 封装了这两个操作；它们只能在当前进程还是 eco=0 时使用，切到 eco=1 后 33 号按 Linux 的 `dup2` 解释，当前没有从 eco=1 切回 0 的入口。

## 实现内容

模块版本 `1.0.0`，清单名 `kernel.ssfl.linux`，依赖 `kernel.fs.vfs`、`kernel.fs.ext4`、`kernel.fs.fatfs`、`kernel.time.pit`、`kernel.time.rtc`、`kernel.syscall.proc`。用到的接口包括模块导入函数、VFS 契约、时间契约、`ext4_*` 与 `fatfs_*` 原始导出、内核已有导出符号，以及 `kernel.eco.v1` 契约里的 `KmodEcoRegister`。eco 注册和分发表是内核通用的生态编号机制，不是为 SSFL 写死的 Linux 分支，固定槽位编号和 `syscall_lists` 治理逻辑都没有改动。

启动日志会打印：

```text
[ssfl] kernel.ssfl.linux ready: direct_slots=239 gateway=511 eco=1 implemented=136
```

`implemented=136` 是分发分支里接入的 Linux 调用号数量，包含完整语义、简化语义和兼容桩。按功能分：

- 文件和目录：`open`、`openat`、`openat2`、`creat`、`read`、`write`、`pread64`、`pwrite64`、`readv`、`writev`、`lseek`、`close`、`dup`、`dup2`、`dup3`、`fcntl`、`fstat`、`stat`、`lstat`、`newfstatat`、`statx`、`access`、`faccessat`、`chdir`、`getcwd`、`fchdir`、`mkdir`、`mkdirat`、`getdents64`、`readlink`、`readlinkat`、`unlink`、`unlinkat`、`rmdir`、`rename`、`renameat`、`renameat2`、`link`、`linkat`、`symlink`、`symlinkat`、`truncate`、`ftruncate`、`chmod`、`fchmod`、`chown`、`fchown`、`lchown`、`utime`、`utimes`、`futimesat`、`utimensat`、`fsync`、`fdatasync`、`flock`、`fadvise64`。普通文件走 VFS 契约；目录枚举、元数据、删除、重命名和链接按挂载点文件系统类型自动切到 SkyExt4 或 SkyFAT 后端；标准流 0、1、2 是虚拟的：读 0 返回 0，写 1 和 2 走串口，关闭返回成功。
- 文件系统自动识别：进入目录、元数据、删除、重命名等路径前，模块先用 VFS 的 `resolve` 读取挂载点 `fstype`。`KMOD_VFS_FST_FATFS` 走 `fatfs_*` 原始导出，其余走 `ext4_*`。`stat` 系列从真实文件系统读 inode、链接数、权限位、大小、属主和时间，不再按路径哈希伪造；`lstat` 和带 `AT_SYMLINK_NOFOLLOW` 的 `newfstatat` 保留链接自身属性。`statx` 填充 256 字节布局，`openat2` 校验 24 字节 `open_how` 以及尾部零字节。
- 管道与进程间传递：`pipe`、`pipe2` 支持 `O_NONBLOCK` 和 `O_CLOEXEC`，全局 8 条管道、每条 4 KiB 环形缓冲，读写端各有引用计数；读端在写端全关后读到 EOF（缓冲排空之后才返回 0），写端在无读者时返回 `-EPIPE`，非阻塞空读写返回 `-EAGAIN`。`close` 减引用，`dup` 和 `fork` 增引用。
- 进程与身份：`getpid`、`gettid`、`getppid`、`getpgrp`、`getpgid`、`getsid`、`setpgid`、`setsid`、`getuid`、`geteuid`、`getgid`、`getegid`、`setuid`、`setgid`、`setreuid`、`setregid`、`setresuid`、`setresgid`、`getresuid`、`getresgid`、`getgroups`、`setgroups`、`setfsuid`、`setfsgid`、`fork`、`vfork`、`clone`、`execve`、`exit`、`exit_group`、`wait4`、`kill`、`tgkill`、`tkill`、`pause`、`alarm`、`getitimer`。身份类调用统一返回 0 或空组；`kill` 系列只处理发给自己的信号；`fork` 使用内核已有的 `Schedule::ForkProcess` 和 `Schedule::ForkThread`，同时把父进程的 SSFL 逻辑描述符、工作目录、umask 和管道引用复制到子进程；`clone` 在未带 `CLONE_VM` 时退回 `fork`；`execve` 调用内核 `sys_load` 和 `sys_launch` 加载新程序并等待退出，仅对可信进程开放。
- 虚拟文件地址层：每个进程有独立的虚拟命名空间，路径在进入文件操作前统一规范化和分类。`/` 是虚拟根目录，列出 `mp`、`dev`、`proc`、`tmp`；`/mp/...` 映射到真实 VFS 挂载点；`/tmp/...` 映射到真实目录 `/mp/.ssfl_tmp/...`，第一次使用 `/tmp` 时自动创建这个备份目录；`/dev` 提供 `null`、`zero`、`urandom` 和 `random`，其中 `null` 写丢弃、读返回 0，`zero` 读返回全零，`urandom` 从 `KmodSeatRandomFill` 取随机数；`/proc/self` 提供 `fd` 目录和 `cwd` 符号链接，`/proc/self/fd/N` 是当前进程描述符的符号链接，`readlink` 返回目标虚拟路径，`open` 复制目标描述符状态，普通文件共享同一个 VFS 句柄。虚拟目录的 `getdents64` 按索引动态生成目录项，同样支持小缓冲续读。真实 ext4 下的符号链接、硬链接、删除和重命名都经过这一层路径转换。命名空间外的路径返回 `-ENOENT`。
- 内存：`mmap`、`munmap`、`mremap`、`mprotect`、`brk`、`msync`、`mincore`、`madvise`。匿名映射用 `VMM::Alloc` 加 VMA 登记实现；文件映射把文件内容预读进匿名页，目前不写回；`mremap` 支持扩大和缩小，扩大时分配新页复制旧内容；`brk` 第一次调用分配 1 MiB 堆场，之后在区间内伸缩。
- 时间、随机数与系统信息：`clock_gettime`、`clock_getres`、`clock_nanosleep`、`nanosleep`、`gettimeofday`、`times`、`sysinfo`、`getrusage`、`uname`、`getrandom`、`getcpu`。单调时钟和实时秒数来自时间契约，随机数来自 `KmodSeatRandomFill`。`uname` 返回 `Skyline` 和 `x86_64`。
- 调度与线程杂项：`sched_yield`、`sched_getaffinity`、`sched_setaffinity`、`sched_getparam`、`sched_setparam`、`sched_getscheduler`、`sched_setscheduler`、`sched_get_priority_max`、`sched_get_priority_min`、`sched_rr_get_interval`、`getrlimit`、`setrlimit`、`prlimit64`、`prctl`、`arch_prctl`、`set_tid_address`、`set_robust_list`、`sigaltstack`、`rt_sigaction`、`rt_sigprocmask`、`rt_sigpending`、`personality`、`setpriority`、`getpriority`、`umask`、`futex`。`arch_prctl` 支持读写 `FS_BASE`，会同时更新 MSR 和线程的 `fs` 字段。
- 生态编号路由：模块初始化时调用 `KmodEcoRegister(1, "kernel.ssfl.linux", ssfl_eco_dispatch)` 绑定 eco=1；分发器直接以 `frame->rax` 作为 Linux 调用号进入 `ssfl_dispatch`。原有 239 个动态直连槽和 511 网关继续保留，方便仍处于 eco=0 的进程调用。

## 已知边界

这些不是遗漏的隐藏项，写在这里方便对照：

- `io_uring_setup`、`socket` 以及套接字相关调用仍返回 `-ENOSYS`，`ioctl` 返回 `-ENOTTY`。虚拟命名空间外没有 `/etc`、`/home`、`/bin` 等其他顶层路径，访问它们返回 `-ENOENT`。`/dev` 只有三个设备文件和 `random` 别名，没有终端和套接字；`/proc` 只有 `self`、`self/fd`、`self/cwd`，`/proc/self/fd` 只列出 3 号及以上的已打开描述符，标准流 0、1、2 不在枚举结果里。
- `/tmp` 的真实内容放在 `/mp/.ssfl_tmp`，会出现在 `/mp` 的目录枚举里；该目录在首次访问 `/tmp` 时创建，QEMU 测试使用 `-snapshot` 时不会写回原盘。
- 文件映射的 `mmap` 只把内容读进匿名页，写入不会同步回文件；`mprotect` 只检查 VMA 是否存在，不改页表权限。
- `execve` 依赖内核 `sys_load` 的可信检查，非可信进程调用会拿到 `-EPERM`；`clone` 只处理不带 `CLONE_VM` 的进程复制，线程克隆和共享地址空间的 `execve` 组合还没有做。
- FAT 分支的目录、元数据和删除接口已经按挂载点类型分发并编译进模块，但当前 QEMU 测试盘是 ext4，实机只覆盖 ext4 自动识别路径；FAT12/16/32 的底层核心操作由主仓库宿主测试覆盖。
- `getdents64` 用目录项计数保存当前位置，小缓冲多次读取会重新打开目录并跳过已消费项。`dup` 复制当前位置，不共享目录游标；目录很大时重新枚举会变慢。
- `futex` 是用户内存轮询加超时，不建立内核等待队列；`FUTEX_WAIT` 值不匹配返回 `-EAGAIN`，超时返回 `-ETIMEDOUT`，`FUTEX_WAKE` 返回 0。`wait4` 消费内核的子进程退出事件；阻塞模式下最多让出 100000 次后返回 `-ECHILD`，`WNOHANG` 没有事件时返回 0。
- 每个进程最多 16 个状态槽，每个进程最多 32 个文件描述符，路径上限 256 字节；进程状态按需创建，不随内核进程回收通知主动清理。全局最多 8 条管道，每条缓冲区 4 KiB。
- `arch_prctl` 只接受 `ARCH_SET_FS` 和 `ARCH_GET_FS`，复制到用户态的地址不能落在内核半区。
- eco=1 是单向切换：进程在 eco=1 下 `rax` 按 Linux 调用号解释，33 号会落到 Linux 的 `dup2`，没有从 eco=1 切回 0 的 Skyline 调用；父进程和 fork 前的 eco=0 进程不受影响。探针从 eco=0 启动，在子进程里验证切换和 fork 继承。

## 验证

模块构建后做重定位检查，再把用户态探针替换到测试磁盘的 `hw.elf` 跑 QEMU。探针不依赖 libc，用固定槽 24 打印结果，退出用固定槽 9。探针入口声明了 `__attribute__((force_align_arg_pointer))`，用 Linux GCC 的普通静态编译选项即可，不再需要 `-mgeneral-regs-only` 或 `-mstackrealign`：

```sh
gcc -nostdlib -static -no-pie -fno-stack-protector -fno-builtin -O2 \
    -I SSFL/include -o /tmp/ssfl_probe SSFL/tests/ssfl_probe.c
cp --sparse=always disk.img /tmp/ssfl_disk.img
e2rm /tmp/ssfl_disk.img hw.elf
e2cp /tmp/ssfl_probe /tmp/ssfl_disk.img:/hw.elf
```

然后用这份磁盘启动 QEMU，串口日志里应当看到：

```text
[kmod] boot load: 44 requested, 44 ready, 0 failed
[ssfl] kernel.ssfl.linux ready: direct_slots=239 gateway=511 eco=1 implemented=136
[ssfl] PROBE_SUMMARY passed=66
[ssfl] PROBE_FAILED=0
[ssfl] PROBE_PASS
```

探针覆盖网关和直连两条路径、身份与时间调用、`arch_prctl` 的 FS 基址读写、匿名映射与堆伸缩、文件打开读写与真实 `stat` 元数据、新建文件写读回环、目录枚举和 64 字节小缓冲续读、`chdir` 与 `getcwd`、建目录、文件描述符复制、`fcntl`、`futex` 的 `-EAGAIN` 和唤醒路径、串口标准输出，以及虚拟文件地址层的 `/`、`/dev`、`/tmp`、`/proc/self/fd`、`/proc/self/cwd`、`readlink`、`lstat` 与 `stat` 的链接跟随差异、虚拟目录小缓冲续读和命名空间外路径拒绝。扩展项包括 `statx`、`openat2`、`pipe2` 非阻塞读写与排空后 EOF、`fork` 继承管道并回收退出事件、`truncate`/`chmod`/`chown`/`utimensat`、硬链接共享 inode、符号链接创建与 `readlink`、`rename`/`unlink`/`rmdir`、`mremap` 和文件 `mmap`，以及 eco 编号路由：拒绝未注册的 eco 目标，子进程切到 eco=1 后直接调用 Linux 低号 `getpid`、`fork`、`wait4`、`exit`，并验证孙进程继承 eco=1。实机日志里没有 `STALL WATCHDOG`，也没有 `Yield under spinlock`。

不带探针的正常桌面启动里，模块计数从原来的 43 个变成 44 个，`qemu_smoke.sh` 同时接受 43 和 44 两种启动模块数，干净检出的 CI 仍走 43。