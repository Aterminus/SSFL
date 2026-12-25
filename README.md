<!-- SPDX-FileCopyrightText: 2026 Yo-yo-ooo -->
<!-- SPDX-License-Identifier: MIT -->

# SSFL

SSFL 是 SkylineSystem 外挂的 Linux 系统调用兼容层，单独放在这个仓库里，许可为 MIT。它只以 `kernel.ssfl.linux` 模块的形式加载，不修改内核镜像，全部调用经由内核的二维全局系统调用表进入 eco=1 行。

## 目录

```text
SSFL/
├── include/ssfl_linux.h               373 个 Linux 系统调用号常量和调用封装
├── module/ssfl_internal.h             模块内部共享声明、进程/描述符状态与表声明
├── module/ssfl_core.cpp               模块初始化、eco=1 表注册、原生槽 400/401/402
├── module/ssfl_vfs.cpp                虚拟文件地址层、路径解析、基础读写与目录
├── module/ssfl_fileops.cpp            描述符复制、statx/openat2、删除/重命名/链接/时间修改
├── module/ssfl_mem.cpp                mmap/munmap/mremap/mprotect/brk
├── module/ssfl_proc.cpp               进程、管道、执行、等待、时间与调度杂项
├── module/ssfl_entries.cpp            373 个 Linux 调用号处理入口
├── module/ssfl_syscall_table.cpp      512 项 eco=1 系统调用表
├── tests/ssfl_probe.c                 不依赖 libc 的 eco=1 用户态自检探针
├── tests/gcc_compile_launcher.c       原生宿主：驱动真实 GCC 编译并验收产物
├── tests/tool402_launcher.c           原生宿主：经槽 402 启动 GCC 工具链并验收产物
├── tests/gcc_hello.c                  真实 GCC 编译用的无 libc 测试源码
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

## 二维全局系统调用表

内核在 `syscall_registry.cpp` 里维护一张 `g_eco_syscall_table[KMOD_ECO_MAX][KMOD_ECO_SYSCALL_MAX]`，16 行 eco、每行 512 个槽，行号就是进程描述符里的 `eco`。所有系统调用从 `syscall_handler` 进入 `KmodEcoDispatch(eco, frame)` 后按 `frame->rax` 查表，没有第二条分发路径。

- `eco=0` 是 Skyline 原生行。固定契约槽 0 到 63 和动态命名空间槽 128 到 511 在初始化时装入治理哨兵，查表遇到哨兵后进入 `KmodSyscallEntry(frame)`，沿用原有治理注册表和模块 epoch 保护；32 号是 `sched_ctl`，33 号是 `SYSCALL_ECO`。
- `eco=1` 是 Linux 兼容行，由 SSFL 在模块 init 阶段通过 `KmodEcoRegisterTable(1, "kernel.ssfl.linux", g_ssfl_eco_table, 512)` 整行注册。注册时校验模块具备 `KMOD_CAP_SYSCALL_IMPL`、条目数在 1 到 512 之间且至少有一个非空表项，并记录整行的所有者。其他模块已经占用的行不能重复注册，同一模块可以整行重注册覆盖旧内容。
- 非 0 行的表项调用前会检查行所有者和模块状态，并在模块 epoch 内执行；空槽或越界的调用号返回 `-ENOSYS`。模块卸载或撤销导出时，治理层清空它名下的整行。

SSFL 不占任何动态直连槽，也不再用 511 网关转存调用号。`ssfl_entries.cpp` 按 Linux x86_64 调用号生成 373 个 `ssfl_eco_entry_<号>` 处理入口，`ssfl_syscall_table.cpp` 把它们填进 512 项的 `g_ssfl_eco_table`：0 到 127 的低号、200、210 到 214 以及 128 到 461 之间的其余有效号都在同一行里按列号直查，不存在编号冲突，也不需要 `rbx` 携带二次调用号。模块启动日志会打印：

```text
[kmod] eco[1] table <- kernel.ssfl.linux (373/512)
[ssfl] kernel.ssfl.linux ready: eco=1 table=512 entries=373 implemented=136
```

`implemented=136` 是表项里接了实际逻辑的 Linux 调用号数量，包含完整语义、简化语义和兼容桩；其余有效号是返回 `-ENOSYS` 的空实现，未定义的 Linux 编号对应表项为 `nullptr`。

`include/ssfl_linux.h` 给出 373 个 `SSFL_NR_*` 常量，以及 `ssfl_linux_call(nr, a0..a5)` 和 `ssfl_linux_direct(nr, a0..a5)` 两个内联封装；两者在 eco=1 下都按 Linux 寄存器约定发 `syscall`，由内核按 `rax` 查第 1 行。`ssfl_eco_get()` 和 `ssfl_eco_set()` 只能在当前进程还是 eco=0 时调用。

`SYSCALL_ECO` 是固定槽 33：`a0=0` 查询当前 eco，`a0=1, a1=eco` 设置，`a0=2, a1=eco` 查询目标行是否已注册。目标未注册返回 `-ENOSYS`。`fork` 和 `sys_load` 创建的新进程继承父进程的 `eco`。切到 eco=1 后 33 号按 Linux 的 `dup2` 解释，当前没有切回 0 的入口。

## 实现内容

模块版本 `1.0.0`，清单名 `kernel.ssfl.linux`，依赖 `kernel.fs.vfs`、`kernel.fs.ext4`、`kernel.fs.fatfs`、`kernel.time.pit`、`kernel.time.rtc`、`kernel.syscall.proc`。用到的接口包括模块导入函数、VFS 契约、时间契约、`ext4_*` 与 `fatfs_*` 原始导出、内核已有导出符号，以及 `kernel.eco.v1` 契约里的 `KmodEcoRegisterTable`。二维表和 eco 行是内核通用的生态编号机制，没有为 SSFL 写死 Linux 分支。

原来集中在 `ssfl_linux.cpp` 的实现已经按职责拆开：模块生命周期和原生入口在 `ssfl_core.cpp`，虚拟文件地址层和路径解析在 `ssfl_vfs.cpp`，描述符与目录项修改在 `ssfl_fileops.cpp`，映射和堆在 `ssfl_mem.cpp`，进程、管道、执行与等待在 `ssfl_proc.cpp`，373 个调用号入口和 512 项表分别在 `ssfl_entries.cpp`、`ssfl_syscall_table.cpp`。共享状态和内部原型统一放在 `ssfl_internal.h`。

按功能分：

- 文件和目录：`open`、`openat`、`openat2`、`creat`、`read`、`write`、`pread64`、`pwrite64`、`readv`、`writev`、`lseek`、`close`、`dup`、`dup2`、`dup3`、`fcntl`、`fstat`、`stat`、`lstat`、`newfstatat`、`statx`、`access`、`faccessat`、`chdir`、`getcwd`、`fchdir`、`mkdir`、`mkdirat`、`getdents64`、`readlink`、`readlinkat`、`unlink`、`unlinkat`、`rmdir`、`rename`、`renameat`、`renameat2`、`link`、`linkat`、`symlink`、`symlinkat`、`truncate`、`ftruncate`、`chmod`、`fchmod`、`chown`、`fchown`、`lchown`、`utime`、`utimes`、`futimesat`、`utimensat`、`fsync`、`fdatasync`、`flock`、`fadvise64`。普通文件走 VFS 契约；目录枚举、元数据、删除、重命名和链接按挂载点文件系统类型自动切到 SkyExt4 或 SkyFAT 后端；标准流 0、1、2 是虚拟的：读 0 返回 0，写 1 和 2 走串口，关闭返回成功。
- 文件系统自动识别：进入目录、元数据、删除、重命名等路径前，模块先用 VFS 的 `resolve` 读取挂载点 `fstype`。`KMOD_VFS_FST_FATFS` 走 `fatfs_*` 原始导出，其余走 `ext4_*`。`stat` 系列从真实文件系统读 inode、链接数、权限位、大小、属主和时间，不再按路径哈希伪造；`lstat` 和带 `AT_SYMLINK_NOFOLLOW` 的 `newfstatat` 保留链接自身属性。`statx` 填充 256 字节布局，`openat2` 校验 24 字节 `open_how` 以及尾部零字节。
- 管道与进程间传递：`pipe`、`pipe2` 支持 `O_NONBLOCK` 和 `O_CLOEXEC`，全局 8 条管道、每条 4 KiB 环形缓冲，读写端各有引用计数；读端在写端全关后读到 EOF（缓冲排空之后才返回 0），写端在无读者时返回 `-EPIPE`，非阻塞空读写返回 `-EAGAIN`。`close` 减引用，`dup` 和 `fork` 增引用。
- 进程与身份：`getpid`、`gettid`、`getppid`、`getpgrp`、`getpgid`、`getsid`、`setpgid`、`setsid`、`getuid`、`geteuid`、`getgid`、`getegid`、`setuid`、`setgid`、`setreuid`、`setregid`、`setresuid`、`setresgid`、`getresuid`、`getresgid`、`getgroups`、`setgroups`、`setfsuid`、`setfsgid`、`fork`、`vfork`、`clone`、`execve`、`exit`、`exit_group`、`wait4`、`kill`、`tgkill`、`tkill`、`pause`、`alarm`、`getitimer`。身份类调用统一返回 0 或空组；`kill` 系列只处理发给自己的信号；`fork` 使用内核已有的 `Schedule::ForkProcess` 和 `Schedule::ForkThread`，同时把父进程的 SSFL 逻辑描述符、工作目录、umask 和管道引用复制到子进程；`clone` 在未带 `CLONE_VM` 时退回 `fork`；`execve` 对带 `PT_INTERP` 的动态 ELF 改走 `/mp/linux_ld.so` 解释器，把新的 argv/envp 放到由 `VMM::Alloc` 分配的临时用户页（两页，用完立即 `VMM::Free`）后调用内核 `sys_load` 和 `sys_launch`；返回前由 SSFL 重写子进程初始栈并追加辅助向量，随后在退出事件上等待并传递退出码。`sys_load` 允许 eco=1 的进程继续加载新 ELF，原生行仍保留原来的可信检查。
- 虚拟文件地址层：每个进程有独立的虚拟命名空间，路径在进入文件操作前统一规范化和分类。`/` 是虚拟根目录，列出 `mp`、`dev`、`proc`、`tmp`；`/mp/...` 映射到真实 VFS 挂载点；`/tmp/...` 映射到真实目录 `/mp/.ssfl_tmp/...`，第一次使用 `/tmp` 时自动创建这个备份目录；`/dev` 提供 `null`、`zero`、`urandom` 和 `random`，其中 `null` 写丢弃、读返回 0，`zero` 读返回全零，`urandom` 从 `KmodSeatRandomFill` 取随机数；`/proc/self` 提供 `fd` 目录和 `cwd` 符号链接，`/proc/self/fd/N` 是当前进程描述符的符号链接，`readlink` 返回目标虚拟路径，`open` 复制目标描述符状态，普通文件共享同一个 VFS 句柄。虚拟目录的 `getdents64` 按索引动态生成目录项，同样支持小缓冲续读。真实 ext4 下的符号链接、硬链接、删除和重命名都经过这一层路径转换。命名空间外的路径返回 `-ENOENT`。
- 内存：`mmap`、`munmap`、`mremap`、`mprotect`、`brk`、`msync`、`mincore`、`madvise`。匿名映射用 `VMM::Alloc` 加 VMA 登记实现；文件映射把文件内容预读进匿名页，目前不写回；`mremap` 支持扩大和缩小，扩大时分配新页复制旧内容；`brk` 第一次调用分配 1 MiB 堆场，之后在区间内伸缩。
- 时间、随机数与系统信息：`clock_gettime`、`clock_getres`、`clock_nanosleep`、`nanosleep`、`gettimeofday`、`times`、`sysinfo`、`getrusage`、`uname`、`getrandom`、`getcpu`。单调时钟和实时秒数来自时间契约，随机数来自 `KmodSeatRandomFill`。`uname` 返回 `Skyline` 和 `x86_64`。
- 调度与线程杂项：`sched_yield`、`sched_getaffinity`、`sched_setaffinity`、`sched_getparam`、`sched_setparam`、`sched_getscheduler`、`sched_setscheduler`、`sched_get_priority_max`、`sched_get_priority_min`、`sched_rr_get_interval`、`getrlimit`、`setrlimit`、`prlimit64`、`prctl`、`arch_prctl`、`set_tid_address`、`set_robust_list`、`sigaltstack`、`rt_sigaction`、`rt_sigprocmask`、`rt_sigpending`、`personality`、`setpriority`、`getpriority`、`umask`、`futex`。`arch_prctl` 支持读写 `FS_BASE`，会同时更新 MSR 和线程的 `fs` 字段。
- 生态编号路由：模块 init 时用 `KmodEcoRegisterTable` 把 373 项入口整行写进 eco=1；内核按当前进程的 `eco` 选择行，按 `frame->rax` 选择列。低号和高号走同一条查表路径，表项在模块 epoch 内调用。

## 真实 Linux GCC

实机验证用的是宿主发行版的真实工具链，不是自写的极简编译器：动态链接的 `/mp/gcc` 由 `/mp/linux_ld.so` 启动，依次拉起真实 `/mp/cc1`、`/mp/as`、`/mp/collect2` 和 `/mp/ld`，读取 `/mp/gcc_hello.c`，生成 1744 字节的 `hello_linux-gcc_hello.o` 和 9408 字节的静态 ELF `/mp/hello_linux`。运行这个产物会向 1 号描述符写出 `hello from linux gcc on skyline`，退出码 42，宿主通过原生槽 401 等待到状态 `10752`。

这条链路需要的兼容改动都落在 SSFL 和通用内核接口上：

- 内核 `sys_load` 只创建一份通用初始用户栈，把新线程挂进 `proc->threads` 并暂放 `NOT_RUNQ_P`，不解析 ELF 解释器，不构造辅助向量，也没有 eco 特判。调度器和执行路径都不认识 Linux ABI。
- SSFL 在 `sys_load` 返回、`sys_launch` 之前接手。`ssfl_elf_probe` 读取 ELF 头和程序头，取 `PT_INTERP`、`PT_PHDR` 以及 `p_offset == 0` 的 `PT_LOAD` 计算程序头虚拟地址；`ssfl_auxv_finalize_child` 按 pid 在 `pid2proc_tree` 里查子进程，用 `VMM::UserAccess::CopyFromUser/ToUser` 读旧栈上的 argc/argv/envp，再按内核相同的栈布局重写为带辅助向量的栈。`AT_PHDR`、`AT_PHENT`、`AT_PHNUM` 只在存在程序头时写入，另外写 `AT_PAGESZ=4096`、`AT_ENTRY`、`AT_UID/EUID/GID/EGID/SECURE=0`、16 字节 `AT_RANDOM`、`AT_EXECFN=argv[0]` 和 `AT_NULL`，最后更新 `ctx.rsp` 与 `thread_stack` 并检查 16 字节对齐。
- 临时参数区改用 `VMM::Alloc` 分配的两页用户页，`sys_load` 返回后立刻释放，不再写调用者或 clone 子进程仍存活的栈数据。此前 slot 400 编译 GCC 时偶发 `cc1` 在 `/mp/linux_ld.so` 里段错误，原因就是临时 argv/envp 与仍在使用的栈数据重叠；改成独立临时页后连续多次 QEMU 运行都通过。
- `execve` 把动态 ELF 转交给 `/mp/linux_ld.so`，`clone` 在无 `CLONE_VM` 时按 fork 复制地址空间，父进程阻塞在 `wait4` 的退出事件上等待子进程完成；`wait4` 不设让出次数上限，编译期间可以一直等。
- 原生槽 400 `ssfl_spawn_linux_entry` 接受宿主传入的路径和参数，完成动态 ELF 重定向、辅助向量重写和 eco 切换；槽 401 `ssfl_wait_child_entry` 供原生宿主等待 Linux 子进程退出；槽 402 `ssfl_launch_tool_entry` 是通用外部工具入口，`tool_id=0` 表示 GCC 工具链，由 SSFL 自己构造 `/mp/linux_ld.so`、`/mp/gcc`、编译参数和 `LD_LIBRARY_PATH=/mp`、`HOME=/mp`、`PATH=/mp`、`TMPDIR=/mp`，把调用者临时切到 eco=1 执行 `sys_load`，写完辅助向量和 exe 路径后 `sys_launch` 并返回子进程 pid。
- 内核 `vfs_seek` 先按有符号偏移算出目标位置，再以 `SEEK_SET` 交给文件系统，不再把偏移夹回当前 `file_size`。BFD 生成目标文件时会先定位到尚未写到的节头位置，旧实现把 624、64、848 这些偏移夹回 0、31、740，导致 as 写入错位、目标文件被截成 1636 字节，ld 报 `file too short`。修好后对象大小回到 1744 字节，节头完整。

桌面开始菜单项改名为 `GCC Toolchain`，`programs/desktop/loader.cpp` 里的 `SpawnExternalTool` 只调用原生槽 402，不再携带 `/mp/linux_ld.so`、编译器参数或 Linux 环境变量；`wm_client_spawn_external` 也只负责通用外部工具窗口。这样主项目源码和注释里不再出现 Linux/SysV ABI 细节，兼容逻辑全部留在 SSFL。真实工具链二进制体积大且受各自许可证约束，不随仓库分发；测试盘需要把 `gcc`、`cc1`、`as`、`ld`、`collect2`、`liblto_plugin.so`、`libbfd-2.42-system.so`、`libsframe.so.1`、`libctf.so.0`、`libjansson.so.4` 和基础运行库放到 `/mp`。完整的 `gcc hello.c` 还需要系统头文件和 crt 对象，目前验证范围是 `-nostdinc -nostdlib -static -no-pie` 的无 libc 程序。

测试宿主有两个：`tests/gcc_compile_launcher.c` 走原生槽 400，`tests/tool402_launcher.c` 走原生槽 402。它们用主机的 `x86_64-linux-gnu-gcc` 编成不依赖 libc 的静态原生程序后替换测试盘的 `/hw.elf`，桌面启动时会自动拉起。用 QEMU 的 `-m 512` 启动，槽 400 日志里能看到 `[gcccompile] gcc_status=0`、`hello from linux gcc on skyline` 和 `[gcccompile] PASS`；槽 402 日志里能看到 `[tool402] pid=6`、`[tool402] gcc_status=0`、`[tool402] hello_status=10752` 和 `[tool402] PASS`。256 MiB 内存下 `ld` 加载 libbfd 会报物理页不足，需要 512 MiB。

## 已知边界

这些不是遗漏的隐藏项，写在这里方便对照：

- `io_uring_setup`、`socket` 以及套接字相关调用仍返回 `-ENOSYS`，`ioctl` 返回 `-ENOTTY`。虚拟命名空间外没有 `/etc`、`/home`、`/bin` 等其他顶层路径，访问它们返回 `-ENOENT`。`/dev` 只有三个设备文件和 `random` 别名，没有终端和套接字；`/proc` 只有 `self`、`self/fd`、`self/cwd`，`/proc/self/fd` 只列出 3 号及以上的已打开描述符，标准流 0、1、2 不在枚举结果里。
- `/tmp` 的真实内容放在 `/mp/.ssfl_tmp`，会出现在 `/mp` 的目录枚举里；该目录在首次访问 `/tmp` 时创建，QEMU 测试使用 `-snapshot` 时不会写回原盘。
- 文件映射的 `mmap` 只把内容读进匿名页，写入不会同步回文件；`mprotect` 只检查 VMA 是否存在，不改页表权限。
- `execve` 在原生行仍受内核 `sys_load` 的可信检查约束，非可信进程调用会拿到 `-EPERM`；Linux 行（eco=1）允许进程加载新 ELF，动态 ELF 依赖测试盘上的 `/mp/linux_ld.so`。`clone` 只处理不带 `CLONE_VM` 的进程复制，线程克隆还没有做。
- FAT 分支的目录、元数据和删除接口已经按挂载点类型分发并编译进模块，但当前 QEMU 测试盘是 ext4，实机只覆盖 ext4 自动识别路径；FAT12/16/32 的底层核心操作由主仓库宿主测试覆盖。
- `getdents64` 用目录项计数保存当前位置，小缓冲多次读取会重新打开目录并跳过已消费项。`dup` 复制当前位置，不共享目录游标；目录很大时重新枚举会变慢。
- `futex` 是用户内存轮询加超时，不建立内核等待队列；`FUTEX_WAIT` 值不匹配返回 `-EAGAIN`，超时返回 `-ETIMEDOUT`，`FUTEX_WAKE` 返回 0。`wait4` 消费内核的子进程退出事件；阻塞模式下持续让出直到事件到达，`WNOHANG` 没有事件时返回 0。
- 每个进程最多 16 个状态槽，每个进程最多 32 个文件描述符，路径上限 256 字节；进程状态按需创建，不随内核进程回收通知主动清理。全局最多 8 条管道，每条缓冲区 4 KiB。
- `arch_prctl` 只接受 `ARCH_SET_FS` 和 `ARCH_GET_FS`，复制到用户态的地址不能落在内核半区。
- eco=1 是单向切换：进程在 eco=1 下 `rax` 按 Linux 调用号解释，33 号会落到 Linux 的 `dup2`，没有从 eco=1 切回 0 的 Skyline 调用；父进程和 fork 前的 eco=0 进程不受影响。

## 验证

模块构建后做重定位检查，再把用户态探针替换到测试磁盘的 `hw.elf` 跑 QEMU。探针不依赖 libc，入口先在 eco=0 下做预检查，再通过固定槽 33 切到 eco=1；切过去之后日志用 Linux `write(1, ...)` 输出，退出用 Linux `exit`。探针入口声明了 `__attribute__((force_align_arg_pointer))`，用 Linux GCC 的普通静态编译选项即可，不再需要 `-mgeneral-regs-only` 或 `-mstackrealign`：

```sh
gcc -nostdlib -static -no-pie -fno-stack-protector -fno-builtin -O2 \
    -I SSFL/include -o /tmp/ssfl_probe SSFL/tests/ssfl_probe.c
cp --sparse=always disk.img /tmp/ssfl_disk.img
e2rm /tmp/ssfl_disk.img hw.elf
e2cp /tmp/ssfl_probe /tmp/ssfl_disk.img:/hw.elf
```

然后用这份磁盘启动 QEMU，串口日志里应当看到：

```text
[kmod] eco[1] table <- kernel.ssfl.linux (373/512)
[ssfl] kernel.ssfl.linux ready: eco=1 table=512 entries=373 implemented=136
[kmod] boot load: 44 requested, 44 ready, 0 failed
[ssfl] PROBE_SUMMARY passed=68
[ssfl] PROBE_FAILED=0
[ssfl] PROBE_PASS
```

探针在 eco=1 下覆盖身份与时间调用、`arch_prctl` 的 FS 基址读写、匿名映射与堆伸缩、文件打开读写与真实 `stat` 元数据、新建文件写读回环、目录枚举和 64 字节小缓冲续读、`chdir` 与 `getcwd`、建目录、文件描述符复制、`fcntl`、`futex` 的 `-EAGAIN` 和唤醒路径、串口标准输出，以及虚拟文件地址层的 `/`、`/dev`、`/tmp`、`/proc/self/fd`、`/proc/self/cwd`、`readlink`、`lstat` 与 `stat` 的链接跟随差异、虚拟目录小缓冲续读和命名空间外路径拒绝。扩展项包括 `statx`、`openat2`、`pipe2` 非阻塞读写与排空后 EOF、`fork` 继承管道并回收退出事件、`truncate`/`chmod`/`chown`/`utimensat`、硬链接共享 inode、符号链接创建与 `readlink`、`rename`/`unlink`/`rmdir`、越过 EOF 的 `lseek` 与随后 `pread64` 的位置校验、`mremap` 和文件 `mmap`，以及 eco 路由：拒绝未注册的 eco 目标，切到 eco=1 后用 Linux 低号 `getpid`、`fork`、`wait4`、`exit`，孙进程继承 eco=1，父进程同样在 eco=1 下回收子进程。实机日志里没有 `STALL WATCHDOG`，也没有 `Yield under spinlock`。

不带探针的正常启动里，模块计数从原来的 43 个变成 44 个，`qemu_smoke.sh` 同时接受 43 和 44 两种启动模块数，干净检出的 CI 仍走 43。