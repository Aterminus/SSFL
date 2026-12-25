/* SPDX-FileCopyrightText: 2026 Yo-yo-ooo */
/* SPDX-License-Identifier: MIT */
/* 无 libc 的 Linux 程序：由真实 gcc 的 cc1 -> as -> collect2/ld 编译链接。 */
static long sys3(long nr, long a0, long a1, long a2)
{
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
                     : "rcx", "r11", "memory");
    return ret;
}

__attribute__((noreturn, force_align_arg_pointer))
void _start(void)
{
    static const char msg[] = "hello from linux gcc on skyline\n";
    sys3(1, 1, (long)msg, (long)(sizeof(msg) - 1));
    sys3(60, 42, 0, 0);
    for (;;) {
    }
}