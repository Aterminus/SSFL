// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
#include <stdint.h>
static inline long sc6(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                       uint64_t a3, uint64_t a4, uint64_t a5)
{
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8  __asm__("r8")  = a4;
    register uint64_t r9  __asm__("r9")  = a5;
    register uint64_t rax __asm__("rax") = nr;
    __asm__ volatile("syscall" : "+a"(rax)
        : "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return (long)rax;
}
static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { sc6(24, (uint64_t)s, (uint64_t)slen(s), 0, 0, 0, 0); }
static const char *g_argv[] = { "/mp/linux_ld.so", "/mp/gcc", "--version", 0 };
static const char *g_envp[] = { "LD_LIBRARY_PATH=/mp", "HOME=/mp", 0 };
__attribute__((force_align_arg_pointer, noreturn))
void _start(void)
{
    out("[gcctest] spawn real gcc --version\n");
    long pid = sc6(400, (uint64_t)"/mp/linux_ld.so", (uint64_t)g_argv, (uint64_t)g_envp, 0, 0, 0);
    out("[ldtest] pid=");
    char b[32]; int n = 0; long v = pid;
    if (v < 0) { b[n++]='-'; v=-v; }
    char t[24]; int m=0; if (!v) t[m++]='0'; while (v) { t[m++]='0'+v%10; v/=10; }
    while (m) b[n++]=t[--m]; b[n++]='\n'; b[n]=0;
    out(b);
    for (long i = 0; i < 4000; i++) sc6(11, 0, 0, 0, 0, 0, 0);
    out("[ldtest] DONE\n");
    sc6(9, 0, 0, 0, 0, 0, 0);
    for (;;) __asm__ volatile("hlt");
}