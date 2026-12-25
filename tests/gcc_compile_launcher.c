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
static void outn(const char *tag, long v)
{
    char b[96];
    int n = 0;
    while (*tag) b[n++] = *tag++;
    b[n++] = '=';
    if (v < 0) { b[n++] = '-'; v = -v; }
    char t[24]; int m = 0;
    if (!v) t[m++] = '0';
    while (v) { t[m++] = '0' + v % 10; v /= 10; }
    while (m) b[n++] = t[--m];
    b[n++] = '\n'; b[n] = 0;
    out(b);
}
static const char *g_argv[] = {
    "/mp/linux_ld.so", "/mp/gcc", "-B/mp/", "-O0", "-nostdinc", "-nostdlib",
    "-static", "-no-pie", "-fno-stack-protector",
    "-o", "/mp/hello_linux", "/mp/gcc_hello.c", 0
};
static const char *g_envp[] = { "LD_LIBRARY_PATH=/mp", "HOME=/mp", "PATH=/mp", "TMPDIR=/mp", 0 };
static const char *h_argv[] = { "/mp/hello_linux", 0 };
static long wait_pid(long pid)
{
    long st = 0;
    if (pid <= 0) return -1;
    long w = sc6(401, (uint64_t)pid, (uint64_t)&st, 0, 0, 0, 0);
    if (w > 0) outn("[gcccompile] gcc_status", st);
    return w;
}
static const char *h_envp[] = { "HOME=/mp", 0 };

__attribute__((force_align_arg_pointer, noreturn))
void _start(void)
{
    int ok = 0;
    out("[gcccompile] spawn real gcc gcc_hello.c -> hello_linux\n");
    long pid = sc6(400, (uint64_t)"/mp/linux_ld.so", (uint64_t)g_argv, (uint64_t)g_envp, 0, 0, 0);
    outn("[gcccompile] gcc_pid", pid);
    if (pid > 0) {
        long w = wait_pid(pid);
        outn("[gcccompile] gcc_wait", w);
    }
    out("[gcccompile] run compiled linux binary\n");
    long hp = sc6(400, (uint64_t)"/mp/hello_linux", (uint64_t)h_argv, (uint64_t)h_envp, 0, 0, 0);
    outn("[gcccompile] hello_pid", hp);
    if (hp > 0) {
        long st = 0;
        long hw = sc6(401, (uint64_t)hp, (uint64_t)&st, 0, 0, 0, 0);
        outn("[gcccompile] hello_wait", hw);
        outn("[gcccompile] hello_status", st);
        if (hw > 0 && st == (42 << 8)) ok = 1;
    }
    out(ok ? "[gcccompile] PASS\n" : "[gcccompile] FAIL\n");
    sc6(9, ok ? 0 : 1, 0, 0, 0, 0, 0);
    for (;;) __asm__ volatile("hlt");
}