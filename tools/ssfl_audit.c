/* SPDX-FileCopyrightText: 2026 Yo-yo-ooo
 * SPDX-License-Identifier: MIT
 * SSFL 系统调用清单审计工具：只依赖 C11 标准库。
 * 交叉核对公开头、入口实现表、eco 路由表和 manifest，防止编号、名称、
 * 入口数量与状态记录出现漂移。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_CALLS 1024
#define LINE_MAX_LEN 8192

struct call {
    int nr;
    char name[96];
    char body[2048];
    char category[64];
    char status[32];
    char note[512];
    int in_header;
    int in_entries;
    int in_manifest;
    int in_table;
};

static struct call calls[MAX_CALLS];
static int call_count = 0;
static int errors = 0;
static int declared_supported = -1;

static void fail(const char *msg, int nr, const char *detail)
{
    if (nr >= 0)
        fprintf(stderr, "[FAIL] %s (nr=%d, %s)\n", msg, nr, detail ? detail : "");
    else
        fprintf(stderr, "[FAIL] %s (%s)\n", msg, detail ? detail : "");
    errors++;
}

static struct call *get_call(int nr, const char *name)
{
    int i;
    for (i = 0; i < call_count; i++) {
        if (calls[i].nr == nr) {
            if (name && calls[i].name[0] && strcmp(calls[i].name, name) != 0)
                fail("同一编号出现不同名称", nr, name);
            return &calls[i];
        }
    }
    if (call_count >= MAX_CALLS) {
        fail("入口数量超出审计表容量", nr, name);
        return &calls[0];
    }
    memset(&calls[call_count], 0, sizeof(calls[call_count]));
    calls[call_count].nr = nr;
    if (name)
        snprintf(calls[call_count].name, sizeof(calls[call_count].name), "%s", name);
    return &calls[call_count++];
}

static void trim(char *s)
{
    size_t n;
    char *p = s;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                     s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = '\0';
}

static int load_header(const char *path)
{
    FILE *fp = fopen(path, "rb");
    char line[LINE_MAX_LEN];
    int seen = 0;
    if (!fp) { fail("无法打开公开头文件", -1, path); return -1; }
    while (fgets(line, sizeof(line), fp)) {
        char name[96];
        unsigned nr;
        if (sscanf(line, "#define SSFL_NR_%95[^ ] %u", name, &nr) == 2) {
            struct call *c = get_call((int)nr, name);
            if (c->in_header) fail("公开头重复定义编号", (int)nr, name);
            c->in_header = 1;
            seen++;
        }
    }
    fclose(fp);
    if (seen == 0) fail("公开头未找到 SSFL_NR_ 定义", -1, path);
    return seen;
}

static int load_entries(const char *path)
{
    FILE *fp = fopen(path, "rb");
    char line[LINE_MAX_LEN];
    int seen = 0;
    if (!fp) { fail("无法打开入口实现文件", -1, path); return -1; }
    while (fgets(line, sizeof(line), fp)) {
        const char *p;
        char *end;
        long nr;
        if (strncmp(line, "SSFL_ENTRY(", 11) == 0) {
            p = line + 11;
            nr = strtol(p, &end, 10);
            if (end == p || *end != ',') {
                fail("入口宏格式错误", -1, line);
                continue;
            }
            p = end + 1;
            end = strrchr(line, ')');
            if (!end) {
                fail("入口宏缺少右括号", (int)nr, line);
                continue;
            }
            struct call *c = get_call((int)nr, NULL);
            if (c->in_entries) fail("入口宏重复定义编号", (int)nr, NULL);
            while (p < end && (*p == ' ' || *p == '\t')) p++;
            size_t n = (size_t)(end - p);
            if (n >= sizeof(c->body)) n = sizeof(c->body) - 1;
            memcpy(c->body, p, n);
            c->body[n] = '\0';
            trim(c->body);
            c->in_entries = 1;
            seen++;
        } else if (strstr(line, "g_supported_count")) {
            char *eq = strchr(line, '=');
            if (eq) declared_supported = (int)strtol(eq + 1, NULL, 10);
        }
    }
    fclose(fp);
    return seen;
}

static int load_table(const char *path)
{
    FILE *fp = fopen(path, "rb");
    char line[LINE_MAX_LEN];
    int seen = 0;
    int in_table = 0;
    int declared_count = -1;
    if (!fp) { fail("无法打开 eco 路由表", -1, path); return -1; }
    while (fgets(line, sizeof(line), fp)) {
        char *p;
        if (strstr(line, "g_ssfl_eco_table[KMOD_ECO_SYSCALL_MAX]") &&
            strchr(line, '=')) {
            in_table = 1;
            continue;
        }
        if (strstr(line, "g_ssfl_eco_count")) {
            char *eq = strchr(line, '=');
            if (eq) declared_count = (int)strtol(eq + 1, NULL, 10);
            continue;
        }
        if (!in_table) continue;
        if (strchr(line, '}')) break;
        p = strstr(line, "ssfl_eco_entry_");
        if (!p) continue;
        p += strlen("ssfl_eco_entry_");
        char *end;
        long nr = strtol(p, &end, 10);
        if (end == p) continue;
        struct call *c = get_call((int)nr, NULL);
        if (c->in_table) fail("eco 路由表重复项", (int)nr, NULL);
        c->in_table = 1;
        seen++;
    }
    fclose(fp);
    if (declared_count != seen)
        fail("g_ssfl_eco_count 与路由表项数不一致", -1, "");
    return seen;
}

static void copy_field(char *dst, size_t cap, const char *src, size_t len)
{
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
    trim(dst);
}

static int load_manifest(const char *path)
{
    FILE *fp = fopen(path, "rb");
    char line[LINE_MAX_LEN];
    int seen = 0;
    int lineno = 0;
    if (!fp) { fail("无法打开系统调用清单", -1, path); return -1; }
    while (fgets(line, sizeof(line), fp)) {
        char *f[5];
        char *p = line;
        int i;
        lineno++;
        trim(line);
        if (line[0] == '\0' || line[0] == '#') continue;
        for (i = 0; i < 5; i++) {
            f[i] = p;
            if (i < 4) {
                char *tab = strchr(p, '\t');
                if (!tab) { fail("清单列数不足", -1, line); break; }
                *tab = '\0';
                p = tab + 1;
            }
        }
        if (i < 5) continue;
        char *end;
        long nr = strtol(f[0], &end, 10);
        if (end == f[0] || *end != '\0') { fail("清单编号无效", -1, f[0]); continue; }
        struct call *c = get_call((int)nr, f[1]);
        if (c->in_manifest) fail("清单重复编号", (int)nr, NULL);
        copy_field(c->name, sizeof(c->name), f[1], strlen(f[1]));
        copy_field(c->category, sizeof(c->category), f[2], strlen(f[2]));
        copy_field(c->status, sizeof(c->status), f[3], strlen(f[3]));
        copy_field(c->note, sizeof(c->note), f[4], strlen(f[4]));
        c->in_manifest = lineno;
        seen++;
    }
    fclose(fp);
    return seen;
}

static int valid_category(const char *s)
{
    static const char *cats[] = {
        "文件与目录", "文件系统", "内存", "进程", "信号", "定时与事件",
        "IPC", "网络", "安全与审计", "系统控制", "系统信息", "废弃", NULL
    };
    int i;
    for (i = 0; cats[i]; i++) if (strcmp(s, cats[i]) == 0) return 1;
    return 0;
}

static int valid_status(const char *s)
{
    return strcmp(s, "完整") == 0 || strcmp(s, "受限") == 0 ||
           strcmp(s, "简化") == 0 || strcmp(s, "废弃") == 0;
}

/* 判断入口体是否为“裸错误占位”：剥掉外层花括号后只有一条 return，
 * 返回值是某个负 errno 宏（经 ssfl_errc 或直接强转），且没有调用任何
 * 帮助函数 / 内核原语。用于拦截把未落地子系统误标成“完整/简化”的清单漂移。
 * 注意：只能看到入口层 __VA_ARGS__，common 内部固定返回 EOPNOTSUPP 的
 * 情形需要结合模块源码人工复核（见审计报告备注）。 */
static int body_is_bare_errno(const char *b)
{
    char buf[2048];
    size_t n = strlen(b);
    const char *p;
    char *q;
    static const char *errs[] = {
        "-EPERM", "-EOPNOTSUPP", "-ENOSYS", "-EAGAIN", "-EINTR",
        "-ENOTTY", "-ENODEV", NULL
    };
    int i;
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    memcpy(buf, b, n);
    buf[n] = '\0';
    p = buf;
    while (*p == ' ' || *p == '\t') p++;
    q = buf + strlen(buf);
    while (q > p && (q[-1] == ' ' || q[-1] == '\t' || q[-1] == ';')) q--;
    *q = '\0';
    if (*p == '{' && q > p && q[-1] == '}') { p++; q--; *q = '\0'; }
    while (*p == ' ' || *p == '\t') p++;
    q = buf + strlen(buf);
    while (q > p && (q[-1] == ' ' || q[-1] == '\t')) q--;
    *q = '\0';
    if (strncmp(p, "return", 6) != 0) return 0;
    /* 出现第二条 return 或帮助函数 / 内核原语调用，就不算裸占位。 */
    if (strstr(p + 6, "return") != NULL) return 0;
    if (strstr(p, "_common") != NULL || strstr(p, "entry_") != NULL ||
        strstr(p, "Schedule::") != NULL) return 0;
    for (i = 0; errs[i]; i++)
        if (strstr(p, errs[i]) != NULL) return 1;
    return 0;
}

static void check_semantics(const struct call *c)
{
    const char *b = c->body;
    if (!c->in_header || !c->in_entries || !c->in_manifest || !c->in_table) {
        fail("清单、头文件、入口表或 eco 路由表缺少该编号", c->nr, c->name);
        return;
    }
    if (!valid_category(c->category))
        fail("未知类别", c->nr, c->category);
    if (!valid_status(c->status))
        fail("未知状态", c->nr, c->status);
    if (c->note[0] == '\0')
        fail("说明为空", c->nr, c->name);
    if (strcmp(c->status, "废弃") == 0) {
        if (strcmp(b, "return ssfl_errc(-ENOSYS);") != 0)
            fail("废弃项必须只返回 -ENOSYS", c->nr, b);
    } else {
        if (strstr(b, "ENOSYS") != NULL)
            fail("非废弃项仍返回 -ENOSYS", c->nr, b);
        if (!strstr(b, "ssfl_") && !strstr(b, "entry_") &&
            !strstr(b, "Schedule::") && strcmp(b, "return 0;") != 0 &&
            !strstr(b, "proc_t") && !strstr(b, "thread_t"))
            fail("非废弃项未接到帮助函数或内核原语", c->nr, b);
        if (strcmp(c->status, "受限") == 0 &&
            !strstr(b, "-EPERM") && !strstr(b, "-EOPNOTSUPP") &&
            !strstr(b, "-EINTR") && !strstr(b, "set_numa_stub") &&
            !strstr(b, "ssfl_ext_") &&
            !strstr(b, "ssfl_fsopen_like") &&
            !strstr(b, "ssfl_memfd_secret_common"))
            fail("受限项未返回明确错误码", c->nr, b);
        if (strcmp(c->status, "完整") == 0 && body_is_bare_errno(b))
            fail("完整项不能是裸错误占位", c->nr, b);
        if (strcmp(c->status, "简化") == 0 && body_is_bare_errno(b))
            fail("简化项不能是裸拒绝错误占位", c->nr, b);
    }
    if (strcmp(c->category, "废弃") == 0 && strcmp(c->status, "废弃") != 0)
        fail("废弃类别项状态必须为废弃", c->nr, c->name);
}

int main(int argc, char **argv)
{
    int i;
    int n_header, n_entries, n_table, n_manifest;
    int full = 0, limited = 0, simple = 0, obsolete = 0;
    if (argc != 5) {
        fprintf(stderr, "用法: %s <manifest.tsv> <ssfl_linux.h> <ssfl_entries.cpp> <ssfl_syscall_table.cpp>\n", argv[0]);
        return 2;
    }
    n_manifest = load_manifest(argv[1]);
    n_header = load_header(argv[2]);
    n_entries = load_entries(argv[3]);
    n_table = load_table(argv[4]);
    if (n_manifest != n_header || n_header != n_entries || n_entries != n_table)
        fail("四份清单数量不一致", -1, "");
    for (i = 0; i < call_count; i++) {
        check_semantics(&calls[i]);
        if (strcmp(calls[i].status, "完整") == 0) full++;
        else if (strcmp(calls[i].status, "受限") == 0) limited++;
        else if (strcmp(calls[i].status, "简化") == 0) simple++;
        else if (strcmp(calls[i].status, "废弃") == 0) obsolete++;
    }
    /* 废弃/不存在调用号在 x86_64 上集合固定为 19 个；其余三类数量全部由
     * manifest 状态动态统计，不在此硬编码预期值。 */
    if (obsolete != 19)
        fail("废弃项数量应为 19", -1, "");
    if (declared_supported < 0) {
        fail("未在入口文件找到 g_supported_count 声明", -1, "");
    } else if (declared_supported != full + limited + simple) {
        fail("g_supported_count 与 完整+受限+简化 数量不一致", -1, "");
    }
    if (full + limited + simple != call_count - obsolete)
        fail("有效入口数量与清单总数不一致", -1, "");
    if (errors) {
        printf("[FAIL] SSFL 系统调用审计失败：%d 项错误\n", errors);
        return 1;
    }
    printf("[OK] SSFL 系统调用审计通过：%d 个入口（完整 %d，受限 %d，简化 %d，废弃 %d）\n",
           call_count, full, limited, simple, obsolete);
    return 0;
}