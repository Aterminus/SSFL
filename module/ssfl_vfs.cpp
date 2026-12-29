// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 虚拟文件地址层与基础文件读写：路径规范化、VFS 后端分派、打开/读写/目录/元数据/读链接。 */
#include "ssfl_internal.h"

/* 根视图记录由 ssfl_ext_ctrl.cpp 维护（按进程）；此处只读取，原型在本文件局部声明，
 * 避免改动 internal.h。 */
extern "C" int32_t ssfl_ext_ctrl_get_root(int32_t pid, char *buf, uint32_t cap);

/* norm 是否位于 root 之下（相等或 root + "/" 前缀）。root 为 "/" 或缺省时恒真。 */
static bool ssfl_vpath_within_root(const char *norm, const char *root)
{
    if (!root || root[0] == '\0' || ssfl_streq(root, "/")) return true;
    if (ssfl_streq(norm, root)) return true;
    size_t rl = ssfl_strlen(root);
    return ssfl_has_prefix(norm, root) && norm[rl] == '/';
}

/* 系统虚拟命名空间（/proc、/dev）不落在被隔离的真实 FS 树内，根边界校验豁免。 */
static bool ssfl_vpath_is_system_virt(const char *v)
{
    return ssfl_streq(v, "/proc") || ssfl_has_prefix(v, "/proc/") ||
           ssfl_streq(v, "/dev") || ssfl_has_prefix(v, "/dev/");
}

/* "/mp" 本身查挂载表/开目录要补尾斜杠；子路径保持原样。 */
void ssfl_root_slash(char *path, uint32_t cap)
{
    size_t len = ssfl_strlen(path);
    bool second = false;
    for (size_t i = 1; i < len; i++) {
        if (path[i] == '/') { second = true; break; }
    }
    if (!second && len + 1u < cap) {
        path[len] = '/';
        path[len + 1u] = '\0';
    }
}

int32_t ssfl_norm_rc(int32_t rc)
{
    if (rc > 0) return -rc;
    return rc;
}

/* VFS 解析路径所属挂载点，按 fstype 自动选择 SkyExt4 / SkyFAT 后端。 */
uint32_t ssfl_fs_fstype(const char *rpath)
{
    if (!ssfl_vfs || !rpath) return KMOD_VFS_FST_EXT4;
    char p[kPathMax];
    ssfl_strcpy_cap(p, sizeof(p), rpath);
    ssfl_root_slash(p, sizeof(p));
    kmod_vfs_mount_info_t info;
    ssfl_memset(&info, 0, sizeof(info));
    info.version = KMOD_VFS_MOUNT_INFO_VERSION;
    info.size = (uint32_t)sizeof(kmod_vfs_mount_info_t);
    if (ssfl_vfs->resolve(p, &info) == 0 && info.fstype != KMOD_VFS_FST_UNKNOWN)
        return info.fstype;
    return KMOD_VFS_FST_EXT4;
}

constexpr size_t kDirStoreSize =
    sizeof(ext4_dir) > sizeof(SkyFatDir) ? sizeof(ext4_dir) : sizeof(SkyFatDir);

int32_t ssfl_fs_dir_open_raw(void *store, const char *rpath,
                                    uint32_t *fst_out)
{
    if (!store || !rpath) return -EINVAL;
    char p[kPathMax];
    ssfl_strcpy_cap(p, sizeof(p), rpath);
    ssfl_root_slash(p, sizeof(p));
    uint32_t fst = ssfl_fs_fstype(p);
    if (fst_out) *fst_out = fst;
    int32_t rc;
    if (fst == KMOD_VFS_FST_FATFS)
        rc = fatfs_dir_open((SkyFatDir *)store, p);
    else
        rc = ext4_dir_open((ext4_dir *)store, p);
    return ssfl_norm_rc(rc);
}

int32_t ssfl_fs_dir_close_raw(void *store, uint32_t fst)
{
    if (!store) return -EINVAL;
    int32_t rc;
    if (fst == KMOD_VFS_FST_FATFS)
        rc = fatfs_dir_close((SkyFatDir *)store);
    else
        rc = ext4_dir_close((ext4_dir *)store);
    return ssfl_norm_rc(rc);
}

/* 读取下一条目录项；name 由调用方提供缓冲区，空项以 nlen==0 返回。 */
bool ssfl_fs_dir_next_raw(void *store, uint32_t fst, char *name,
                                 size_t cap, size_t *nlen, uint64_t *ino,
                                 uint8_t *dtype)
{
    if (!store || !name || cap == 0 || !nlen || !ino || !dtype) return false;
    *nlen = 0;
    *ino = 0;
    *dtype = 0;
    if (fst == KMOD_VFS_FST_FATFS) {
        const SkyFatDirEntry *de = fatfs_dir_next((SkyFatDir *)store);
        if (!de) return false;
        size_t n = 0;
        while (n < 255u && de->name[n]) n++;
        if (de->name_length > 0 && (size_t)de->name_length < n)
            n = de->name_length;
        if (n + 1u > cap) n = cap - 1u;
        ssfl_memcpy(name, de->name, n);
        name[n] = '\0';
        *nlen = n;
        *ino = de->slot_offset + 1u;
        *dtype = (de->attr & 0x10u) ? 4u : 8u;
        return true;
    }
    const ext4_direntry *de = ext4_dir_entry_next((ext4_dir *)store);
    if (!de) return false;
    *ino = (uint64_t)de->inode;
    if (de->inode == 0 || de->name_length == 0) {
        name[0] = '\0';
        *nlen = 0;
        return true;
    }
    size_t n = 0;
    while (n < (size_t)de->name_length && n < 255u && de->name[n]) n++;
    if (n + 1u > cap) n = cap - 1u;
    ssfl_memcpy(name, de->name, n);
    name[n] = '\0';
    *nlen = n;
    if (de->inode_type == EXT4_DE_DIR) *dtype = 4;
    else if (de->inode_type == EXT4_DE_REG_FILE) *dtype = 8;
    else if (de->inode_type == EXT4_DE_SYMLINK) *dtype = 10;
    return true;
}

int32_t ssfl_real_dir_exists(const char *rpath)
{
    if (!rpath || rpath[0] != '/') return -ENOENT;
    alignas(16) uint8_t store[kDirStoreSize];
    ssfl_memset(store, 0, sizeof(store));
    uint32_t fst = KMOD_VFS_FST_EXT4;
    int32_t rc = ssfl_fs_dir_open_raw(store, rpath, &fst);
    if (rc != 0) return rc;
    ssfl_fs_dir_close_raw(store, fst);
    return 0;
}

int32_t ssfl_fs_dir_mk_rpath(const char *rpath)
{
    if (!rpath || rpath[0] != '/') return -ENOENT;
    char p[kPathMax];
    ssfl_strcpy_cap(p, sizeof(p), rpath);
    ssfl_root_slash(p, sizeof(p));
    uint32_t fst = ssfl_fs_fstype(p);
    int32_t rc;
    if (fst == KMOD_VFS_FST_FATFS)
        rc = fatfs_dir_mk(p);
    else
        rc = ext4_dir_mk(p);
    return ssfl_norm_rc(rc);
}

int32_t ssfl_tmp_ensure(void)
{
    if (ssfl_real_dir_exists(kSsflTmpBacking) == 0) return 0;
    int32_t rc = ssfl_fs_dir_mk_rpath(kSsflTmpBacking);
    if (rc == 0) return 0;
    if (ssfl_real_dir_exists(kSsflTmpBacking) == 0) return 0;
    return rc;
}

/* 虚拟路径 -> 真实 VFS 路径；只有 /mp 与 /tmp 两个挂载映射。 */
int32_t ssfl_vpath_to_rpath(const char *vpath, char *out, uint32_t cap)
{
    if (!vpath || !out || cap == 0) return -EINVAL;
    if (ssfl_streq(vpath, "/mp") || ssfl_has_prefix(vpath, "/mp/")) {
        size_t len = ssfl_strlen(vpath);
        if (len + 1u > cap) return -ENAMETOOLONG;
        ssfl_memcpy(out, vpath, len + 1u);
        return 0;
    }
    if (ssfl_streq(vpath, "/tmp")) {
        int32_t rc = ssfl_tmp_ensure();
        if (rc < 0) return rc;
        size_t len = ssfl_strlen(kSsflTmpBacking);
        if (len + 1u > cap) return -ENAMETOOLONG;
        ssfl_memcpy(out, kSsflTmpBacking, len + 1u);
        return 0;
    }
    if (ssfl_has_prefix(vpath, "/tmp/")) {
        int32_t rc = ssfl_tmp_ensure();
        if (rc < 0) return rc;
        size_t blen = ssfl_strlen(kSsflTmpBacking);
        size_t slen = ssfl_strlen(vpath + 4); /* vpath+4 以 '/' 开头 */
        if (blen + slen + 1u > cap) return -ENAMETOOLONG;
        ssfl_memcpy(out, kSsflTmpBacking, blen);
        ssfl_memcpy(out + blen, vpath + 4, slen + 1u);
        return 0;
    }
    return -EINVAL;
}

/* 规范化绝对虚拟路径：折叠 //、.、..；越界返回 -ENAMETOOLONG。 */
int32_t ssfl_normalize_vpath(const char *in, char *out, uint32_t cap)
{
    if (!in || !out || cap == 0) return -EINVAL;
    if (in[0] != '/') return -EINVAL;
    uint16_t seg_off[64];
    uint16_t seg_len[64];
    int32_t nseg = 0;
    uint32_t i = 0;
    while (in[i]) {
        while (in[i] == '/') i++;
        if (!in[i]) break;
        uint32_t j = i;
        while (in[j] && in[j] != '/') j++;
        uint32_t len = j - i;
        if (len == 1u && in[i] == '.') {
            /* 跳过 */
        } else if (len == 2u && in[i] == '.' && in[i + 1u] == '.') {
            if (nseg > 0) nseg--;
        } else {
            if (len > 255u || nseg >= 64) return -ENAMETOOLONG;
            seg_off[nseg] = (uint16_t)i;
            seg_len[nseg] = (uint16_t)len;
            nseg++;
        }
        i = j;
    }
    if (nseg == 0) {
        if (cap < 2u) return -ENAMETOOLONG;
        out[0] = '/';
        out[1] = '\0';
        return 0;
    }
    uint32_t pos = 0;
    for (int32_t k = 0; k < nseg; k++) {
        if (pos + 1u + seg_len[k] + 1u > cap) return -ENAMETOOLONG;
        out[pos++] = '/';
        ssfl_memcpy(out + pos, in + seg_off[k], seg_len[k]);
        pos += seg_len[k];
    }
    out[pos] = '\0';
    return 0;
}

int32_t ssfl_classify_vpath(const char *vpath, ssfl_path_info *pi)
{
    if (!vpath || !pi) return -EINVAL;
    ssfl_memset(pi, 0, sizeof(*pi));
    ssfl_strcpy_cap(pi->vpath, sizeof(pi->vpath), vpath);
    pi->kind = SSFL_VK_NONE;
    if (ssfl_streq(vpath, "/")) {
        pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_ROOT; return 0;
    }
    if (ssfl_streq(vpath, "/dev")) {
        pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_DEV; return 0;
    }
    if (ssfl_streq(vpath, "/dev/null")) { pi->kind = SSFL_VK_DEV_NULL; return 0; }
    if (ssfl_streq(vpath, "/dev/zero")) { pi->kind = SSFL_VK_DEV_ZERO; return 0; }
    if (ssfl_streq(vpath, "/dev/urandom") || ssfl_streq(vpath, "/dev/random")) {
        pi->kind = SSFL_VK_DEV_URANDOM; return 0;
    }
    if (ssfl_streq(vpath, "/dev/full")) { pi->kind = SSFL_VK_DEV_FULL; return 0; }
    if (ssfl_streq(vpath, "/proc") || ssfl_has_prefix(vpath, "/proc/")) {
        if (ssfl_streq(vpath, "/proc")) {
            pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_PROC; return 0;
        }
        if (ssfl_streq(vpath, "/proc/self")) {
            pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_PROC_SELF; return 0;
        }
        if (ssfl_streq(vpath, "/proc/self/fd")) {
            pi->kind = SSFL_VK_VDIR; pi->vdir = SSFL_VD_PROC_FD; return 0;
        }
        if (ssfl_streq(vpath, "/proc/self/cwd")) {
            pi->kind = SSFL_VK_PROC_CWD_LINK; return 0;
        }
        if (ssfl_streq(vpath, "/proc/self/exe")) {
            if (ssfl_proc_exe_copy(ssfl_cur_pid(), pi->rpath, sizeof(pi->rpath)) < 0)
                return -ENOENT;
            pi->kind = SSFL_VK_PROC_EXE_LINK; return 0;
        }
        if (ssfl_has_prefix(vpath, "/proc/self/fd/")) {
            const char *s = vpath + 14; /* strlen("/proc/self/fd/") */
            int32_t n = 0;
            bool any = false;
            while (*s) {
                if (*s < '0' || *s > '9') return -ENOENT;
                any = true;
                if (n > 100000) return -ENOENT;
                n = n * 10 + (*s - '0');
                s++;
            }
            if (!any) return -ENOENT;
            pi->kind = SSFL_VK_PROC_FD_LINK;
            pi->proc_fd = n;
            return 0;
        }
        return -ENOENT;
    }
    if (ssfl_streq(vpath, "/tmp") || ssfl_has_prefix(vpath, "/tmp/") ||
        ssfl_streq(vpath, "/mp") || ssfl_has_prefix(vpath, "/mp/")) {
        pi->kind = SSFL_VK_REAL;
        return ssfl_vpath_to_rpath(vpath, pi->rpath, sizeof(pi->rpath));
    }
    return -ENOENT;
}

int32_t ssfl_resolve_info(uint64_t upath, int32_t dirfd, ssfl_path_info *pi)
{
    if (!pi) return -EINVAL;
    char raw[kPathMax];
    int32_t rc = ssfl_user_cstr(raw, sizeof(raw), upath);
    if (rc < 0) return rc;
    if (raw[0] == '\0') return -ENOENT;

    /* 读取当前进程记录的虚拟根视图（缺省 "/"）。 */
    char root[kPathMax];
    root[0] = '\0';
    (void)ssfl_ext_ctrl_get_root(ssfl_cur_pid(), root, sizeof(root));

    char combined[kPathMax * 2u + 2u];
    if (raw[0] == '/') {
        size_t rlen = ssfl_strlen(raw);
        if (root[0] && !ssfl_streq(root, "/")) {
            /* 绝对路径基于进程根视图拼接：root + raw（raw 以 '/' 开头）。 */
            size_t rl = ssfl_strlen(root);
            if (rl + rlen + 1u > sizeof(combined)) return -ENAMETOOLONG;
            ssfl_memcpy(combined, root, rl);
            ssfl_memcpy(combined + rl, raw, rlen + 1u);
        } else {
            if (rlen + 1u > sizeof(combined)) return -ENAMETOOLONG;
            ssfl_memcpy(combined, raw, rlen + 1u);
        }
    } else {
        char base[kPathMax];
        if (dirfd == kAT_FDCWD) {
            ssfl_get_cwd_copy(ssfl_cur_pid(), base, sizeof(base));
        } else {
            ssfl_fd_meta dir_meta;
            rc = ssfl_fd_snapshot(dirfd, &dir_meta);
            if (rc < 0) return rc;
            if (!dir_meta.is_dir) return -ENOTDIR;
            ssfl_strcpy_cap(base, sizeof(base), dir_meta.vpath);
        }
        size_t blen = ssfl_strlen(base);
        size_t rlen = ssfl_strlen(raw);
        if (blen + 1u + rlen + 1u > sizeof(combined)) return -ENAMETOOLONG;
        ssfl_memcpy(combined, base, blen);
        size_t pos = blen;
        if (pos == 0 || combined[pos - 1u] != '/') combined[pos++] = '/';
        ssfl_memcpy(combined + pos, raw, rlen + 1u);
    }
    char norm[kPathMax];
    rc = ssfl_normalize_vpath(combined, norm, sizeof(norm));
    if (rc < 0) return rc;
    /* 根边界：规范化后越出进程根视图的真实 FS 路径拒绝；系统虚拟命名空间豁免。 */
    if (root[0] && !ssfl_streq(root, "/") && !ssfl_vpath_is_system_virt(norm) &&
        !ssfl_vpath_within_root(norm, root))
        return -EACCES;
    return ssfl_classify_vpath(norm, pi);
}

bool ssfl_vinfo_is_dir(const ssfl_path_info *pi)
{
    return pi && pi->kind == SSFL_VK_VDIR;
}

uint64_t ssfl_hash_path(const char *s)
{
    uint64_t h = 1469598103934665603ull;
    if (!s) s = "";
    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 1099511628211ull;
    }
    return h ? h : 1u;
}

void ssfl_fill_stat_full(ssfl_stat *st, uint32_t mode, int64_t size,
                                uint64_t ino, uint64_t nlink, uint64_t rdev)
{
    ssfl_memset(st, 0, sizeof(*st));
    st->st_dev = 0x5353464Dull;
    st->st_ino = ino ? ino : 1u;
    st->st_nlink = nlink ? nlink : 1u;
    st->st_mode = mode;
    st->st_uid = 0u;
    st->st_gid = 0u;
    st->st_rdev = rdev;
    st->st_size = size;
    st->st_blksize = 4096;
    st->st_blocks = (size + 511) / 512;
}

void ssfl_dev_stat(const char *vpath, uint8_t kind, ssfl_stat *st)
{
    uint64_t minor = 3u;
    if (kind == SSFL_VK_DEV_ZERO) minor = 5u;
    else if (kind == SSFL_VK_DEV_URANDOM) minor = 9u;
    else if (kind == SSFL_VK_DEV_FULL) minor = 7u;
    ssfl_fill_stat_full(st, kS_IFCHR | 0666u, 0,
                        ssfl_hash_path(vpath), 1u, (1ull << 8) | minor);
}

/* 按挂载点文件系统类型取真实元数据；ext4 与 FAT 字段归一化为 Linux stat。 */
int32_t ssfl_fs_stat_rpath(const char *rpath, bool follow, ssfl_stat *st)
{
    if (!rpath || rpath[0] != '/') return -ENOENT;
    uint32_t fst = ssfl_fs_fstype(rpath);
    if (fst == KMOD_VFS_FST_FATFS) {
        SkyFatStat fs;
        ssfl_memset(&fs, 0, sizeof(fs));
        int32_t rc = ssfl_norm_rc(fatfs_stat(rpath, &fs));
        if (rc < 0) return rc;
        uint32_t mode = (fs.is_dir ? (kS_IFDIR | 0755u) : (kS_IFREG | 0644u));
        ssfl_fill_stat_full(st, mode, (int64_t)fs.size,
                            ssfl_hash_path(rpath), fs.is_dir ? 2u : 1u, 0);
        st->st_atime = fs.atime;
        st->st_mtime = fs.mtime;
        st->st_ctime = fs.ctime;
        return 0;
    }
    SkyExt4Stat es;
    ssfl_memset(&es, 0, sizeof(es));
    int32_t rc = ssfl_norm_rc(ext4_stat(rpath, &es, follow ? 1 : 0));
    if (rc < 0) return rc;
    ssfl_fill_stat_full(st, es.mode, (int64_t)es.size,
                        es.inode ? (uint64_t)es.inode : 1u,
                        es.links ? (uint64_t)es.links : 1u, 0);
    st->st_uid = es.uid;
    st->st_gid = es.gid;
    st->st_blocks = es.blocks512;
    st->st_atime = es.atime;
    st->st_mtime = es.mtime;
    st->st_ctime = es.ctime;
    return 0;
}

int32_t ssfl_stat_from_meta(const ssfl_fd_meta *m, ssfl_stat *st)
{
    if (m->kind == SSFL_VK_VDIR) {
        ssfl_fill_stat_full(st, kS_IFDIR | 0755u, 0,
                            ssfl_hash_path(m->vpath), 2u, 0);
        return 0;
    }
    if (m->kind == SSFL_VK_DEV_NULL || m->kind == SSFL_VK_DEV_ZERO ||
        m->kind == SSFL_VK_DEV_URANDOM || m->kind == SSFL_VK_DEV_FULL) {
        ssfl_dev_stat(m->vpath, m->kind, st);
        return 0;
    }
    if (m->kind == SSFL_VK_MEMFD || m->kind == SSFL_VK_EVENTFD ||
        m->kind == SSFL_VK_TIMERFD || m->kind == SSFL_VK_EPOLL ||
        m->kind == SSFL_VK_SIGNALFD || m->kind == SSFL_VK_INOTIFY ||
        m->kind == SSFL_VK_SOCKET || m->kind == SSFL_VK_MQ) {
        if (ssfl_extra_stat(m, st)) return 0;
    }
    if (m->kind == SSFL_VK_REAL) {
        char rp[kPathMax];
        if (ssfl_vpath_to_rpath(m->vpath, rp, sizeof(rp)) == 0) {
            int32_t rc = ssfl_fs_stat_rpath(rp, true, st);
            if (rc == 0) return 0;
            if (!m->is_dir && m->sky_fd >= 0) {
                uint64_t sz = 0;
                int32_t sr = ssfl_vfs->file_size(m->sky_fd, &sz);
                if (sr == 0) {
                    ssfl_fill_stat_full(st, kS_IFREG | 0644u, (int64_t)sz,
                                        ssfl_hash_path(m->vpath), 1u, 0);
                    return 0;
                }
            }
            return rc;
        }
        if (m->is_dir) {
            ssfl_fill_stat_full(st, kS_IFDIR | 0755u, 0,
                                ssfl_hash_path(m->vpath), 2u, 0);
            return 0;
        }
        uint64_t sz = 0;
        int32_t rc = ssfl_vfs->file_size(m->sky_fd, &sz);
        if (rc < 0) return rc;
        if (rc > 0) return -rc;
        ssfl_fill_stat_full(st, kS_IFREG | 0644u, (int64_t)sz,
                            ssfl_hash_path(m->vpath), 1u, 0);
        return 0;
    }
    return -EBADF;
}

int32_t ssfl_stat_from_pathinfo(const ssfl_path_info *pi, bool follow,
                                       ssfl_stat *st)
{
    if (pi->kind == SSFL_VK_VDIR) {
        ssfl_fill_stat_full(st, kS_IFDIR | 0755u, 0,
                            ssfl_hash_path(pi->vpath), 2u, 0);
        return 0;
    }
    if (pi->kind == SSFL_VK_DEV_NULL || pi->kind == SSFL_VK_DEV_ZERO ||
        pi->kind == SSFL_VK_DEV_URANDOM || pi->kind == SSFL_VK_DEV_FULL) {
        ssfl_dev_stat(pi->vpath, pi->kind, st);
        return 0;
    }
    if (pi->kind == SSFL_VK_REAL) {
        int32_t rc = ssfl_fs_stat_rpath(pi->rpath, follow, st);
        if (rc == 0) return 0;
        /* 旧挂载适配器若没有元数据接口，退回按目录/文件大小合成。 */
        if (ssfl_real_dir_exists(pi->rpath) == 0) {
            ssfl_fill_stat_full(st, kS_IFDIR | 0755u, 0,
                                ssfl_hash_path(pi->vpath), 2u, 0);
            return 0;
        }
        return rc;
    }
    return -ENOENT;
}

int32_t ssfl_open_common(uint64_t upath, int32_t dirfd, uint64_t flags,
                                uint64_t mode)
{
    (void)mode;
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return rc;
    uint32_t uflags = (uint32_t)flags;
    bool want_write = (uflags & kLinuxO_ACCMODE) != 0;
    bool create_trunc = (uflags & (kLinuxO_CREAT | kLinuxO_TRUNC)) != 0;
    uint32_t lwant = want_write ? 0x0002u : 0x0001u;
    if (pi.kind == SSFL_VK_VDIR || (uflags & kLinuxO_DIRECTORY))
        lwant = want_write ? 0x0008u : 0x0004u;
    rc = ssfl_ext_sec_landlock_check(pi.vpath, lwant);
    if (rc < 0) return rc;

    if (pi.kind == SSFL_VK_VDIR) {
        if (want_write || create_trunc) return -EISDIR;
        ssfl_fd_meta m;
        ssfl_memset(&m, 0, sizeof(m));
        m.is_dir = 1; m.sky_fd = -1; m.kind = SSFL_VK_VDIR; m.vdir = pi.vdir;
        ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
        return rc < 0 ? rc : lfd;
    }
    if (pi.kind == SSFL_VK_DEV_NULL || pi.kind == SSFL_VK_DEV_ZERO ||
        pi.kind == SSFL_VK_DEV_URANDOM || pi.kind == SSFL_VK_DEV_FULL) {
        if (uflags & kLinuxO_DIRECTORY) return -ENOTDIR;
        ssfl_fd_meta m;
        ssfl_memset(&m, 0, sizeof(m));
        m.is_dir = 0; m.sky_fd = -1; m.kind = pi.kind; m.vdir = SSFL_VD_NONE;
        ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
        return rc < 0 ? rc : lfd;
    }
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        if (rc < 0) return rc;
        if ((uflags & kLinuxO_DIRECTORY) && !tm.is_dir) return -ENOTDIR;
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&tm, tm.flags, &lfd);
        return rc < 0 ? rc : lfd;
    }
    if (pi.kind == SSFL_VK_PROC_EXE_LINK) {
        if (want_write || create_trunc || (uflags & kLinuxO_DIRECTORY))
            return -EACCES;
        ssfl_path_info ti;
        rc = ssfl_classify_vpath(pi.rpath, &ti);
        if (rc < 0) return rc;
        if (ti.kind != SSFL_VK_REAL) return -ENOENT;
        int32_t sky_fd = -1;
        rc = ssfl_vfs->open(ti.rpath, uflags & kVfsFlagMask, &sky_fd);
        if (rc != 0) return rc;
        ssfl_fd_meta m;
        ssfl_memset(&m, 0, sizeof(m));
        m.is_dir = 0; m.sky_fd = sky_fd; m.kind = SSFL_VK_REAL;
        ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), ti.vpath);
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
        if (rc < 0) ssfl_vfs->close(sky_fd);
        return rc < 0 ? rc : lfd;
    }
    if (pi.kind == SSFL_VK_PROC_CWD_LINK) {
        if (want_write || create_trunc) return -EISDIR;
        char cwd[kPathMax];
        ssfl_get_cwd_copy(ssfl_cur_pid(), cwd, sizeof(cwd));
        ssfl_path_info ti;
        rc = ssfl_classify_vpath(cwd, &ti);
        if (rc < 0) return rc;
        if (!ssfl_vinfo_is_dir(&ti) && ti.kind != SSFL_VK_REAL) return -ENOTDIR;
        if (ti.kind == SSFL_VK_REAL && ssfl_real_dir_exists(ti.rpath) != 0)
            return -ENOTDIR;
        ssfl_fd_meta m;
        ssfl_memset(&m, 0, sizeof(m));
        m.is_dir = 1; m.sky_fd = -1;
        m.kind = ti.kind; m.vdir = ti.vdir;
        ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), ti.vpath);
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
        return rc < 0 ? rc : lfd;
    }
    if (pi.kind != SSFL_VK_REAL) return -ENOENT;

    bool force_dir = (uflags & kLinuxO_DIRECTORY) != 0;
    if (force_dir) {
        rc = ssfl_real_dir_exists(pi.rpath);
        if (rc == 0) {
            ssfl_fd_meta m;
            ssfl_memset(&m, 0, sizeof(m));
            m.is_dir = 1; m.sky_fd = -1; m.kind = SSFL_VK_REAL;
            ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
            int32_t lfd = -1;
            rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
            return rc < 0 ? rc : lfd;
        }
        int32_t sk = -1;
        int32_t fr = ssfl_vfs->open(pi.rpath, KMOD_VFS_O_RDONLY, &sk);
        if (fr == 0) {
            ssfl_vfs->close(sk);
            return -ENOTDIR;
        }
        return rc;
    }

    uint32_t vflags = uflags & kVfsFlagMask;
    int32_t sky_fd = -1;
    ssfl_stat st_before;
    bool existed = (ssfl_stat_path_internal(upath, dirfd, true, &st_before) == 0);
    /* 按当前 fsuid/fsgid/附加组做 UNIX 权限门禁；已存在文件校验 R/W，
     * 新建文件先校验父目录 W|X。 */
    {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *cur = ssfl_proc_find_locked(ssfl_cur_pid(), true);
        ssfl_cred_sync_from_kernel(cur);
        if (existed) {
            uint32_t want = kSsflAccessROk;
            if ((uflags & kLinuxO_ACCMODE) == kLinuxO_WRONLY)
                want = kSsflAccessWOk;
            else if ((uflags & kLinuxO_ACCMODE) == kLinuxO_RDWR)
                want = kSsflAccessROk | kSsflAccessWOk;
            if (uflags & kLinuxO_TRUNC) want |= kSsflAccessWOk;
            if (ssfl_perm_check(cur, st_before.st_mode, st_before.st_uid,
                                st_before.st_gid, want) != 0) {
                ssfl_unlock(fl);
                return -EACCES;
            }
        } else if (uflags & kLinuxO_CREAT) {
            char par[kPathMax];
            ssfl_parent_rpath(pi.rpath, par, sizeof(par));
            ssfl_stat stp;
            if (ssfl_fs_stat_rpath(par, true, &stp) == 0 &&
                ssfl_perm_check(cur, stp.st_mode, stp.st_uid, stp.st_gid,
                                kSsflAccessWOk | kSsflAccessXOk) != 0) {
                ssfl_unlock(fl);
                return -EACCES;
            }
        }
        ssfl_unlock(fl);
    }
    rc = ssfl_vfs->open(pi.rpath, vflags, &sky_fd);
    if (rc == 0) {
        const char *bname = pi.vpath;
        for (const char *q = pi.vpath; *q; q++) if (*q == '/') bname = q + 1;
        ssfl_inotify_emit(pi.vpath, 0x20u, bname); /* IN_OPEN */
        if ((uflags & kLinuxO_CREAT) && !existed) {
            ssfl_inotify_emit(pi.vpath, 0x100u, bname); /* IN_CREATE */
            /* 新建对象按 umask 落权限，并归当前 fsuid/fsgid 所有（仅 ext4）。 */
            if (ssfl_fs_fstype(pi.rpath) != KMOD_VFS_FST_FATFS) {
                uint64_t fl = ssfl_lock();
                ssfl_proc_state *cur = ssfl_proc_find_locked(ssfl_cur_pid(), true);
                uint32_t new_mode = ((uint32_t)mode & 0777u) &
                                    ~(cur ? cur->umask : 022u);
                uint32_t cfsuid = cur ? cur->fsuid : 0u;
                uint32_t cfsgid = cur ? cur->fsgid : 0u;
                ssfl_unlock(fl);
                ext4_chmod(pi.rpath, new_mode);
                ext4_chown(pi.rpath, cfsuid, cfsgid);
            }
        }
        ssfl_fd_meta m;
        ssfl_memset(&m, 0, sizeof(m));
        m.is_dir = 0; m.sky_fd = sky_fd; m.kind = SSFL_VK_REAL;
        ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
        int32_t lfd = -1;
        rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
        if (rc < 0) ssfl_vfs->close(sky_fd);
        return rc < 0 ? rc : lfd;
    }
    int32_t open_err = rc < 0 ? (rc > -4096 ? rc : -EIO) : -rc;
    if (!want_write && !create_trunc) {
        if (ssfl_real_dir_exists(pi.rpath) == 0) {
            ssfl_fd_meta m;
            ssfl_memset(&m, 0, sizeof(m));
            m.is_dir = 1; m.sky_fd = -1; m.kind = SSFL_VK_REAL;
            ssfl_strcpy_cap(m.vpath, sizeof(m.vpath), pi.vpath);
            int32_t lfd = -1;
            rc = ssfl_alloc_fd_meta(&m, uflags, &lfd);
            return rc < 0 ? rc : lfd;
        }
    }
    return open_err;
}

uint64_t ssfl_close_common(uint64_t fd_raw)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 0) return (uint64_t)(int64_t)-EBADF;
    if (lfd < 3) return 0; /* 标准流为虚拟句柄，close 不报错 */
    if (lfd >= kMaxFd) return (uint64_t)(int64_t)-EBADF;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;

    int32_t sky_fd = -1;
    bool close_sky = false;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
    ssfl_fd_entry *e = ssfl_fd_locked(p, lfd);
    if (!e) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-EBADF;
    }
    if (e->kind == SSFL_VK_REAL && !e->is_dir && e->sky_fd >= 0) {
        sky_fd = e->sky_fd;
        bool other = false;
        for (int32_t i = 3; i < kMaxFd; i++) {
            if (i == lfd) continue;
            ssfl_fd_entry *o = &p->fds[i];
            if (o->used && o->kind == SSFL_VK_REAL && !o->is_dir &&
                o->sky_fd == sky_fd) {
                other = true; break;
            }
        }
        close_sky = !other;
    }
    if (e->kind == SSFL_VK_PIPE)
        ssfl_pipe_ref_locked(e->pipe_id, e->pipe_end, -1);
    else if (e->kind == SSFL_VK_MEMFD || e->kind == SSFL_VK_EVENTFD ||
             e->kind == SSFL_VK_TIMERFD || e->kind == SSFL_VK_EPOLL ||
             e->kind == SSFL_VK_SIGNALFD || e->kind == SSFL_VK_INOTIFY ||
             e->kind == SSFL_VK_SOCKET || e->kind == SSFL_VK_MQ)
        ssfl_extra_close(e->kind, e->obj_id);
    ssfl_memset(e, 0, sizeof(*e));
    ssfl_unlock(fl);
    if (close_sky) ssfl_vfs->close(sky_fd);
    return 0;
}

uint64_t ssfl_pipe_read_common(const ssfl_fd_meta *m, uint64_t ubuf,
                                      uint64_t count)
{
    if (m->pipe_end != 0) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return 0;
    uint8_t kbuf[256];
    uint64_t done = 0;
    while (done < count) {
        uint64_t want = count - done;
        if (want > sizeof(kbuf)) want = sizeof(kbuf);
        uint64_t got = 0;
        for (;;) {
            uint64_t fl = ssfl_lock();
            ssfl_pipe *pp = (m->pipe_id >= 0 && m->pipe_id < kMaxPipes)
                            ? &g_pipes[m->pipe_id] : nullptr;
            if (!pp || !pp->used) {
                ssfl_unlock(fl);
                return done > 0 ? done : (uint64_t)(int64_t)-EBADF;
            }
            if (pp->count > 0) {
                while (got < want && pp->count > 0) {
                    kbuf[got++] = pp->data[pp->head];
                    pp->head = (pp->head + 1u) % kPipeBufSize;
                    pp->count--;
                }
                ssfl_unlock(fl);
                break;
            }
            if (pp->writers <= 0) {
                ssfl_unlock(fl);
                if (done == 0) return 0;
                return done;
            }
            bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0;
            ssfl_unlock(fl);
            if (nonblock) return done > 0 ? done : (uint64_t)(int64_t)-EAGAIN;
            Schedule::Yield();
        }
        if (!ssfl_copy_to_user(ubuf + done, kbuf, got))
            return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
        done += got;
        if (got < want) break;
    }
    return done;
}

uint64_t ssfl_pipe_write_common(const ssfl_fd_meta *m, uint64_t ubuf,
                                       uint64_t count)
{
    if (m->pipe_end != 1) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return 0;
    uint8_t kbuf[256];
    uint64_t done = 0;
    while (done < count) {
        uint64_t want = count - done;
        if (want > sizeof(kbuf)) want = sizeof(kbuf);
        if (!ssfl_copy_from_user(kbuf, ubuf + done, want))
            return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
        uint64_t put = 0;
        for (;;) {
            uint64_t fl = ssfl_lock();
            ssfl_pipe *pp = (m->pipe_id >= 0 && m->pipe_id < kMaxPipes)
                            ? &g_pipes[m->pipe_id] : nullptr;
            if (!pp || !pp->used || pp->readers <= 0) {
                ssfl_unlock(fl);
                return done > 0 ? done : (uint64_t)(int64_t)-EPIPE;
            }
            while (put < want && pp->count < kPipeBufSize) {
                pp->data[pp->tail] = kbuf[put++];
                pp->tail = (pp->tail + 1u) % kPipeBufSize;
                pp->count++;
            }
            if (put > 0) {
                ssfl_unlock(fl);
                break;
            }
            bool nonblock = (m->flags & kLinuxO_NONBLOCK) != 0;
            ssfl_unlock(fl);
            if (nonblock) return done > 0 ? done : (uint64_t)(int64_t)-EAGAIN;
            Schedule::Yield();
        }
        done += put;
        if (put < want) break;
    }
    return done;
}


uint64_t ssfl_read_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd == 0) return 0; /* 虚拟标准输入：无输入源，返回 EOF */
    if (lfd < 3) return (uint64_t)(int64_t)-EBADF;

    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (count == 0) return 0;
    if (m.is_dir) return (uint64_t)(int64_t)-EISDIR;

    if (m.kind == SSFL_VK_PIPE) return ssfl_pipe_read_common(&m, ubuf, count);
    if (m.kind == SSFL_VK_DEV_NULL) return 0;
    if (m.kind == SSFL_VK_DEV_ZERO || m.kind == SSFL_VK_DEV_FULL) {
        uint8_t zeros[256];
        ssfl_memset(zeros, 0, sizeof(zeros));
        uint64_t done = 0;
        while (done < count) {
            uint64_t chunk = count - done;
            if (chunk > sizeof(zeros)) chunk = sizeof(zeros);
            if (!ssfl_copy_to_user(ubuf + done, zeros, chunk))
                return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
            done += chunk;
        }
        return done;
    }
    if (m.kind == SSFL_VK_DEV_URANDOM) {
        uint8_t kbuf[256];
        uint64_t done = 0;
        while (done < count) {
            uint64_t chunk = count - done;
            if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
            KmodSeatRandomFill(kbuf, chunk);
            if (!ssfl_copy_to_user(ubuf + done, kbuf, chunk))
                return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
            done += chunk;
        }
        return done;
    }
    if (m.kind == SSFL_VK_MEMFD || m.kind == SSFL_VK_EVENTFD ||
        m.kind == SSFL_VK_TIMERFD || m.kind == SSFL_VK_EPOLL ||
        m.kind == SSFL_VK_SIGNALFD || m.kind == SSFL_VK_INOTIFY ||
        m.kind == SSFL_VK_SOCKET || m.kind == SSFL_VK_MQ) {
        uint64_t out = 0;
        if (ssfl_extra_read(&m, ubuf, count, &out)) return out;
    }
    if (m.kind != SSFL_VK_REAL || m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;

    uint8_t kbuf[512];
    uint64_t total = 0;
    while (total < count) {
        uint64_t want = count - total;
        if (want > sizeof(kbuf)) want = sizeof(kbuf);
        uint64_t got = 0;
        rc = ssfl_vfs->read(m.sky_fd, kbuf, want, &got);
        if (rc < 0) return total > 0 ? total : (uint64_t)(int64_t)rc;
        if (rc > 0) return total > 0 ? total : (uint64_t)(int64_t)-rc;
        if (got == 0) break;
        if (!ssfl_copy_to_user(ubuf + total, kbuf, got))
            return total > 0 ? total : (uint64_t)(int64_t)-EFAULT;
        total += got;
        if (got < want) break;
    }
    return total;
}

uint64_t ssfl_write_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd == 1 || lfd == 2) {
        uint8_t kbuf[128];
        uint64_t done = 0;
        while (done < count) {
            uint64_t want = count - done;
            if (want > sizeof(kbuf)) want = sizeof(kbuf);
            if (!ssfl_copy_from_user(kbuf, ubuf + done, want))
                return done > 0 ? done : (uint64_t)(int64_t)-EFAULT;
            for (uint64_t i = 0; i < want; i++) Serial::_Write((char)kbuf[i]);
            done += want;
        }
        return count;
    }
    if (lfd == 0 || lfd < 0) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return 0;

    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EBADF;
    if (m.kind == SSFL_VK_PIPE) return ssfl_pipe_write_common(&m, ubuf, count);
    if (m.kind == SSFL_VK_DEV_NULL || m.kind == SSFL_VK_DEV_ZERO ||
        m.kind == SSFL_VK_DEV_URANDOM) {
        return count;
    }
    if (m.kind == SSFL_VK_DEV_FULL) return (uint64_t)(int64_t)-ENOSPC;
    if (m.kind == SSFL_VK_MEMFD || m.kind == SSFL_VK_EVENTFD ||
        m.kind == SSFL_VK_TIMERFD || m.kind == SSFL_VK_EPOLL ||
        m.kind == SSFL_VK_SIGNALFD || m.kind == SSFL_VK_INOTIFY ||
        m.kind == SSFL_VK_SOCKET || m.kind == SSFL_VK_MQ) {
        uint64_t out = 0;
        if (ssfl_extra_write(&m, ubuf, count, &out)) return out;
    }
    if (m.kind != SSFL_VK_REAL || m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;

    uint8_t kbuf[512];
    uint64_t total = 0;
    while (total < count) {
        uint64_t want = count - total;
        if (want > sizeof(kbuf)) want = sizeof(kbuf);
        if (!ssfl_copy_from_user(kbuf, ubuf + total, want))
            return total > 0 ? total : (uint64_t)(int64_t)-EFAULT;
        uint64_t wrote = 0;
        rc = ssfl_vfs->write(m.sky_fd, kbuf, want, &wrote);
        if (rc < 0) return total > 0 ? total : (uint64_t)(int64_t)rc;
        if (rc > 0) return total > 0 ? total : (uint64_t)(int64_t)-rc;
        total += wrote;
        if (wrote < want) break;
    }
    if (total > 0) {
        const char *bname = m.vpath;
        for (const char *q = m.vpath; *q; q++) if (*q == '/') bname = q + 1;
        ssfl_inotify_emit(m.vpath, 0x2u, bname); /* IN_MODIFY */
    }
    return total;
}

uint64_t ssfl_pread_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count,
                                  uint64_t offset)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-ESPIPE;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EISDIR;
    if (m.kind == SSFL_VK_PIPE) return (uint64_t)(int64_t)-ESPIPE;
    {
        bool handled = false;
        uint64_t out = ssfl_extra_read_pread(&m, ubuf, count, offset, &handled);
        if (handled) return out;
    }
    if (m.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-ESPIPE;
    if (m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;
    uint64_t saved = 0;
    rc = ssfl_vfs->seek(m.sky_fd, 0, KMOD_VFS_SEEK_CUR, &saved);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_vfs->seek(m.sky_fd, offset, KMOD_VFS_SEEK_SET, &saved);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    uint64_t res = ssfl_read_common(fd_raw, ubuf, count);
    uint64_t tmp = 0;
    ssfl_vfs->seek(m.sky_fd, saved, KMOD_VFS_SEEK_SET, &tmp);
    return res;
}

uint64_t ssfl_pwrite_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count,
                                   uint64_t offset)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-ESPIPE;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EBADF;
    if (m.kind == SSFL_VK_PIPE) return (uint64_t)(int64_t)-ESPIPE;
    {
        bool handled = false;
        uint64_t out = ssfl_extra_write_pwrite(&m, ubuf, count, offset, &handled);
        if (handled) return out;
    }
    if (m.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-ESPIPE;
    if (m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;
    uint64_t saved = 0;
    rc = ssfl_vfs->seek(m.sky_fd, 0, KMOD_VFS_SEEK_CUR, &saved);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_vfs->seek(m.sky_fd, offset, KMOD_VFS_SEEK_SET, &saved);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    uint64_t res = ssfl_write_common(fd_raw, ubuf, count);
    uint64_t tmp = 0;
    ssfl_vfs->seek(m.sky_fd, saved, KMOD_VFS_SEEK_SET, &tmp);
    return res;
}

uint64_t ssfl_lseek_common(uint64_t fd_raw, int64_t offset, uint64_t whence)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-ESPIPE;
    if (whence > 2u) return (uint64_t)(int64_t)-EINVAL;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (m.is_dir) return (uint64_t)(int64_t)-EINVAL;
    if (m.kind == SSFL_VK_PIPE) return (uint64_t)(int64_t)-ESPIPE;
    if (m.kind != SSFL_VK_REAL) {
        uint64_t out = 0;
        if (ssfl_extra_lseek(&m, offset, whence, &out)) return out;
        return (uint64_t)(int64_t)-ESPIPE;
    }
    if (m.sky_fd < 0) return (uint64_t)(int64_t)-EBADF;
    uint64_t cur = 0;
    rc = ssfl_vfs->seek(m.sky_fd, 0, KMOD_VFS_SEEK_CUR, &cur);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    int64_t target = offset;
    if (whence == 1u) {
        target = (int64_t)cur + offset;
    } else if (whence == 2u) {
        uint64_t sz = 0;
        rc = ssfl_vfs->file_size(m.sky_fd, &sz);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        target = (int64_t)sz + offset;
    }
    if (target < 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t pos = 0;
    rc = ssfl_vfs->seek(m.sky_fd, (uint64_t)target, KMOD_VFS_SEEK_SET, &pos);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    return pos;
}

uint64_t ssfl_fstat_common(uint64_t fd_raw, uint64_t ubuf)
{
    int32_t lfd = (int32_t)fd_raw;
    ssfl_stat st;
    if (lfd >= 0 && lfd < 3) {
        ssfl_fill_stat_full(&st, kS_IFCHR | 0666u, 0, 0x1000u + (uint64_t)lfd, 1u, 0);
        if (!ssfl_copy_to_user(ubuf, &st, sizeof(st)))
            return (uint64_t)(int64_t)-EFAULT;
        return 0;
    }
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    rc = ssfl_stat_from_meta(&m, &st);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!ssfl_copy_to_user(ubuf, &st, sizeof(st)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

int32_t ssfl_stat_path_internal(uint64_t upath, int32_t dirfd,
                                       bool follow, ssfl_stat *st)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return rc;
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        if (rc < 0) return rc;
        if (!follow) {
            size_t len = ssfl_strlen(tm.vpath);
            ssfl_fill_stat_full(st, kS_IFLNK | 0777u, (int64_t)len,
                                ssfl_hash_path(pi.vpath), 1u, 0);
            return 0;
        }
        return ssfl_stat_from_meta(&tm, st);
    }
    if (pi.kind == SSFL_VK_PROC_EXE_LINK) {
        const char *exe = pi.rpath;
        if (!follow) {
            ssfl_fill_stat_full(st, kS_IFLNK | 0777u, (int64_t)ssfl_strlen(exe),
                                ssfl_hash_path(pi.vpath), 1u, 0);
            return 0;
        }
        ssfl_path_info ti;
        rc = ssfl_classify_vpath(exe, &ti);
        if (rc < 0) return rc;
        return ssfl_stat_from_pathinfo(&ti, true, st);
    }
    if (pi.kind == SSFL_VK_PROC_CWD_LINK) {
        char cwd[kPathMax];
        ssfl_get_cwd_copy(ssfl_cur_pid(), cwd, sizeof(cwd));
        if (!follow) {
            size_t len = ssfl_strlen(cwd);
            ssfl_fill_stat_full(st, kS_IFLNK | 0777u, (int64_t)len,
                                ssfl_hash_path(pi.vpath), 1u, 0);
            return 0;
        }
        ssfl_path_info ti;
        rc = ssfl_classify_vpath(cwd, &ti);
        if (rc < 0) return rc;
        return ssfl_stat_from_pathinfo(&ti, true, st);
    }
    return ssfl_stat_from_pathinfo(&pi, follow, st);
}

uint64_t ssfl_stat_common(uint64_t upath, int32_t dirfd, uint64_t ubuf,
                                 bool follow)
{
    ssfl_stat st;
    int32_t rc = ssfl_stat_path_internal(upath, dirfd, follow, &st);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!ssfl_copy_to_user(ubuf, &st, sizeof(st)))
        return (uint64_t)(int64_t)-EFAULT;
    return 0;
}

uint64_t ssfl_access_common(uint64_t upath, int32_t dirfd, uint32_t mode)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (pi.kind == SSFL_VK_VDIR || pi.kind == SSFL_VK_DEV_NULL ||
        pi.kind == SSFL_VK_DEV_ZERO || pi.kind == SSFL_VK_DEV_URANDOM ||
        pi.kind == SSFL_VK_PROC_CWD_LINK ||
        pi.kind == SSFL_VK_PROC_EXE_LINK) {
        return 0;
    }
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        return rc < 0 ? (uint64_t)(int64_t)rc : 0;
    }
    if (pi.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-ENOENT;
    ssfl_stat st;
    rc = ssfl_stat_path_internal(upath, dirfd, true, &st);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    uint32_t want = 0;
    if (mode & kSsflAccessROk) want |= kSsflAccessROk;
    if (mode & kSsflAccessWOk) want |= kSsflAccessWOk;
    if (mode & kSsflAccessXOk) want |= kSsflAccessXOk;
    if (want == 0) return 0; /* F_OK：存在性已由 stat 确认 */
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(ssfl_cur_pid(), true);
    ssfl_cred_sync_from_kernel(p);
    int32_t prc = ssfl_perm_check(p, st.st_mode, st.st_uid, st.st_gid, want);
    ssfl_unlock(fl);
    return prc == 0 ? 0 : (uint64_t)(int64_t)-EACCES;
}

void ssfl_fdrec_fill(uint8_t *d, uint64_t ino, uint64_t off,
                            const char *name, size_t nlen, uint8_t dtype)
{
    uint32_t reclen = (uint32_t)((19u + nlen + 1u + 7u) & ~7u);
    ssfl_memset(d, 0, reclen);
    ssfl_wr64(d + 0, ino);
    ssfl_wr64(d + 8, off);
    ssfl_wr16(d + 16, (uint16_t)reclen);
    d[18] = dtype;
    for (size_t i = 0; i < nlen; i++) d[19 + i] = (uint8_t)name[i];
    d[19 + nlen] = 0;
}

void ssfl_uint_name(uint32_t v, char *out, uint32_t cap)
{
    char tmp[12];
    int32_t n = 0;
    if (v == 0) { ssfl_strcpy_cap(out, cap, "0"); return; }
    while (v > 0 && n < 11) {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    uint32_t pos = 0;
    while (n > 0 && pos + 1u < cap) out[pos++] = tmp[--n];
    out[pos] = '\0';
}

/* 虚拟目录按索引生成目录项；proc/self/fd 动态扫描当前进程已打开 fd。 */
bool ssfl_vdir_entry_at(uint8_t vdir, uint32_t idx, char *name,
                               uint32_t cap, uint8_t *dtype, uint64_t *ino)
{
    if (!name || cap == 0 || !dtype || !ino) return false;
    static const char *const kRootNames[] = {".", "..", "mp", "dev", "proc", "tmp"};
    static const uint64_t kRootInos[] = {0x30001u, 0x30000u, 0x30002u,
                                         0x30003u, 0x30004u, 0x30005u};
    static const char *const kDevNames[] = {".", "..", "null", "zero", "urandom"};
    static const uint8_t kDevTypes[] = {4, 4, 2, 2, 2};
    static const uint64_t kDevInos[] = {0x31001u, 0x31000u, 0x31002u,
                                        0x31003u, 0x31004u};
    static const char *const kProcNames[] = {".", "..", "self"};
    static const uint64_t kProcInos[] = {0x32001u, 0x32000u, 0x32002u};
    static const char *const kSelfNames[] = {".", "..", "fd", "cwd", "exe"};
    static const uint8_t kSelfTypes[] = {4, 4, 4, 10, 10};
    static const uint64_t kSelfInos[] = {0x33001u, 0x33000u, 0x33002u, 0x33003u, 0x33004u};
    if (vdir == SSFL_VD_ROOT) {
        if (idx >= 6u) return false;
        ssfl_strcpy_cap(name, cap, kRootNames[idx]);
        *dtype = 4; *ino = kRootInos[idx];
        return true;
    }
    if (vdir == SSFL_VD_DEV) {
        if (idx >= 5u) return false;
        ssfl_strcpy_cap(name, cap, kDevNames[idx]);
        *dtype = kDevTypes[idx]; *ino = kDevInos[idx];
        return true;
    }
    if (vdir == SSFL_VD_PROC) {
        if (idx >= 3u) return false;
        ssfl_strcpy_cap(name, cap, kProcNames[idx]);
        *dtype = 4; *ino = kProcInos[idx];
        return true;
    }
    if (vdir == SSFL_VD_PROC_SELF) {
        if (idx >= 5u) return false;
        ssfl_strcpy_cap(name, cap, kSelfNames[idx]);
        *dtype = kSelfTypes[idx]; *ino = kSelfInos[idx];
        return true;
    }
    if (vdir == SSFL_VD_PROC_FD) {
        if (idx == 0u) {
            ssfl_strcpy_cap(name, cap, ".");
            *dtype = 4; *ino = 0x34001u;
            return true;
        }
        if (idx == 1u) {
            ssfl_strcpy_cap(name, cap, "..");
            *dtype = 4; *ino = 0x34000u;
            return true;
        }
        int32_t pid = ssfl_cur_pid();
        if (pid < 0) return false;
        uint32_t want = idx - 2u;
        uint32_t seen = 0;
        int32_t found = -1;
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(pid, false);
        if (p) {
            for (int32_t i = 3; i < kMaxFd; i++) {
                if (!p->fds[i].used) continue;
                if (seen == want) { found = i; break; }
                seen++;
            }
        }
        ssfl_unlock(fl);
        if (found < 0) return false;
        ssfl_uint_name((uint32_t)found, name, cap);
        *dtype = 10; *ino = 0x34100u + (uint64_t)found;
        return true;
    }
    return false;
}

uint64_t ssfl_getdent_common(uint64_t fd_raw, uint64_t ubuf, uint64_t count)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-EBADF;
    if (count == 0) return (uint64_t)(int64_t)-EINVAL;
    if (count > 65536u) count = 65536u;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;

    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!m.is_dir) return (uint64_t)(int64_t)-ENOTDIR;

    uint8_t *kbuf = (uint8_t *)kmalloc((size_t)count);
    if (!kbuf) return (uint64_t)(int64_t)-ENOMEM;
    uint64_t used = 0;
    uint32_t pos = m.dir_pos;

    if (m.kind == SSFL_VK_VDIR) {
        for (;;) {
            char name[32];
            uint8_t dtype = 0;
            uint64_t ino = 0;
            if (!ssfl_vdir_entry_at(m.vdir, pos, name, sizeof(name), &dtype, &ino))
                break;
            size_t nlen = ssfl_strlen(name);
            uint32_t reclen = (uint32_t)((19u + nlen + 1u + 7u) & ~7u);
            if (used + reclen > count) break;
            ssfl_fdrec_fill(kbuf + used, ino, used + reclen, name, nlen, dtype);
            used += reclen;
            pos++;
        }
    } else if (m.kind == SSFL_VK_REAL) {
        char rpath[kPathMax];
        rc = ssfl_vpath_to_rpath(m.vpath, rpath, sizeof(rpath));
        if (rc < 0) {
            kfree(kbuf);
            return (uint64_t)(int64_t)rc;
        }
        uint8_t *store = (uint8_t *)kmalloc(kDirStoreSize);
        if (!store) {
            kfree(kbuf);
            return (uint64_t)(int64_t)-ENOMEM;
        }
        ssfl_memset(store, 0, kDirStoreSize);
        uint32_t fst = KMOD_VFS_FST_EXT4;
        rc = ssfl_fs_dir_open_raw(store, rpath, &fst);
        if (rc != 0) {
            kfree(store);
            kfree(kbuf);
            return (uint64_t)(int64_t)rc;
        }
        uint32_t epos = 0;
        for (;;) {
            char name[256];
            size_t nlen = 0;
            uint64_t ino = 0;
            uint8_t dtype = 0;
            if (!ssfl_fs_dir_next_raw(store, fst, name, sizeof(name),
                                      &nlen, &ino, &dtype))
                break;
            if (epos < m.dir_pos) { epos++; continue; }
            if (ino == 0 || nlen == 0) { epos++; continue; }
            uint32_t reclen = (uint32_t)((19u + nlen + 1u + 7u) & ~7u);
            if (used + reclen > count) break;
            ssfl_fdrec_fill(kbuf + used, ino, used + reclen, name, nlen, dtype);
            used += reclen;
            epos++;
        }
        ssfl_fs_dir_close_raw(store, fst);
        kfree(store);
        pos = epos;
    } else {
        kfree(kbuf);
        return (uint64_t)(int64_t)-ENOTDIR;
    }

    uint64_t fl2 = ssfl_lock();
    ssfl_proc_state *p2 = ssfl_proc_find_locked(pid, false);
    ssfl_fd_entry *e2 = ssfl_fd_locked(p2, lfd);
    if (e2 && e2->used && e2->is_dir) e2->dir_pos = pos;
    ssfl_unlock(fl2);
    if (used > 0 && !ssfl_copy_to_user(ubuf, kbuf, used)) {
        kfree(kbuf);
        return (uint64_t)(int64_t)-EFAULT;
    }
    kfree(kbuf);
    return used;
}

uint64_t ssfl_mkdir_common(uint64_t upath, int32_t dirfd, uint64_t mode)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (pi.kind != SSFL_VK_REAL) return (uint64_t)(int64_t)-EEXIST;
    if (ssfl_streq(pi.vpath, "/mp") || ssfl_streq(pi.vpath, "/tmp"))
        return (uint64_t)(int64_t)-EEXIST;
    char par[kPathMax];
    ssfl_parent_rpath(pi.rpath, par, sizeof(par));
    ssfl_stat stp;
    bool have_par = ssfl_fs_stat_rpath(par, true, &stp) == 0;
    uint32_t umask = 022u, cfsuid = 0u, cfsgid = 0u;
    {
        uint64_t fl = ssfl_lock();
        ssfl_proc_state *p = ssfl_proc_find_locked(ssfl_cur_pid(), true);
        ssfl_cred_sync_from_kernel(p);
        if (have_par && ssfl_perm_check(p, stp.st_mode, stp.st_uid, stp.st_gid,
                                        kSsflAccessWOk | kSsflAccessXOk) != 0) {
            ssfl_unlock(fl);
            return (uint64_t)(int64_t)-EACCES;
        }
        if (p) {
            umask = p->umask;
            cfsuid = p->fsuid;
            cfsgid = p->fsgid;
        }
        ssfl_unlock(fl);
    }
    rc = ssfl_fs_dir_mk_rpath(pi.rpath);
    if (rc == 0) {
        if (ssfl_fs_fstype(pi.rpath) != KMOD_VFS_FST_FATFS) {
            ext4_chmod(pi.rpath, ((uint32_t)mode & 0777u) & ~umask);
            ext4_chown(pi.rpath, cfsuid, cfsgid);
        }
        const char *bname = pi.vpath;
        for (const char *q = pi.vpath; *q; q++) if (*q == '/') bname = q + 1;
        ssfl_inotify_emit(pi.vpath, 0x100u, bname); /* IN_CREATE */
        return 0;
    }
    return (uint64_t)(int64_t)rc;
}

uint64_t ssfl_chdir_common(uint64_t upath)
{
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, kAT_FDCWD, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    char target[kPathMax];
    ssfl_strcpy_cap(target, sizeof(target), pi.vpath);
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (!tm.is_dir) return (uint64_t)(int64_t)-ENOTDIR;
        ssfl_strcpy_cap(target, sizeof(target), tm.vpath);
    } else if (pi.kind == SSFL_VK_PROC_CWD_LINK) {
        char cwd[kPathMax];
        ssfl_get_cwd_copy(ssfl_cur_pid(), cwd, sizeof(cwd));
        ssfl_path_info ti;
        rc = ssfl_classify_vpath(cwd, &ti);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if (!ssfl_vinfo_is_dir(&ti) &&
            !(ti.kind == SSFL_VK_REAL && ssfl_real_dir_exists(ti.rpath) == 0))
            return (uint64_t)(int64_t)-ENOTDIR;
        ssfl_strcpy_cap(target, sizeof(target), ti.vpath);
    } else if (pi.kind == SSFL_VK_VDIR) {
        /* 虚拟目录直接可用 */
    } else if (pi.kind == SSFL_VK_REAL) {
        rc = ssfl_real_dir_exists(pi.rpath);
        if (rc != 0) return (uint64_t)(int64_t)rc;
    } else {
        return (uint64_t)(int64_t)-ENOTDIR;
    }
    size_t len = ssfl_strlen(target);
    while (len > 1u && target[len - 1u] == '/') target[--len] = '\0';
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENFILE;
    }
    ssfl_strcpy_cap(p->cwd, sizeof(p->cwd), target);
    p->cwd_len = (uint32_t)ssfl_strlen(p->cwd);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_fchdir_common(uint64_t fd_raw)
{
    int32_t lfd = (int32_t)fd_raw;
    if (lfd < 3) return (uint64_t)(int64_t)-ENOTDIR;
    ssfl_fd_meta m;
    int32_t rc = ssfl_fd_snapshot(lfd, &m);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    if (!m.is_dir) return (uint64_t)(int64_t)-ENOTDIR;
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENFILE;
    }
    ssfl_strcpy_cap(p->cwd, sizeof(p->cwd), m.vpath);
    p->cwd_len = (uint32_t)ssfl_strlen(p->cwd);
    ssfl_unlock(fl);
    return 0;
}

uint64_t ssfl_getcwd_common(uint64_t ubuf, uint64_t usize)
{
    char cwd[kPathMax];
    ssfl_get_cwd_copy(ssfl_cur_pid(), cwd, sizeof(cwd));
    size_t len = ssfl_strlen(cwd);
    if (usize == 0 || usize < len + 1u) return (uint64_t)(int64_t)-ERANGE;
    if (!ssfl_copy_to_user(ubuf, cwd, len + 1u))
        return (uint64_t)(int64_t)-EFAULT;
    return len + 1u;
}

uint64_t ssfl_readlink_common(uint64_t upath, int32_t dirfd,
                                     uint64_t ubuf, uint64_t usize)
{
    if (usize == 0) return (uint64_t)(int64_t)-EINVAL;
    ssfl_path_info pi;
    int32_t rc = ssfl_resolve_info(upath, dirfd, &pi);
    if (rc < 0) return (uint64_t)(int64_t)rc;
    char target[kPathMax];
    target[0] = '\0';
    if (pi.kind == SSFL_VK_PROC_FD_LINK) {
        ssfl_fd_meta tm;
        rc = ssfl_proc_fd_meta(pi.proc_fd, &tm);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        ssfl_strcpy_cap(target, sizeof(target), tm.vpath);
    } else if (pi.kind == SSFL_VK_PROC_EXE_LINK) {
        ssfl_strcpy_cap(target, sizeof(target), pi.rpath);
    } else if (pi.kind == SSFL_VK_PROC_CWD_LINK) {
        ssfl_get_cwd_copy(ssfl_cur_pid(), target, sizeof(target));
    } else if (pi.kind == SSFL_VK_REAL) {
        if (ssfl_fs_fstype(pi.rpath) != KMOD_VFS_FST_EXT4)
            return (uint64_t)(int64_t)-EINVAL;
        size_t got = 0;
        int32_t lr = ext4_readlink(pi.rpath, target, sizeof(target), &got);
        if (lr < 0) return (uint64_t)(int64_t)lr;
        if (lr > 0) return (uint64_t)(int64_t)-lr;
        target[got < sizeof(target) ? got : sizeof(target) - 1u] = '\0';
    } else {
        return (uint64_t)(int64_t)-EINVAL;
    }
    size_t len = ssfl_strlen(target);
    uint64_t n = len;
    if (n > usize) n = usize;
    if (n > 0 && !ssfl_copy_to_user(ubuf, target, n))
        return (uint64_t)(int64_t)-EFAULT;
    return n;
}

