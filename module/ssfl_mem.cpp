// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 内存系统调用：mmap/mremap/munmap/mprotect/brk。 */
#include "ssfl_internal.h"
#include <mem/pmm.h>

uint64_t ssfl_munmap_common(uint64_t addr, uint64_t length);
static void ssfl_unmap_overlap(pagemap_t *pm, uint64_t addr, uint64_t length);

constexpr uint32_t kMemfdLocalMaxPages = 256u; /* kMemfdMaxSize/4096，与 fs_extra 对齐 */

/* Linux mmap prot/flags 位校验掩码。PROT_* 来自 vmm.h；GROWSDOWN/GROWSUP
 * 是栈增长提示位，本兼容层不据此调整 VMA。MAP_* 已知位含 SHARED/PRIVATE/
 * FIXED/ANONYMOUS 及常用栈、预留、巨页提示位。 */
constexpr uint64_t kProtMask = PROT_READ | PROT_WRITE | PROT_EXEC |
                               0x01000000ull | 0x02000000ull;
constexpr uint64_t kMapKnown = 0x03ull | kMapFixed | kMapAnonymous | 0x00100ull |
                               0x4000ull | 0x8000ull | 0x20000ull | 0x40000ull |
                               0x80000ull | 0x100000ull;
constexpr uint64_t kRemapMayMove = 1ull;
constexpr uint64_t kRemapFixed = 2ull;

/* memfd mmap：把对象后备的同一批物理帧直接映射进当前地址空间，
 * 客户端/服务端映射同一批帧，写入对双方实时可见。帧的共享引用由
 * RefSharedPhys 挂载；munmap/进程退出 CleanPM 经 VMM_SHARED_BIT 走
 * FreeSharedRegion 递减，对象 close 时释放主人份额。 */
static uint64_t ssfl_mmap_memfd(pagemap_t *pm, const ssfl_fd_meta *fm,
                                uint64_t length, uint64_t aligned_len,
                                uint64_t pages, uint64_t offset,
                                bool fixed, uint64_t addr)
{
    ssfl_stat st;
    if (!ssfl_memfd_stat(fm, &st)) return (uint64_t)(int64_t)-EBADF;
    uint64_t size = (uint64_t)st.st_size;
    /* Linux 语义：长度按页向上取整，文件映射可覆盖到文件末尾所在
     * 页的页边界（最后一页不足部分零填充）；不能用对齐后长度直接
     * 与文件大小比较，否则非页对齐 shm 池会被误判 EINVAL。
     * 客户端传原始长度、服务端按页对齐长度都应接受。 */
    uint64_t rounded_size = (size + 4095u) & ~4095ull;
    if (offset >= size || offset + length < offset ||
        offset + length > rounded_size)
        return (uint64_t)(int64_t)-EINVAL;
    uint64_t phys[kMemfdLocalMaxPages];
    uint64_t want_bytes = offset + aligned_len;
    if (want_bytes > rounded_size ||
        want_bytes > (uint64_t)kMemfdLocalMaxPages * 4096ull)
        return (uint64_t)(int64_t)-EINVAL;
    uint32_t np = ssfl_memfd_backing_snapshot(fm, (uint32_t)want_bytes, phys);
    if (np == 0) return (uint64_t)(int64_t)-ENOMEM;
    uint64_t start_pg = offset >> 12;
    if (start_pg + pages > np) return (uint64_t)(int64_t)-EINVAL;

    uint64_t vflags = MM_READ | MM_WRITE | MM_USER;
    uint64_t sflags = vflags | VMM_SHARED_BIT;
    uint64_t base;
    spinlock_lock(&pm->vma_lock);
    if (fixed) {
        if ((addr & 4095u) != 0 || addr + aligned_len < addr ||
            addr + aligned_len > 0x0000800000000000ULL) {
            spinlock_unlock(&pm->vma_lock);
            return (uint64_t)(int64_t)-EINVAL;
        }
        ssfl_unmap_overlap(pm, addr, aligned_len);
        base = VMM::VMA::InternalAlloc(pm, pages, sflags, addr);
    } else {
        base = VMM::VMA::InternalAlloc(pm, pages, sflags, 0);
    }
    if (!base) {
        spinlock_unlock(&pm->vma_lock);
        return (uint64_t)(int64_t)-ENOMEM;
    }
    spinlock_lock(&pm->pt_lock);
    for (uint64_t i = 0; i < pages; i++)
        VMM::Map4K(pm, base + i * 4096u, phys[start_pg + i], vflags);
    VMM::NewMapping(pm, base, pages, sflags);
    spinlock_unlock(&pm->pt_lock);
    spinlock_unlock(&pm->vma_lock);

    for (uint64_t i = 0; i < pages; i++) {
        if (!RefSharedPhys(phys[start_pg + i])) {
            for (uint64_t j = 0; j < i; j++)
                VMM::Unmap(pm, base + j * 4096u);
            spinlock_lock(&pm->vma_lock);
            vma_region_t *r = VMM::VMA::FindRegion(pm, base);
            if (r) VMM::VMA::RemoveRegion(pm, r);
            spinlock_unlock(&pm->vma_lock);
            return (uint64_t)(int64_t)-ENOMEM;
        }
    }
    return base;
}

/* 解除 [addr, addr+length) 内任意重叠的 VMA；调用方保证页对齐。 */
static void ssfl_unmap_overlap(pagemap_t *pm, uint64_t addr, uint64_t length)
{
    uint64_t end = addr + length;
    for (;;) {
        spinlock_lock(&pm->vma_lock);
        vma_region_t *r = VMM::VMA::FindRegion(pm, addr);
        if (!r || r->start >= end) {
            spinlock_unlock(&pm->vma_lock);
            break;
        }
        uint64_t rstart = r->start;
        uint64_t rend = r->start + r->page_count * 4096u;
        if (rstart < addr) {
            r = VMM::VMA::SplitRegion(pm, r, addr);
            if (!r) { spinlock_unlock(&pm->vma_lock); break; }
            rstart = r->start;
            rend = rstart + r->page_count * 4096u;
        }
        if (rend > end) {
            VMM::VMA::SplitRegion(pm, r, end);
            rend = end;
        }
        (void)rend;
        spinlock_unlock(&pm->vma_lock);
        VMM::Free(pm, (void *)rstart);
    }
}

static void ssfl_zero_user(uint64_t addr, uint64_t length)
{
    uint8_t z[256];
    ssfl_memset(z, 0, sizeof(z));
    uint64_t done = 0;
    while (done < length) {
        uint64_t n = length - done;
        if (n > sizeof(z)) n = sizeof(z);
        if (!ssfl_copy_to_user(addr + done, z, n)) break;
        done += n;
    }
}

uint64_t ssfl_mmap_common(uint64_t addr, uint64_t length, uint64_t prot,
                                 uint64_t flags, uint64_t fd, uint64_t offset)
{
    if (length == 0) return (uint64_t)(int64_t)-EINVAL;
    if (prot & ~kProtMask) return (uint64_t)(int64_t)-EINVAL;
    if (flags & ~kMapKnown) return (uint64_t)(int64_t)-EINVAL;
    bool fixed = (flags & kMapFixed) != 0;
    if ((offset & 4095u) != 0 || offset + length < offset)
        return (uint64_t)(int64_t)-EINVAL;

    ssfl_fd_meta fm;
    bool file_map = !(flags & kMapAnonymous);
    if (file_map) {
        if (fd == (uint64_t)-1 || fd >= (uint64_t)kMaxFd)
            return (uint64_t)(int64_t)-EBADF;
        int32_t rc = ssfl_fd_snapshot((int32_t)fd, &fm);
        if (rc < 0) return (uint64_t)(int64_t)rc;
        if ((fm.kind != SSFL_VK_REAL || fm.sky_fd < 0 || fm.is_dir) &&
            fm.kind != SSFL_VK_MEMFD)
            return (uint64_t)(int64_t)-EACCES;
    }

    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;
    uint64_t pages = (length + 4095u) / 4096u;
    if (pages == 0 || pages > (1u << 18)) return (uint64_t)(int64_t)-ENOMEM;
    uint64_t aligned_len = pages * 4096u;

    if (file_map && fm.kind == SSFL_VK_MEMFD)
        return ssfl_mmap_memfd(pm, &fm, length, aligned_len, pages, offset,
                               fixed, addr);

    uint64_t ret;
    if (fixed) {
        if ((addr & 4095u) != 0 || addr + aligned_len < addr ||
            addr + aligned_len > 0x0000800000000000ULL)
            return (uint64_t)(int64_t)-EINVAL;
        ssfl_unmap_overlap(pm, addr, aligned_len);
        uint64_t vflags = MM_READ | MM_WRITE | MM_USER;
        spinlock_lock(&pm->vma_lock);
        uint64_t got = VMM::VMA::InternalAlloc(pm, pages, vflags, addr);
        if (got != addr) {
            spinlock_unlock(&pm->vma_lock);
            return (uint64_t)(int64_t)-ENOMEM;
        }
        spinlock_lock(&pm->pt_lock);
        for (uint64_t i = 0; i < pages; i++) {
            void *pg = PMM::Request();
            if (!pg) {
                spinlock_unlock(&pm->pt_lock);
                spinlock_unlock(&pm->vma_lock);
                VMM::Free(pm, (void *)addr);
                return (uint64_t)(int64_t)-ENOMEM;
            }
            VMM::Map4K(pm, addr + i * 4096u, (uint64_t)pg, vflags);
        }
        VMM::NewMapping(pm, addr, pages, vflags);
        spinlock_unlock(&pm->pt_lock);
        spinlock_unlock(&pm->vma_lock);
        ret = addr;
    } else {
        ret = (uint64_t)VMM::Alloc(pm, pages, true);
        if (!ret) return (uint64_t)(int64_t)-ENOMEM;
        spinlock_lock(&pm->vma_lock);
        if (!VMM::VMA::FindRegion(pm, ret)) {
            VMM::VMA::AddRegion(pm, ret, pages, MM_READ | MM_WRITE | MM_USER);
        }
        spinlock_unlock(&pm->vma_lock);
    }
    if (!file_map) {
        ssfl_zero_user(ret, aligned_len);
        return ret;
    }
    uint8_t kbuf[4096];
    uint64_t done = 0;
    uint64_t pos_tmp = 0;
    int32_t rc = ssfl_vfs->seek(fm.sky_fd, offset, KMOD_VFS_SEEK_SET, &pos_tmp);
    if (rc == 0) {
        while (done < aligned_len) {
            uint64_t want = aligned_len - done;
            if (want > sizeof(kbuf)) want = sizeof(kbuf);
            uint64_t got = 0;
            int32_t rr = ssfl_vfs->read(fm.sky_fd, kbuf, want, &got);
            if (rr > 0) { rc = -rr; break; }
            if (rr < 0) { rc = rr; break; }
            if (got == 0) break;
            if (!ssfl_copy_to_user(ret + done, kbuf, got)) { rc = -EFAULT; break; }
            done += got;
            if (got < want) break;
        }
    }
    if (rc < 0) {
        ssfl_munmap_common(ret, aligned_len);
        return (uint64_t)(int64_t)rc;
    }
    if (done < aligned_len) {
        ssfl_memset(kbuf, 0, sizeof(kbuf));
        while (done < aligned_len) {
            uint64_t want = aligned_len - done;
            if (want > sizeof(kbuf)) want = sizeof(kbuf);
            if (!ssfl_copy_to_user(ret + done, kbuf, want)) {
                ssfl_munmap_common(ret, aligned_len);
                return (uint64_t)(int64_t)-EFAULT;
            }
            done += want;
        }
    }
    return ret;
}

uint64_t ssfl_mremap_common(uint64_t old_addr, uint64_t old_size,
                                   uint64_t new_size, uint64_t flags,
                                   uint64_t new_addr)
{
    if (flags & ~(kRemapMayMove | kRemapFixed)) return (uint64_t)(int64_t)-EINVAL;
    if ((flags & kRemapFixed) != 0 && (new_addr & 4095u) != 0)
        return (uint64_t)(int64_t)-EINVAL;
    if (old_size == 0 || new_size == 0) return (uint64_t)(int64_t)-EINVAL;
    if ((old_addr & 4095u) != 0) return (uint64_t)(int64_t)-EINVAL;
    uint64_t old_pages = (old_size + 4095u) / 4096u;
    uint64_t new_pages = (new_size + 4095u) / 4096u;
    uint64_t old_len = old_pages * 4096u;
    uint64_t new_len = new_pages * 4096u;
    if (new_pages > (1u << 18)) return (uint64_t)(int64_t)-ENOMEM;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;

    if (new_pages <= old_pages) {
        if (new_pages < old_pages) {
            uint64_t rc = ssfl_munmap_common(old_addr + new_len, old_len - new_len);
            if ((int64_t)rc < 0) return rc;
        }
        return old_addr;
    }
    /* 扩容必须搬迁；未带 MREMAP_MAYMOVE 时 Linux 拒绝搬迁。 */
    if ((flags & kRemapMayMove) == 0) return (uint64_t)(int64_t)-ENOMEM;
    uint64_t ret = (uint64_t)VMM::Alloc(pm, new_pages, true);
    if (!ret) return (uint64_t)(int64_t)-ENOMEM;
    spinlock_lock(&pm->vma_lock);
    if (!VMM::VMA::FindRegion(pm, ret)) {
        VMM::VMA::AddRegion(pm, ret, new_pages, MM_READ | MM_WRITE | MM_USER);
    }
    spinlock_unlock(&pm->vma_lock);
    uint8_t kbuf[256];
    uint64_t copied = 0;
    while (copied < old_len) {
        uint64_t chunk = old_len - copied;
        if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
        if (!ssfl_copy_from_user(kbuf, old_addr + copied, chunk) ||
            !ssfl_copy_to_user(ret + copied, kbuf, chunk)) {
            ssfl_munmap_common(ret, new_len);
            return (uint64_t)(int64_t)-EFAULT;
        }
        copied += chunk;
    }
    ssfl_memset(kbuf, 0, sizeof(kbuf));
    while (copied < new_len) {
        uint64_t chunk = new_len - copied;
        if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
        if (!ssfl_copy_to_user(ret + copied, kbuf, chunk)) {
            ssfl_munmap_common(ret, new_len);
            return (uint64_t)(int64_t)-EFAULT;
        }
        copied += chunk;
    }
    ssfl_munmap_common(old_addr, old_len);
    return ret;
}

uint64_t ssfl_munmap_common(uint64_t addr, uint64_t length)
{
    if (length == 0) return 0;
    if (addr & 4095u) return (uint64_t)(int64_t)-EINVAL;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;
    uint64_t pages = (length + 4095u) / 4096u;
    uint64_t len = pages * 4096u;
    if (addr + len < addr) return (uint64_t)(int64_t)-EINVAL;
    ssfl_unmap_overlap(pm, addr, len);
    return 0;
}

uint64_t ssfl_mprotect_common(uint64_t addr, uint64_t len, uint64_t prot)
{
    if (prot & ~kProtMask) return (uint64_t)(int64_t)-EINVAL;
    if (len == 0) return 0;
    if (addr & 4095u) return (uint64_t)(int64_t)-EINVAL;
    if (addr + len < addr) return (uint64_t)(int64_t)-EINVAL;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;
    spinlock_lock(&pm->vma_lock);
    vma_region_t *r = VMM::VMA::FindRegion(pm, addr);
    spinlock_unlock(&pm->vma_lock);
    if (!r) return (uint64_t)(int64_t)-ENOMEM;
    /* 现有 VMM 未导出跨模块页级改属性接口：prot 位已校验，映射保持 RW；
     * 硬件级权限收紧需要内核导出 PTE 重映射接口后落地。pkey 权限校验在
     * ssfl_ext_async.cpp 的 pkey_mprotect 路径完成。 */
    return 0;
}

uint64_t ssfl_brk_common(uint64_t addr)
{
    int32_t pid = ssfl_cur_pid();
    if (pid < 0) return (uint64_t)(int64_t)-ESRCH;
    pagemap_t *pm = ssfl_pagemap();
    if (!pm) return (uint64_t)(int64_t)-EFAULT;

    uint64_t fl = ssfl_lock();
    ssfl_proc_state *p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return (uint64_t)(int64_t)-ENFILE;
    }
    uint64_t base = p->brk_base;
    uint64_t cur = p->brk_cur;
    ssfl_unlock(fl);

    if (base == 0) {
        uint64_t arena = (uint64_t)VMM::Alloc(pm, kBrkPages, true);
        if (!arena) return cur;
        ssfl_zero_user(arena, (uint64_t)kBrkPages * 4096u);
        spinlock_lock(&pm->vma_lock);
        if (!VMM::VMA::FindRegion(pm, arena)) {
            VMM::VMA::AddRegion(pm, arena, kBrkPages,
                                MM_READ | MM_WRITE | MM_USER);
        }
        spinlock_unlock(&pm->vma_lock);
        fl = ssfl_lock();
        p = ssfl_proc_find_locked(pid, true);
        if (!p) {
            ssfl_unlock(fl);
            return cur;
        }
        if (p->brk_base == 0) {
            p->brk_base = arena;
            p->brk_end = arena + (uint64_t)kBrkPages * 4096u;
            p->brk_cur = arena;
            p->brk_pages = kBrkPages;
        } else {
            uint64_t dup = arena;
            ssfl_unlock(fl);
            spinlock_lock(&pm->vma_lock);
            vma_region_t *vr = VMM::VMA::FindRegion(pm, dup);
            if (vr) VMM::VMA::RemoveRegion(pm, vr);
            spinlock_unlock(&pm->vma_lock);
            VMM::Free(pm, (void *)dup);
            fl = ssfl_lock();
            p = ssfl_proc_find_locked(pid, true);
        }
        base = p ? p->brk_base : base;
        cur = p ? p->brk_cur : cur;
        ssfl_unlock(fl);
    }
    if (addr == 0) return cur;
    fl = ssfl_lock();
    p = ssfl_proc_find_locked(pid, true);
    if (!p) {
        ssfl_unlock(fl);
        return cur;
    }
    uint64_t old = p->brk_cur;
    if (addr < p->brk_base || addr > p->brk_end) {
        ssfl_unlock(fl);
        return old;
    }
    p->brk_cur = addr;
    ssfl_unlock(fl);
    return addr;
}

