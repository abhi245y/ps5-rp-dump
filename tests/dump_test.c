/* SPDX-License-Identifier: GPL-3.0-only */
#include "dump.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct file {
    char name[1024];
    unsigned char bytes[100000];
    size_t n;
};
struct fake {
    unsigned char kernel[0x24000];
    struct file files[12];
    int nf, mode, calls, close_error, hole, fail_kernel;
    int open_calls, fail_open_call;
    uint64_t fail_kernel_at;
    char logs[1 << 20]; // raw dynlib object lines are ~800 bytes per module
    size_t log_size;
};
static int kr(void *v, uint64_t a, void *p, size_t n)
{
    struct fake *f = v;
    if (f->fail_kernel || (f->fail_kernel_at && a == f->fail_kernel_at) || a > sizeof f->kernel ||
        n > sizeof f->kernel - a)
        return -1;
    memcpy(p, f->kernel + a, n);
    return 0;
}
static int pr(void *v, uint64_t a, void *p, size_t n)
{
    struct fake *f = v;
    /* Enforce fallback-safe request shapes. */
    assert((a % 4096 == 0 && n % 4096 == 0) || n <= 4096 - a % 4096);
    memset(p, 0xa5, n);
    if (f->hole && a < 0x18000 && a + n > 0x14000)
        return -1;
    return 0;
}
static int op(void *v, const char *s)
{
    struct fake *f = v;
    if (++f->open_calls == f->fail_open_call) {
        errno = EACCES;
        return -1;
    }
    assert(f->nf < 12);
    snprintf(f->files[f->nf].name, 1024, "%s", s);
    return f->nf++;
}
static ssize_t wr(void *v, int fd, const void *p, size_t n)
{
    struct fake *f = v;
    f->calls++;
    if (f->mode == 1 && f->calls == 1) {
        errno = EINTR;
        return -1;
    }
    if (f->mode == 2)
        return 0;
    if (f->mode == 3) {
        errno = ENOSPC;
        return -1;
    }
    if (n > 73)
        n = 73;
    struct file *b = &f->files[fd];
    assert(b->n + n <= sizeof b->bytes);
    memcpy(b->bytes + b->n, p, n);
    b->n += n;
    return (ssize_t)n;
}
static int cl(void *v, int fd)
{
    (void)fd;
    if (((struct fake *)v)->close_error) {
        errno = EIO;
        return -1;
    }
    return 0;
}
static void logfn(void *v, const char *s)
{
    struct fake *f = v;
    size_t n = strlen(s);
    assert(n + 2 <= sizeof f->logs - f->log_size);
    memcpy(f->logs + f->log_size, s, n);
    f->log_size += n;
    f->logs[f->log_size++] = '\n';
    f->logs[f->log_size] = '\0';
}
static void put(struct fake *f, size_t a, const void *s, size_t n)
{
    memcpy(f->kernel + a, s, n);
}
static void setup(struct fake *f, int loop)
{
    memset(f, 0, sizeof *f);
    uint64_t head = 0x500, first = 0x600;
    put(f, 0x100 + 0x3e8, &head, 8);
    put(f, head, &first, 8);
    for (unsigned i = 0; i < 3; i++) {
        struct rp_obj o = {0};
        o.next = i < 2 ? 0x600 + (i + 1) * 0x100 : (loop ? 0x600 : 0);
        o.path = 0x1000 + i * 512;
        o.handle = UINT64_C(0x100000000) + i;
        o.mapbase = 0x10000;
        o.mapsize = i == 2 ? RP_CAP + 1 : 65536;
        o.database = i == 0 ? 0x30001 : 0;
        o.datasize = i == 0 ? 19 : 0;
        put(f, 0x600 + i * 0x100, &o, sizeof o);
        const char *path = i == 0 ? "../weird name\t.sprx" : "/system/ok.sprx";
        put(f, (size_t)o.path, path, strlen(path) + 1);
    }
}
/* Shared short path and skipped maps keep cap tests within fake output limits. */
static void setup_count(struct fake *f, unsigned count)
{
    setup(f, 0);
    uint64_t first = 0x2000;
    put(f, 0x500, &first, sizeof first);
    for (unsigned i = 0; i < count; i++) {
        struct rp_obj o = {0};
        o.next = i + 1 < count ? first + (i + 1) * 0x100 : 0;
        o.path = 0x1000;
        o.handle = i;
        o.mapsize = RP_CAP + 1;
        put(f, (size_t)first + i * 0x100, &o, sizeof o);
    }
}

int main(void)
{
    struct fake *f = calloc(1, sizeof *f);
    assert(f);
    struct rp_io io = {f, kr, pr, op, wr, cl, logfn};
    struct rp_result r;
    setup(f, 0);
    f->hole = 1;
    f->mode = 1;
    assert(!rp_dump(&io, 0x100, "/out", 0x1234, 1, 42, 0, &r));
    assert(r.modules == 3 && r.skipped == 1 && r.holes == 2);
    assert(f->nf == 4);
    assert(!strcmp(f->files[0].name, "/out/manifest.txt"));
    const char *header =
        "# rp-dump " RP_VERSION " fw=00001234 sdk_fallback=1 pid=42 time=0\n"
        "handle\tpath\tmapbase\tmapsize\ttextsize\tdatabase\tdatasize\tunreadable_pages\tfile\n";
    assert(!memcmp(f->files[0].bytes, header, strlen(header)));
    assert(strstr(f->files[1].name, "100000000_weird_name__sprx.bin"));
    assert(f->files[1].n == 65536);
    for (size_t i = 0; i < 65536; i++)
        assert(f->files[1].bytes[i] == (i >= 16384 && i < 32768 ? 0 : 0xa5));
    assert(f->files[2].n == 19 && strstr(f->files[2].name, ".data.bin"));
    assert(strstr((char *)f->files[0].bytes, "\\x09"));
    assert(strstr((char *)f->files[0].bytes, "SKIP:"));
    setup(f, 1);
    assert(rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    assert(r.modules == 3);
    setup(f, 0);
    f->fail_kernel = 1;
    assert(rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    for (int mode = 2; mode <= 3; mode++) {
        setup(f, 0);
        f->mode = mode;
        assert(rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    }
    setup(f, 0);
    f->close_error = 1;
    assert(rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    assert(strstr(f->logs, "manifest close failed: /out/manifest.txt"));
    for (int call = 1; call <= 2; call++) {
        setup(f, 0);
        f->fail_open_call = call;
        assert(rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
        assert(r.modules == 0 && f->open_calls == call);
        assert(strstr(f->logs, call == 1
                                   ? "manifest open failed: /out/manifest.txt"
                                   : "binary open failed: /out/100000000_weird_name__sprx.bin"));
        assert(strstr(f->logs, "errno="));
    }
    setup(f, 0);
    f->fail_kernel_at = 0x700;
    assert(rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    assert(r.modules == 1 && f->nf == 3);
    assert(strstr(f->logs, "dynlib object: kernel read failed address=700"));
    setup(f, 0);
    struct rp_obj o;
    memcpy(&o, f->kernel + 0x600, sizeof o);
    o.mapbase = UINT64_MAX - 2;
    o.mapsize = 4;
    o.datasize = 0;
    put(f, 0x600, &o, sizeof o);
    assert(!rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r) && r.skipped == 2);
    setup(f, 0);
    uint64_t empty = 0;
    put(f, 0x500, &empty, 8);
    assert(!rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    assert(r.modules == 0 && f->nf == 1);
    setup(f, 0);
    memcpy(&o, f->kernel + 0x600, sizeof o);
    o.mapbase = 0x10001;
    o.mapsize = 65536;
    o.datasize = 0;
    o.next = 0;
    put(f, 0x600, &o, sizeof o);
    f->hole = 1;
    assert(!rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r) && r.holes == 1);
    for (size_t i = 0; i < 65536; i++)
        assert(f->files[1].bytes[i] == (i >= 16383 && i < 32767 ? 0 : 0xa5));
    char name[10];
    rp_name("../ spaces", name, sizeof name);
    assert(!strcmp(name, "_spaces"));
    char longpath[1000];
    memset(longpath, 'x', 999);
    longpath[999] = 0;
    rp_name(longpath, name, sizeof name);
    assert(strlen(name) == 9);
    rp_name("../..", name, sizeof name);
    assert(!strcmp(name, "__"));
    unsigned char buf[20000];
    assert(!rp_read_safe(&io, 0x30001, buf, sizeof buf));
    assert(rp_read_safe(&io, UINT64_MAX, buf, 2));
    setup(f, 0);
    memcpy(&o, f->kernel + 0x600, sizeof o);
    o.next = 0;
    o.database = o.mapbase + 10;
    o.datasize = 19;
    put(f, 0x600, &o, sizeof o);
    assert(!rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    assert(r.modules == 1 && f->nf == 2);
    assert(!strstr((char *)f->files[0].bytes, ".data.bin"));

    setup(f, 0);
    memcpy(&o, f->kernel + 0x600, sizeof o);
    o.next = 0;
    o.mapsize = 32;
    o.datasize = 0;
    put(f, 0x600, &o, sizeof o);
    memset(f->kernel + 0x1000, 'x', RP_PATH);
    memcpy(f->kernel + 0x1000, "/dir/odd name\t", 14);
    /* Failing byte just beyond bound proves no extra kernel read occurs. */
    f->fail_kernel_at = 0x1000 + RP_PATH - 1;
    assert(!rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    assert(r.modules == 1 && f->nf == 2 && f->files[1].n == 32);
    assert(strstr(f->logs, "module path truncated to 511 bytes"));
    assert(strstr(f->files[1].name, "/out/100000000_odd_name_"));
    assert(strlen(f->files[1].name) == 5 + 9 + 1 + 127 + 4);
    char *row = strchr((char *)f->files[0].bytes, '\n') + 1;
    row = strchr(row, '\n') + 1;
    char *path_start = strchr(row, '\t') + 1;
    assert((size_t)(strchr(path_start, '\t') - path_start) == RP_PATH - 1 + 3);
    assert(strstr(path_start, "odd name\\x09"));

    setup(f, 0);
    f->fail_kernel_at = 0x1001;
    assert(rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    assert(r.modules == 0);
    assert(strstr(f->logs, "module path read failed: object=600 path=1000 offset=1"));

    setup_count(f, 512);
    assert(!rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    assert(r.modules == 512 && r.skipped == 512 && f->nf == 1);
    setup_count(f, 513);
    assert(rp_dump(&io, 0x100, "/out", 0, 0, 1, 0, &r));
    assert(r.modules == 512 && r.skipped == 512 && f->nf == 1);
    assert(strstr(f->logs, "module limit reached: cap=512"));
    free(f);
    puts("dump tests passed");
    return 0;
}
