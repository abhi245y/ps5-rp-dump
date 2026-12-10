/* SPDX-License-Identifier: GPL-3.0-only */
#include "dump.h"
#ifdef RP_PS5
#include <ps5/kernel.h>
#include <errno.h>
#include <inttypes.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
int sceKernelSetProcessName(const char *);
struct context {
    int pid, logfd, log_error;
};
static int kop(void *c, uint64_t a, void *b, size_t n)
{
    (void)c;
    // A wrong layout on another firmware yields garbage pointers: never read outside kernel space.
    // ponytail: range check only; an unmapped kernel address can still fault.
    if (a < UINT64_C(0xffff800000000000)) {
        errno = EFAULT;
        return -1;
    }
    return kernel_copyout(a, b, n);
}
static int pop(void *c, uint64_t a, void *b, size_t n)
{
    return kernel_proc_copyout(((struct context *)c)->pid, a, b, n);
}
static int op(void *c, const char *s)
{
    (void)c;
    return open(s, O_WRONLY | O_CREAT | O_TRUNC, 0644);
}
static ssize_t wr(void *c, int fd, const void *s, size_t n)
{
    (void)c;
    return write(fd, s, n);
}
static int cl(void *c, int fd)
{
    (void)c;
    return close(fd);
}
static void logline(void *v, const char *s)
{
    struct context *c = v;
    struct rp_io io = {.ctx = c, .write = wr};
    printf("%s\n", s);
    if (c->logfd >= 0 &&
        (rp_write_all(&io, c->logfd, s, strlen(s)) || rp_write_all(&io, c->logfd, "\n", 1)))
        c->log_error = 1;
}
struct notice {
    char reserved[45];
    char message[3075];
};
extern int sceKernelSendNotificationRequest(int, struct notice *, size_t, int);
static void notify(const char *s)
{
    struct notice n = {0};
    snprintf(n.message, sizeof n.message, "%s", s);
    sceKernelSendNotificationRequest(0, &n, sizeof n, 0);
}
static int mkdir_one(const char *s)
{
    struct stat st;
    if (!mkdir(s, 0755))
        return 0;
    return errno == EEXIST && !stat(s, &st) && S_ISDIR(st.st_mode) ? 0 : -1;
}
// The process's memory map from sysctl (no kernel reads): every region with its protection and
// backing path, so segment ranges can be checked without trusting dynlib field offsets.
static void log_vmmap(struct context *ctx)
{
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, ctx->pid};
    size_t size = 0;
    char msg[600];
    if (sysctl(mib, 4, NULL, &size, NULL, 0) || !size) {
        snprintf(msg, sizeof msg, "vmmap: unavailable errno=%d (%s)", errno, strerror(errno));
        logline(ctx, msg);
        return;
    }
    size += size / 4; // the map can grow between the two calls
    char *buf = malloc(size);
    if (!buf || sysctl(mib, 4, buf, &size, NULL, 0)) {
        snprintf(msg, sizeof msg, "vmmap: read failed errno=%d (%s)", errno, strerror(errno));
        logline(ctx, msg);
        free(buf);
        return;
    }
    for (size_t off = 0; off + offsetof(struct kinfo_vmentry, kve_path) <= size;) {
        struct kinfo_vmentry *e = (struct kinfo_vmentry *)(buf + off);
        if (e->kve_structsize <= 0 || (size_t)e->kve_structsize > size - off)
            break;
        int pathlen = e->kve_structsize - (int)offsetof(struct kinfo_vmentry, kve_path);
        snprintf(msg, sizeof msg, "vmmap: %016" PRIx64 "-%016" PRIx64 " prot=%x type=%d path=%.*s",
                 (uint64_t)e->kve_start, (uint64_t)e->kve_end, e->kve_protection, e->kve_type,
                 pathlen > 0 ? (int)strnlen(e->kve_path, (size_t)pathlen) : 0, e->kve_path);
        logline(ctx, msg);
        off += (size_t)e->kve_structsize;
    }
    free(buf);
}
static int find_pid(struct context *ctx)
{
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC};
    for (int attempt = 0; attempt < 4; attempt++) {
        size_t size = 0;
        if (sysctl(mib, 3, NULL, &size, NULL, 0)) {
            if (errno == ENOMEM)
                continue;
            return -1;
        }
        if (!size || size > 16 * 1024 * 1024)
            return -1;
        size_t cap = size;
        unsigned char *buf = malloc(cap);
        if (!buf)
            return -1;
        if (sysctl(mib, 3, buf, &size, NULL, 0)) {
            int e = errno;
            free(buf);
            if (e == ENOMEM)
                continue;
            return -1;
        }
        if (size > cap) {
            free(buf);
            continue;
        }
        int found = -1, valid = 1;
        for (size_t off = 0; off < size;) {
            struct kinfo_proc p;
            if (size - off < sizeof p) {
                valid = 0;
                break;
            }
            memcpy(&p, buf + off, sizeof p);
            if (p.ki_structsize <= 0 || (size_t)p.ki_structsize < sizeof p ||
                (size_t)p.ki_structsize > size - off) {
                valid = 0;
                break;
            }
            char msg[256];
            snprintf(msg, sizeof msg, "process pid=%d comm=%.*s", p.ki_pid, (int)sizeof p.ki_comm,
                     p.ki_comm);
            logline(ctx, msg);
            if (strnlen(p.ki_comm, sizeof p.ki_comm) == strlen("SceRemotePlay") &&
                !memcmp(p.ki_comm, "SceRemotePlay", strlen("SceRemotePlay")))
                found = p.ki_pid;
            off += (size_t)p.ki_structsize;
        }
        free(buf);
        return valid ? found : -1;
    }
    return -1;
}
int main(void)
{
    struct context ctx = {.pid = -1, .logfd = -1};
    struct rp_io io = {&ctx, kop, pop, op, wr, cl, logline};
    struct rp_result result = {0};
    char dir[128], logpath[160], msg[256];
    const char *failure = "firmware detection failed";
    int rc = 1, fallback = 0, result_ready = 0;
    sceKernelSetProcessName("rp-dump.elf"); // the name payload managers list
    uint32_t fw = kernel_get_fw_version();
    notify("rp-dump: dumping SceRemotePlay");
    if (!fw) {
        size_t n = sizeof fw;
        fallback = 1;
        if (sysctlbyname("kern.sdk_version", &fw, &n, NULL, 0) || n != sizeof fw || !fw)
            goto done;
    }
    snprintf(dir, sizeof dir, "/data/rp-dump/%08x", fw);
    failure = "output directory creation failed";
    if (mkdir_one("/data/rp-dump") || mkdir_one(dir))
        goto done;
    snprintf(logpath, sizeof logpath, "%s/dump.log", dir);
    ctx.logfd = op(NULL, logpath);
    failure = "dump.log open failed";
    if (ctx.logfd < 0) {
        snprintf(msg, sizeof msg, "open failed: %s: errno=%d (%s)", logpath, errno,
                 strerror(errno));
        logline(&ctx, msg);
        goto done;
    }
    failure = "SceRemotePlay missing or invalid process list (see dump.log)";
    ctx.pid = find_pid(&ctx);
    if (ctx.pid <= 0)
        goto done;
    log_vmmap(&ctx);
    uint64_t proc = kernel_get_proc(ctx.pid);
    failure = "kernel process lookup failed";
    if (!proc) {
        snprintf(msg, sizeof msg, "kernel process lookup failed: pid=%d address=0", ctx.pid);
        logline(&ctx, msg);
        goto done;
    }
    failure = "dump failed (see dump.log)";
    result_ready = 1;
    if (rp_dump(&io, proc, dir, fw, fallback, ctx.pid, (int64_t)time(NULL), &result))
        goto done;
    rc = 0;
done:
    if (rc)
        logline(&ctx, failure);
    if (result_ready) {
        snprintf(msg, sizeof msg, "%s: modules=%u skipped_ranges=%u unreadable_pages=%llu",
                 rc ? "partial dump" : "dump complete", result.modules, result.skipped,
                 (unsigned long long)result.holes);
        logline(&ctx, msg);
    }
    if (ctx.logfd >= 0) {
        int fd = ctx.logfd;
        ctx.logfd = -1;
        if (close(fd)) {
            rc = 1;
            failure = "dump.log close failed";
            snprintf(msg, sizeof msg, "%s: %s: errno=%d (%s)", failure, logpath, errno,
                     strerror(errno));
            logline(&ctx, msg);
        }
    }
    if (ctx.log_error) {
        rc = 1;
        failure = "dump.log write failed";
    }
    if (rc && result_ready)
        snprintf(msg, sizeof msg, "rp-dump: %s; modules=%u skipped_ranges=%u unreadable_pages=%llu",
                 failure, result.modules, result.skipped, (unsigned long long)result.holes);
    else if (rc)
        snprintf(msg, sizeof msg, "rp-dump: %s", failure);
    else
        snprintf(msg, sizeof msg, "rp-dump: done %u modules -> %s", result.modules, dir);
    printf("%s\n", msg);
    notify(msg);
    return rc;
}
#endif
