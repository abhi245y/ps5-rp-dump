/* SPDX-License-Identifier: GPL-3.0-only */
#include "dump.h"
#include "tar.h"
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
    int pid, logfd, log_error, sync_each;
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
static void sync_log(struct context *c)
{
    if (c->logfd >= 0)
        (void)fsync(c->logfd);
}
static void logline(void *v, const char *s)
{
    struct context *c = v;
    struct rp_io io = {.ctx = c, .write = wr};
    printf("%s\n", s);
    if (c->logfd >= 0) {
        if (rp_write_all(&io, c->logfd, s, strlen(s)) || rp_write_all(&io, c->logfd, "\n", 1))
            c->log_error = 1;
        else if (c->sync_each)
            sync_log(c);
    }
}
static void append_log_line(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0)
        return;
    struct rp_io io = {.write = wr};
    (void)rp_write_all(&io, fd, s, strlen(s));
    (void)rp_write_all(&io, fd, "\n", 1);
    (void)fsync(fd);
    (void)close(fd);
}
static void log_sysctl_str(struct context *c, const char *name)
{
    char val[256] = {0}, msg[320];
    size_t n = sizeof val - 1;
    if (sysctlbyname(name, val, &n, NULL, 0) == 0) {
        val[n < sizeof val ? n : sizeof val - 1] = '\0';
        for (char *p = val; *p; p++)
            if (*p == '\n' || *p == '\r')
                *p = ' ';
        snprintf(msg, sizeof msg, "sysctl %s=%s", name, val);
    } else {
        snprintf(msg, sizeof msg, "sysctl %s: unavailable errno=%d (%s)", name, errno,
                 strerror(errno));
    }
    logline(c, msg);
}
static void log_usb_mounts(struct context *c)
{
    struct stat mnt;
    char msg[160];
    if (stat("/mnt", &mnt)) {
        snprintf(msg, sizeof msg, "usb_scan: stat(/mnt) failed errno=%d (%s)", errno,
                 strerror(errno));
        logline(c, msg);
        return;
    }
    int mounted = 0;
    for (int usb = 0; usb < 8; usb++) {
        char dir[32];
        struct stat st;
        snprintf(dir, sizeof dir, "/mnt/usb%d", usb);
        if (stat(dir, &st))
            continue;
        if (S_ISDIR(st.st_mode) && st.st_dev != mnt.st_dev) {
            snprintf(msg, sizeof msg, "usb_scan: %s mounted (dev=%llu)", dir,
                     (unsigned long long)st.st_dev);
            logline(c, msg);
            mounted++;
        }
    }
    if (!mounted)
        logline(c, "usb_scan: no mounted /mnt/usb0..7 drives detected");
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
/* Copy only to an actual USB mount directory; publish after a durable, size-checked copy. */
static int copy_usb(const char *source, const char *name)
{
    struct stat src;
    if (stat(source, &src) || !S_ISREG(src.st_mode))
        return -1;
    struct stat mnt;
    if (stat("/mnt", &mnt))
        return -1;
    for (int usb = 0; usb < 8; usb++) {
        char dir[32], dest[128], temp[136];
        struct stat st;
        snprintf(dir, sizeof dir, "/mnt/usb%d", usb);
        // /mnt/usb0..7 always exist: only a mounted drive has its own device.
        if (stat(dir, &st) || !S_ISDIR(st.st_mode) || st.st_dev == mnt.st_dev)
            continue;
        snprintf(dest, sizeof dest, "%s/%s", dir, name);
        snprintf(temp, sizeof temp, "%s.tmp", dest);
        unlink(temp); // left by an interrupted run
        int in = open(source, O_RDONLY);
        if (in < 0)
            return -1;
        int out = open(temp, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (out < 0) {
            close(in);
            continue;
        }
        int bad = 0;
        off_t total = 0;
        unsigned char buf[16384];
        struct rp_io io = {.write = wr};
        for (;;) {
            ssize_t n = read(in, buf, sizeof buf);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0) {
                bad = 1;
                break;
            }
            if (!n)
                break;
            if (rp_write_all(&io, out, buf, (size_t)n)) {
                bad = 1;
                break;
            }
            total += n;
        }
        if (total != src.st_size || fstat(out, &st) || st.st_size != src.st_size)
            bad = 1;
        if (fsync(out))
            bad = 1;
        if (close(out))
            bad = 1;
        if (close(in))
            bad = 1;
        if (!bad)
            unlink(dest); // a file from an earlier run
        if (!bad && !rename(temp, dest))
            return usb;
        unlink(temp);
    }
    return -1;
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
    char msg[256];
    for (int attempt = 0; attempt < 4; attempt++) {
        size_t size = 0;
        if (sysctl(mib, 3, NULL, &size, NULL, 0)) {
            int e = errno;
            snprintf(msg, sizeof msg, "find_pid: size sysctl attempt=%d failed errno=%d (%s)",
                     attempt, e, strerror(e));
            logline(ctx, msg);
            if (e == ENOMEM)
                continue;
            return -1;
        }
        if (!size || size > 16 * 1024 * 1024) {
            snprintf(msg, sizeof msg, "find_pid: unexpected proc buffer size=%zu", size);
            logline(ctx, msg);
            return -1;
        }
        size_t cap = size;
        unsigned char *buf = malloc(cap);
        if (!buf) {
            logline(ctx, "find_pid: malloc failed");
            return -1;
        }
        if (sysctl(mib, 3, buf, &size, NULL, 0)) {
            int e = errno;
            free(buf);
            snprintf(msg, sizeof msg, "find_pid: read sysctl attempt=%d failed errno=%d (%s)",
                     attempt, e, strerror(e));
            logline(ctx, msg);
            if (e == ENOMEM)
                continue;
            return -1;
        }
        if (size > cap) {
            free(buf);
            continue;
        }
        int found = -1, valid = 1, seen = 0;
        for (size_t off = 0; off < size;) {
            struct kinfo_proc p;
            if (size - off < sizeof p) {
                snprintf(msg, sizeof msg, "find_pid: truncated entry at off=%zu size=%zu", off,
                         size);
                logline(ctx, msg);
                valid = 0;
                break;
            }
            memcpy(&p, buf + off, sizeof p);
            if (p.ki_structsize <= 0 || (size_t)p.ki_structsize < sizeof p ||
                (size_t)p.ki_structsize > size - off) {
                snprintf(msg, sizeof msg, "find_pid: invalid ki_structsize=%d at off=%zu size=%zu",
                         p.ki_structsize, off, size);
                logline(ctx, msg);
                valid = 0;
                break;
            }
            snprintf(msg, sizeof msg, "process pid=%d comm=%.*s", p.ki_pid, (int)sizeof p.ki_comm,
                     p.ki_comm);
            logline(ctx, msg);
            seen++;
            if (strnlen(p.ki_comm, sizeof p.ki_comm) == strlen("SceRemotePlay") &&
                !memcmp(p.ki_comm, "SceRemotePlay", strlen("SceRemotePlay")))
                found = p.ki_pid;
            off += (size_t)p.ki_structsize;
        }
        free(buf);
        if (valid && found < 0) {
            snprintf(msg, sizeof msg, "find_pid: SceRemotePlay not found among %d processes", seen);
            logline(ctx, msg);
        }
        return valid ? found : -1;
    }
    logline(ctx, "find_pid: exhausted retries");
    return -1;
}
int main(void)
{
    struct context ctx = {.pid = -1, .logfd = -1};
    struct rp_io io = {&ctx, kop, pop, op, wr, cl, logline};
    struct rp_result result = {0};
    char dir[128] = {0}, logpath[160] = {0}, prefix[16] = "unknown", msg[512], early_fail[256] = {0};
    const char *failure = "firmware detection failed";
    int rc = 1, fallback = 0, result_ready = 0, log_created = 0;
    sceKernelSetProcessName("rp-dump.elf"); // the name payload managers list
    uint32_t kfw = kernel_get_fw_version();
    uint32_t sdk_fw = 0;
    size_t sdk_len = sizeof sdk_fw;
    int sdk_rc = sysctlbyname("kern.sdk_version", &sdk_fw, &sdk_len, NULL, 0);
    int sdk_err = sdk_rc ? errno : 0;
    uint32_t fw = kfw;
    notify("rp-dump: dumping SceRemotePlay");
    if (!fw) {
        fallback = 1;
        if (sdk_rc == 0 && sdk_len == sizeof sdk_fw && sdk_fw)
            fw = sdk_fw;
    }
    if (fw)
        snprintf(prefix, sizeof prefix, "%08x", fw);
    snprintf(dir, sizeof dir, "/data/rp-dump/%s", prefix);
    if (mkdir_one("/data/rp-dump") || mkdir_one(dir)) {
        snprintf(early_fail, sizeof early_fail,
                 "output directory creation failed (errno=%d kfw=%08x sdk=%08x)", errno, kfw,
                 sdk_fw);
        failure = early_fail;
        goto done;
    }
    snprintf(logpath, sizeof logpath, "%s/dump.log", dir);
    ctx.logfd = op(NULL, logpath);
    if (ctx.logfd < 0) {
        int e = errno;
        snprintf(early_fail, sizeof early_fail,
                 "dump.log open failed (errno=%d kfw=%08x sdk=%08x)", e, kfw, sdk_fw);
        failure = early_fail;
        snprintf(msg, sizeof msg, "open failed: %s: errno=%d (%s)", logpath, e, strerror(e));
        logline(&ctx, msg);
        goto done;
    }
    log_created = 1;
    snprintf(msg, sizeof msg,
             "rp-dump %s start: self_pid=%d uid=%u euid=%u time=%" PRId64
             " kfw=%08x sdk_fw=%08x sdk_rc=%d sdk_errno=%d fallback=%d",
             RP_VERSION, (int)getpid(), (unsigned)getuid(), (unsigned)geteuid(),
             (int64_t)time(NULL), kfw, sdk_fw, sdk_rc, sdk_err, fallback);
    logline(&ctx, msg);
    log_sysctl_str(&ctx, "kern.osrelease");
    log_sysctl_str(&ctx, "kern.version");
    log_usb_mounts(&ctx);
    sync_log(&ctx);
    if (!fw) {
        failure = "firmware detection failed (see dump.log)";
        goto done;
    }
    failure = "SceRemotePlay missing or invalid process list (see dump.log)";
    ctx.pid = find_pid(&ctx);
    sync_log(&ctx);
    if (ctx.pid <= 0)
        goto done;
    log_vmmap(&ctx);
    sync_log(&ctx);
    errno = 0;
    uint64_t proc = kernel_get_proc(ctx.pid);
    snprintf(msg, sizeof msg, "kernel_get_proc: pid=%d proc=%016" PRIx64 " errno=%d (%s)", ctx.pid,
             proc, errno, strerror(errno));
    logline(&ctx, msg);
    sync_log(&ctx);
    failure = "kernel process lookup failed (see dump.log)";
    if (!proc)
        goto done;
    failure = "dump failed (see dump.log)";
    result_ready = 1;
    ctx.sync_each = 1;
    if (rp_dump(&io, proc, dir, fw, fallback, ctx.pid, (int64_t)time(NULL), &result))
        goto done;
    if (result.modules == 0) {
        failure = "no modules found (see dump.log)";
        goto done;
    }
    rc = 0;
done:
    ctx.sync_each = 0;
    if (rc)
        logline(&ctx, failure);
    if (result_ready) {
        snprintf(msg, sizeof msg, "%s: modules=%u skipped_ranges=%u unreadable_pages=%llu",
                 rc ? "partial dump" : "dump complete", result.modules, result.skipped,
                 (unsigned long long)result.holes);
        logline(&ctx, msg);
    }
    sync_log(&ctx);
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
    int dump_failed = rc;
    char archive[160], name[64], logname[64] = {0};
    struct stat st;
    int packed = 0, usb = -1, usb_log = -1, tar_err = 0;
    if (*dir && !stat(dir, &st) && S_ISDIR(st.st_mode)) {
        snprintf(name, sizeof name, "rp-dump-%s.tar", prefix);
        snprintf(archive, sizeof archive, "/data/rp-dump/%s", name);
        if (!rp_tar_dir(dir, prefix, archive)) {
            packed = 1;
            printf("archive saved: %s\n", archive);
            usb = copy_usb(archive, name);
            if (usb >= 0)
                printf("archive copied to /mnt/usb%d/%s\n", usb, name);
            else
                printf("no writable USB drive; archive kept at %s\n", archive);
        } else {
            tar_err = errno;
            snprintf(msg, sizeof msg, "tar failed: errno=%d (%s)", tar_err, strerror(tar_err));
            printf("%s\n", msg);
            if (log_created)
                append_log_line(logpath, msg);
            rc = 1;
        }
    }
    if ((dump_failed || !packed) && log_created && !stat(logpath, &st) && S_ISREG(st.st_mode)) {
        snprintf(logname, sizeof logname, "rp-dump-%s.log", prefix);
        usb_log = copy_usb(logpath, logname);
        if (usb_log >= 0)
            printf("diagnostic log copied to /mnt/usb%d/%s\n", usb_log, logname);
    }
    if (!packed)
        rc = 1;
    if (dump_failed && result_ready)
        snprintf(msg, sizeof msg, "rp-dump: %s; modules=%u skipped_ranges=%u unreadable_pages=%llu",
                 failure, result.modules, result.skipped, (unsigned long long)result.holes);
    else if (dump_failed)
        snprintf(msg, sizeof msg, "rp-dump: %s", failure);
    else if (!packed)
        snprintf(msg, sizeof msg, "rp-dump: tar failed (errno=%d); could not save archive",
                 tar_err);
    else if (usb >= 0)
        snprintf(msg, sizeof msg, "rp-dump done: %s saved to USB drive. Send that file.", name);
    else
        snprintf(msg, sizeof msg, "rp-dump done: no USB drive found. File kept at %s", archive);
    if (dump_failed || !packed) {
        size_t n = strlen(msg);
        if (packed && usb >= 0 && usb_log >= 0)
            snprintf(msg + n, sizeof msg - n, " (partial + %s saved to USB, send them)", logname);
        else if (packed && usb >= 0)
            snprintf(msg + n, sizeof msg - n, " (partial saved to USB, send it)");
        else if (usb_log >= 0)
            snprintf(msg + n, sizeof msg - n, " (diagnostic %s saved to USB, send it)", logname);
        else if (packed)
            snprintf(msg + n, sizeof msg - n, " (partial; file kept in /data/rp-dump)");
        else if (log_created)
            snprintf(msg + n, sizeof msg - n, " (log kept at %s)", logpath);
    }
    printf("%s\n", msg);
    notify(msg);
    return rc;
}
#endif
