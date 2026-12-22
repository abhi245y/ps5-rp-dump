/* SPDX-License-Identifier: GPL-3.0-only */
#include "dump.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static void logmsg(const struct rp_io *io, const char *format, ...)
{
    char message[1400];
    va_list args;
    va_start(args, format);
    vsnprintf(message, sizeof message, format, args);
    va_end(args);
    io->log(io->ctx, message);
}

static int kernel_read(const struct rp_io *io, uint64_t address, void *out, size_t size,
                       const char *context)
{
    if (!address || !size || size - 1 > UINT64_MAX - address) {
        logmsg(io, "%s: invalid kernel address=%" PRIx64 " size=%zu", context, address, size);
        return -1;
    }
    errno = 0;
    int rc = io->kernel(io->ctx, address, out, size);
    if (rc)
        logmsg(io, "%s: kernel read failed address=%" PRIx64 " size=%zu rc=%d errno=%d (%s)",
               context, address, size, rc, errno, strerror(errno));
    return rc;
}

int rp_write_all(const struct rp_io *io, int fd, const void *p, size_t n)
{
    const unsigned char *s = p;
    while (n) {
        ssize_t r = io->write(io->ctx, fd, s, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            return -1;
        if (r == 0 || (size_t)r > n) {
            errno = EIO;
            return -1;
        }
        s += r;
        n -= (size_t)r;
    }
    return 0;
}
int rp_read_safe(const struct rp_io *io, uint64_t a, void *p, size_t n)
{
    unsigned char *b = p;
    if (n > UINT64_MAX - a)
        return -1;
    while (n) {
        size_t k;
        if (a % 4096) {
            k = 4096 - (size_t)(a % 4096);
            if (k > n)
                k = n;
        } else if (n >= 4096)
            k = n - n % 4096;
        else
            k = n;
        if (io->process(io->ctx, a, b, k))
            return -1;
        a += k;
        b += k;
        n -= k;
    }
    return 0;
}
void rp_name(const char *path, char *out, size_t cap)
{
    const char *s = strrchr(path, '/');
    size_t n = 0;
    s = s ? s + 1 : path;
    if (!cap)
        return;
    while (*s && n + 1 < cap) {
        unsigned char c = (unsigned char)*s++;
        out[n++] = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '-' || c == '_')
                       ? (char)c
                       : '_';
    }
    if (!n && cap > 1)
        out[n++] = '_';
    out[n] = 0;
}
static void escape(const char *s, char *out)
{
    static const char hex[] = "0123456789abcdef";
    while (*s) {
        unsigned char c = (unsigned char)*s++;
        if (c < 32 || c == 127 || c == '\\') {
            *out++ = '\\';
            *out++ = 'x';
            *out++ = hex[c >> 4];
            *out++ = hex[c & 15];
        } else
            *out++ = (char)c;
    }
    *out = 0;
}
static int range(const struct rp_io *io, const char *dir, const char *file, uint64_t base,
                 uint64_t size, uint64_t *holes)
{
    char full[1024], msg[1200];
    unsigned char *buf;
    uint64_t off = 0;
    int fd, rc = 0;
    *holes = 0;
    if (size > RP_CAP || size > UINT64_MAX - base) {
        logmsg(io, "skip %s: %s base=%" PRIx64 " size=%" PRIx64 " cap=%" PRIx64, file,
               size > RP_CAP ? "size exceeds cap" : "address overflow", base, size, RP_CAP);
        return 1;
    }
    if (snprintf(full, sizeof full, "%s/%s", dir, file) >= (int)sizeof full) {
        logmsg(io, "binary output path too long: dir=%s file=%s", dir, file);
        return -1;
    }
    fd = io->open(io->ctx, full);
    if (fd < 0) {
        logmsg(io, "binary open failed: %s: errno=%d (%s)", full, errno, strerror(errno));
        return -1;
    }
    buf = malloc(65536);
    if (!buf) {
        logmsg(io, "buffer allocation failed: %s", full);
        if (io->close(io->ctx, fd))
            logmsg(io, "binary close failed: %s: errno=%d (%s)", full, errno, strerror(errno));
        return -1;
    }
    uint64_t logged_holes = 0;
    while (off < size) {
        size_t n = (size - off > 65536) ? 65536 : (size_t)(size - off);
        /* End chunks at PS5 page boundaries, so retries count each page once. */
        if (size - off > n && (base + off + n) % 16384)
            n -= (size_t)((base + off + n) % 16384);
        if (rp_read_safe(io, base + off, buf, n)) {
            size_t pos = 0;
            while (pos < n) {
                size_t k = 16384 - (size_t)((base + off + pos) % 16384);
                if (k > n - pos)
                    k = n - pos;
                errno = 0;
                if (rp_read_safe(io, base + off + pos, buf + pos, k)) {
                    memset(buf + pos, 0, k);
                    ++*holes;
                    if (logged_holes < 8) {
                        logmsg(io, "unreadable page: file=%s addr=%" PRIx64 " size=%zu errno=%d (%s)",
                               file, base + off + pos, k, errno, strerror(errno));
                        logged_holes++;
                    }
                }
                pos += k;
            }
        }
        if (rp_write_all(io, fd, buf, n)) {
            logmsg(io, "binary write failed: %s offset=%" PRIu64 " errno=%d (%s)", full, off, errno,
                   strerror(errno));
            rc = -1;
            break;
        }
        off += n;
    }
    free(buf);
    if (io->close(io->ctx, fd)) {
        logmsg(io, "binary close failed: %s: errno=%d (%s)", full, errno, strerror(errno));
        rc = -1;
    }
    snprintf(msg, sizeof msg, "%s: %s, unreadable_pages=%" PRIu64, file,
             rc ? "write/close failed" : "dumped", *holes);
    io->log(io->ctx, msg);
    return rc;
}
static void dump_proc_window(const struct rp_io *io, uint64_t proc)
{
    if (!proc || proc > UINT64_MAX - 0x480)
        return;
    uint64_t words[32];
    if (kernel_read(io, proc + 0x380, words, sizeof words, "proc diag window"))
        return;
    for (unsigned i = 0; i < 32; i += 4)
        logmsg(io, "proc+0x%03x: %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %016" PRIx64,
               0x380u + i * 8u, words[i], words[i + 1], words[i + 2], words[i + 3]);
}
int rp_dump(const struct rp_io *io, uint64_t proc, const char *dir, uint32_t fw, int fallback,
            int pid, int64_t when, struct rp_result *result)
{
    uint64_t head, obj, seen[512];
    size_t count = 0;
    int manifest = -1, rc = -1;
    char full[1024], line[4096];
    memset(result, 0, sizeof *result);
    if (snprintf(full, sizeof full, "%s/manifest.txt", dir) >= (int)sizeof full) {
        logmsg(io, "manifest output path too long: dir=%s", dir);
        return -1;
    }
    manifest = io->open(io->ctx, full);
    if (manifest < 0) {
        logmsg(io, "manifest open failed: %s: errno=%d (%s)", full, errno, strerror(errno));
        return -1;
    }
    snprintf(
        line, sizeof line,
        "# rp-dump %s fw=%08x sdk_fallback=%d pid=%d time=%" PRId64 "\n"
        "handle\tpath\tmapbase\tmapsize\tunreadable_pages\tfile\n",
        RP_VERSION, fw, fallback, pid, when);
    if (rp_write_all(io, manifest, line, strlen(line))) {
        logmsg(io, "manifest header write failed: %s: errno=%d (%s)", full, errno, strerror(errno));
        goto done;
    }
    if (!proc || proc > UINT64_MAX - 0x3e8) {
        logmsg(io, "invalid process address=%" PRIx64 ": dynlib offset overflow or null", proc);
        goto done;
    }
    dump_proc_window(io, proc);
    if (kernel_read(io, proc + 0x3e8, &head, sizeof head, "dynlib head pointer"))
        goto done;
    logmsg(io, "dynlib: proc=%" PRIx64 " head=%" PRIx64, proc, head);
    if (!head || kernel_read(io, head, &obj, sizeof obj, "dynlib first object"))
        goto done;
    logmsg(io, "dynlib: first_obj=%" PRIx64, obj);
    while (obj) {
        struct rp_obj o;
        char path[RP_PATH], escaped[RP_PATH * 4], name[128], file[200], field[480];
        uint64_t holes = 0;
        int r;
        if (count == 512) {
            logmsg(io, "module limit reached: cap=512 next object=%" PRIx64, obj);
            goto done;
        }
        for (size_t i = 0; i < count; i++)
            if (seen[i] == obj) {
                logmsg(io, "dynlib loop detected: object=%" PRIx64, obj);
                goto done;
            }
        seen[count++] = obj;
        if (kernel_read(io, obj, &o, sizeof o, "dynlib object"))
            goto done;
        // The whole SDK dynlib_obj_t (0x180 bytes, as kernel_dynlib_obj reads it): the fields
        // after mapsize differ between firmwares, so keep the raw bytes to find them.
        unsigned char raw[0x180];
        if (!kernel_read(io, obj, raw, sizeof raw, "dynlib object raw")) {
            char hex[sizeof raw * 2 + 1];
            for (size_t k = 0; k < sizeof raw; k++)
                snprintf(hex + 2 * k, 3, "%02x", raw[k]);
            logmsg(io, "object %" PRIx64 " handle=%" PRIx64 " raw=%s", obj, o.handle, hex);
        }
        size_t j;
        path[RP_PATH - 1] = '\0';
        for (j = 0; j < RP_PATH - 1; j++) {
            if (!o.path || o.path > UINT64_MAX - j ||
                kernel_read(io, o.path + j, path + j, 1, "module path")) {
                logmsg(io,
                       "module path read failed: object=%" PRIx64 " path=%" PRIx64 " offset=%zu",
                       obj, o.path, j);
                goto done;
            }
            if (!path[j])
                break;
        }
        if (j == RP_PATH - 1)
            logmsg(io, "module path truncated to %d bytes: object=%" PRIx64 " path=%" PRIx64,
                   RP_PATH - 1, obj, o.path);
        rp_name(path, name, sizeof name);
        escape(path, escaped);
        snprintf(file, sizeof file, "%" PRIx64 "_%s.bin", o.handle, name);
        r = range(io, dir, file, o.mapbase, o.mapsize, &holes);
        result->holes += holes;
        if (r < 0)
            goto done;
        snprintf(field, sizeof field, "%s%s", r ? "SKIP:" : "", file);
        if (r)
            result->skipped++;
        snprintf(line, sizeof line,
                 "%" PRIx64 "\t%s\t%" PRIx64 "\t%" PRIx64 "\t%" PRIu64 "\t%s\n",
                 o.handle, escaped, o.mapbase, o.mapsize, holes, field);
        if (rp_write_all(io, manifest, line, strlen(line))) {
            logmsg(io, "manifest row write failed: %s object=%" PRIx64 " errno=%d (%s)", full, obj,
                   errno, strerror(errno));
            goto done;
        }
        result->modules++;
        obj = o.next;
    }
    rc = 0;
done:
    if (rc)
        io->log(io->ctx, "dump failed: dynlib read, traversal, allocation or output error");
    if (io->close(io->ctx, manifest)) {
        logmsg(io, "manifest close failed: %s: errno=%d (%s)", full, errno, strerror(errno));
        rc = -1;
    }
    return rc;
}
