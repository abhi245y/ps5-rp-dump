/* SPDX-License-Identifier: GPL-3.0-only */
#include "tar.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int write_all(int fd, const void *data, size_t size)
{
    const unsigned char *p = data;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (!n)
                errno = EIO;
            return -1;
        }
        p += n;
        size -= (size_t)n;
    }
    return 0;
}
static void octal(unsigned char *p, size_t n, uint64_t value)
{
    p[--n] = 0;
    while (n) {
        p[--n] = (unsigned char)('0' + (value & 7));
        value >>= 3;
    }
}
static int header(unsigned char h[512], const char *prefix, const char *name,
                  uint64_t size, uint64_t now)
{
    char path[257];
    int n = snprintf(path, sizeof path, "%s/%s", prefix, name);
    if (n < 0 || (size_t)n >= sizeof path)
        goto too_long;
    memset(h, 0, 512);
    if (n <= 100)
        memcpy(h, path, (size_t)n);
    else {
        const char *split = strrchr(path, '/');
        while (split && ((size_t)(split - path) > 155 || strlen(split + 1) > 100)) {
            const char *p = split;
            split = NULL;
            while (p > path) {
                if (*--p == '/') {
                    split = p;
                    break;
                }
            }
        }
        if (!split)
            goto too_long;
        memcpy(h, split + 1, strlen(split + 1));
        memcpy(h + 345, path, (size_t)(split - path));
    }
    snprintf((char *)h + 100, 8, "%07o", 0644);
    snprintf((char *)h + 108, 8, "%07o", 0);
    snprintf((char *)h + 116, 8, "%07o", 0);
    octal(h + 124, 12, size);
    octal(h + 136, 12, now);
    memset(h + 148, ' ', 8);
    h[156] = '0';
    memcpy(h + 257, "ustar", 6);
    memcpy(h + 263, "00", 2);
    unsigned sum = 0;
    for (size_t i = 0; i < 512; i++)
        sum += h[i];
    snprintf((char *)h + 148, 7, "%06o", sum);
    h[155] = ' ';
    return 0;
too_long:
    errno = ENAMETOOLONG;
    return -1;
}
int rp_tar_dir(const char *dir, const char *prefix, const char *out_path)
{
    char temp[1024], path[1024];
    unsigned char buf[16384], h[512], zeros[1024] = {0};
    DIR *dp = NULL;
    int out = -1, in = -1, rc = -1, have_temp = 0;
    struct stat output, old_output;
    time_t now = time(NULL);
    if (!dir || !prefix || !*prefix || !out_path || now < 0 ||
        (uint64_t)now > UINT64_C(8589934591)) {
        errno = EINVAL;
        return -1;
    }
    int n = snprintf(temp, sizeof temp, "%s.tmp", out_path);
    if (n < 0 || (size_t)n >= sizeof temp) {
        errno = ENAMETOOLONG;
        return -1;
    }
    dp = opendir(dir);
    if (!dp)
        return -1;
    int have_old = !stat(out_path, &old_output);
    unlink(temp); // left by an interrupted run
    out = open(temp, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (out < 0)
        goto done;
    have_temp = 1;
    if (fstat(out, &output))
        goto done;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dp);
        if (!entry) {
            if (errno)
                goto done;
            break;
        }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
            continue;
        n = snprintf(path, sizeof path, "%s/%s", dir, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof path) {
            errno = ENAMETOOLONG;
            goto done;
        }
        struct stat st;
        if (stat(path, &st))
            goto done;
        if (!S_ISREG(st.st_mode) ||
            (st.st_dev == output.st_dev && st.st_ino == output.st_ino) ||
            (have_old && st.st_dev == old_output.st_dev && st.st_ino == old_output.st_ino))
            continue;
        if (st.st_size < 0 || (uint64_t)st.st_size > UINT64_C(8589934591)) {
            errno = EFBIG;
            goto done;
        }
        in = open(path, O_RDONLY);
        if (in < 0 || header(h, prefix, entry->d_name, (uint64_t)st.st_size,
                             (uint64_t)now) || write_all(out, h, sizeof h))
            goto done;
        uint64_t left = (uint64_t)st.st_size;
        while (left) {
            size_t want = left < sizeof buf ? (size_t)left : sizeof buf;
            ssize_t got = read(in, buf, want);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0) {
                if (!got)
                    errno = EIO;
                goto done;
            }
            if (write_all(out, buf, (size_t)got))
                goto done;
            left -= (size_t)got;
        }
        int fd = in;
        in = -1;
        if (close(fd) || write_all(out, zeros, (512 - (size_t)st.st_size % 512) % 512))
            goto done;
    }
    if (write_all(out, zeros, sizeof zeros))
        goto done;
    int fd = out;
    out = -1;
    if (close(fd))
        goto done;
    DIR *closed = dp;
    dp = NULL;
    if (closedir(closed) || rename(temp, out_path))
        goto done;
    rc = 0;
done:
    {
        int saved = errno;
        if (in >= 0)
            close(in);
        if (out >= 0)
            close(out);
        if (dp)
            closedir(dp);
        if (rc && have_temp)
            unlink(temp);
        errno = saved;
    }
    return rc;
}
