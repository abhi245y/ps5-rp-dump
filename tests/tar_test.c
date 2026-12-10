/* SPDX-License-Identifier: GPL-3.0-only */
#include "tar.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void put(const char *path, const void *data, size_t n)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(write(fd, data, n) == (ssize_t)n);
    assert(!close(fd));
}
static unsigned long long octal(const unsigned char *p, size_t n)
{
    unsigned long long value = 0;
    for (size_t i = 0; i < n && p[i] && p[i] != ' '; i++) {
        assert(p[i] >= '0' && p[i] <= '7');
        value = value * 8 + p[i] - '0';
    }
    return value;
}
static void check(const char *archive, const char *prefix, time_t before,
                  const unsigned char *large, size_t large_size)
{
    unsigned char data[4096];
    int fd = open(archive, O_RDONLY);
    assert(fd >= 0);
    ssize_t n = read(fd, data, sizeof data);
    assert(n == 3584);
    assert(!close(fd));
    size_t off = 0;
    unsigned found = 0;
    for (int entry = 0; entry < 2; entry++) {
        unsigned char *h = data + off;
        assert(!memcmp(h + 257, "ustar\0" "00", 8));
        assert(h[156] == '0');
        assert(octal(h + 100, 8) == 0644);
        unsigned long long mtime = octal(h + 136, 12);
        assert(mtime >= (unsigned long long)before && mtime <= (unsigned long long)time(NULL));
        unsigned sum = 0;
        for (size_t i = 0; i < 512; i++)
            sum += i >= 148 && i < 156 ? ' ' : h[i];
        assert(octal(h + 148, 8) == sum);
        char name[257];
        if (h[345]) {
            size_t len = strnlen((char *)h + 345, 155);
            memcpy(name, h + 345, len);
            name[len++] = '/';
            size_t tail = strnlen((char *)h, 100);
            memcpy(name + len, h, tail);
            name[len + tail] = 0;
        } else {
            size_t len = strnlen((char *)h, 100);
            memcpy(name, h, len);
            name[len] = 0;
        }
        assert(!strncmp(name, prefix, strlen(prefix)) && name[strlen(prefix)] == '/');
        const char *base = name + strlen(prefix) + 1;
        size_t size = (size_t)octal(h + 124, 12);
        off += 512;
        if (!strcmp(base, "dump.log")) {
            assert(!(found & 1));
            found |= 1;
            assert(size == 6 && !memcmp(data + off, "hello\n", 6));
        } else {
            assert(!strcmp(base, "module.bin") && !(found & 2));
            found |= 2;
            assert(size == large_size && !memcmp(data + off, large, size));
        }
        for (size_t i = size; i < (size + 511) / 512 * 512; i++)
            assert(!data[off + i]);
        off += (size + 511) / 512 * 512;
    }
    assert(found == 3 && off + 1024 == (size_t)n);
    for (; off < (size_t)n; off++)
        assert(!data[off]);
}
int main(void)
{
    char root[] = "/tmp/rp-tar-test-XXXXXX";
    assert(mkdtemp(root));
    char dir[256], log[512], binary[512], subdir[512], archive[512], temp[520];
    snprintf(dir, sizeof dir, "%s/input", root);
    snprintf(log, sizeof log, "%s/dump.log", dir);
    snprintf(binary, sizeof binary, "%s/module.bin", dir);
    snprintf(subdir, sizeof subdir, "%s/ignored", dir);
    snprintf(archive, sizeof archive, "%s/result.tar", root);
    snprintf(temp, sizeof temp, "%s.tmp", archive);
    assert(!mkdir(dir, 0700) && !mkdir(subdir, 0700));
    unsigned char large[700];
    for (size_t i = 0; i < sizeof large; i++)
        large[i] = (unsigned char)i;
    put(log, "hello\n", 6);
    put(binary, large, sizeof large);
    time_t before = time(NULL);
    assert(!rp_tar_dir(dir, "13000000", archive));
    check(archive, "13000000", before, large, sizeof large);
    assert(access(temp, F_OK) && errno == ENOENT);
    char prefix[151];
    memset(prefix, 'f', sizeof prefix - 1);
    prefix[sizeof prefix - 1] = 0;
    assert(!rp_tar_dir(dir, prefix, archive));
    check(archive, prefix, before, large, sizeof large);
    /* Rename failure must remove temporary output. */
    assert(rp_tar_dir(dir, "13000000", subdir) == -1);
    char failed_temp[520];
    snprintf(failed_temp, sizeof failed_temp, "%s.tmp", subdir);
    assert(access(failed_temp, F_OK) && errno == ENOENT);
    /* Unrepresentable basename must fail without replacing the prior archive. */
    char longpath[512], base[102];
    memset(base, 'x', sizeof base - 1);
    base[sizeof base - 1] = 0;
    snprintf(longpath, sizeof longpath, "%s/%s", dir, base);
    put(longpath, "x", 1);
    assert(rp_tar_dir(dir, "13000000", archive) == -1 && errno == ENAMETOOLONG);
    check(archive, prefix, before, large, sizeof large);
    assert(access(temp, F_OK) && errno == ENOENT);
    assert(rp_tar_dir("/no/such/rp-tar-dir", "fw", archive) == -1);
    assert(!unlink(longpath));
    /* Keep the large sparse fixture off /tmp (which may be RAM-backed). */
    char limit_dir[] = "build/rp-tar-limit-XXXXXX", limit_file[128];
    assert(mkdtemp(limit_dir));
    snprintf(limit_file, sizeof limit_file, "%s/too-large.bin", limit_dir);
    int limit_fd = open(limit_file, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(limit_fd >= 0);
    assert(!ftruncate(limit_fd, (off_t)UINT64_C(8589934592)));
    assert(!close(limit_fd));
    assert(rp_tar_dir(limit_dir, "13000000", archive) == -1 && errno == EFBIG);
    check(archive, prefix, before, large, sizeof large);
    assert(access(temp, F_OK) && errno == ENOENT);
    assert(!unlink(limit_file) && !rmdir(limit_dir));
    assert(!unlink(log) && !unlink(binary) && !rmdir(subdir));
    assert(!unlink(archive) && !rmdir(dir) && !rmdir(root));
    puts("tar tests passed");
    return 0;
}
