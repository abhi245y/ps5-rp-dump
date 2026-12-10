/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RP_DUMP_H
#define RP_DUMP_H
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#define RP_VERSION "1.3"
#define RP_CAP (UINT64_C(512) * 1024 * 1024)
#define RP_PATH 512
/* SDK dynlib_obj prefix; unsigned long is 64 bits on PS5. */
struct rp_obj {
    uint64_t next, path, unknown[2];
    uint32_t refcount, pad;
    uint64_t handle, mapbase, mapsize;
    /* Layout from a 13.00 run; meaning unconfirmed; mapping range covers all segments. */
    uint64_t seg_list, seg_count, seg_list2; /* seg_list is a kernel pointer. */
};
#define RP_ASSERT(f, o) _Static_assert(offsetof(struct rp_obj, f) == o, #f)
RP_ASSERT(next, 0x00);
RP_ASSERT(path, 0x08);
RP_ASSERT(handle, 0x28);
RP_ASSERT(mapbase, 0x30);
RP_ASSERT(mapsize, 0x38);
RP_ASSERT(seg_list, 0x40);
RP_ASSERT(seg_count, 0x48);
RP_ASSERT(seg_list2, 0x50);
struct rp_io {
    void *ctx;
    int (*kernel)(void *, uint64_t, void *, size_t);
    int (*process)(void *, uint64_t, void *, size_t);
    int (*open)(void *, const char *);
    ssize_t (*write)(void *, int, const void *, size_t);
    int (*close)(void *, int);
    void (*log)(void *, const char *);
};
struct rp_result {
    unsigned modules, skipped;
    uint64_t holes;
};
int rp_write_all(const struct rp_io *, int, const void *, size_t);
/* Split requests to avoid SDK fallback's total-length clamping bug. */
int rp_read_safe(const struct rp_io *, uint64_t, void *, size_t);
void rp_name(const char *, char *, size_t);
int rp_dump(const struct rp_io *, uint64_t, const char *, uint32_t, int, int, int64_t,
            struct rp_result *);
#endif
