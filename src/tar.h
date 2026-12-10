/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RP_TAR_H
#define RP_TAR_H
/* Archive regular files as prefix/name; publish out_path only on success. */
int rp_tar_dir(const char *dir, const char *prefix, const char *out_path);
#endif
