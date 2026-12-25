/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef QEMU_LOG_H
#define QEMU_LOG_H
#define LOG_UNIMP	1
void qemu_log_mask(int mask, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#endif
