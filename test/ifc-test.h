/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * What airoha-ifc.c uses of QEMU's headers, for the host test (ifc-test.sh includes it ahead of every
 * file and leaves those headers empty).
 */
#ifndef IFC_TEST_H
#define IFC_TEST_H

#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BIT(nr)			(1UL << (nr))
#define BIT_ULL(nr)		(1ULL << (nr))
#define ARRAY_SIZE(x)		(sizeof(x) / sizeof((x)[0]))
#define LOG_UNIMP		1
#define qemu_log_mask(mask, ...) test_log(__VA_ARGS__)
void test_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

typedef uint64_t hwaddr;
typedef struct IRQState *qemu_irq;

#endif
