/*
 * The ingress classifier (IFC) of the EN7581 frame-engine model: its table of
 * rules, their counters, and what they do with a frame. See rust/ifc.rs, which
 * has these structures and functions again, in Rust, as rust/fe_c.rs has what it
 * uses of them: a change to one is a change to all.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_NET_AIROHA_IFC_H
#define HW_NET_AIROHA_IFC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The registers, by their offset in the frame engine's window */
#define AIROHA_IFC_CMD          0x0204  /* the command to the tables */
#define AIROHA_IFC_CMD_DONE     0x80000000u
#define AIROHA_IFC_DATA(n)      (0x0210 + (n) * 4)      /* four data words */
#define AIROHA_IFC_END          0x0280  /* past the last one here */
#define AIROHA_IFC_PAIR_ADDR(n) (0x2050 + (n) * 8)      /* the address pairs */
#define AIROHA_IFC_PAIR_MASK(n) (0x2054 + (n) * 8)

#define AIROHA_IFC_RULES        64
#define AIROHA_IFC_KEY_PARTS    9
#define AIROHA_IFC_ACT_PARTS    3
#define AIROHA_IFC_COUNTERS     32
#define AIROHA_IFC_PAIRS        3

/* A rule, as the commands wrote it */
typedef struct AirohaIfcRule {
    uint32_t key[AIROHA_IFC_KEY_PARTS];
    uint32_t mask[AIROHA_IFC_KEY_PARTS];        /* 1: the bit is compared */
    uint32_t act[AIROHA_IFC_ACT_PARTS][3];      /* by part and data word */
} AirohaIfcRule;

typedef struct AirohaIfcCounter {
    uint64_t octets;
    uint32_t frames;
} AirohaIfcCounter;

typedef struct AirohaIfc {
    AirohaIfcRule rule[AIROHA_IFC_RULES];
    AirohaIfcCounter counter[AIROHA_IFC_COUNTERS];
    /* the older rule format, which is not modelled: its entries in use, and
     * the indexes that hold an action of its own */
    uint32_t old_entries;
    uint64_t old_actions;
    /* the fourth data word is what a counter's read left there */
    bool data3_read;
} AirohaIfc;
_Static_assert(sizeof(AirohaIfc) == 7448, "AirohaIfc: its copies in rust/ too");

typedef struct AirohaFeParsed AirohaFeParsed;

/*
 * A write of @val to register @off, AIROHA_IFC_CMD to AIROHA_IFC_END, of the
 * frame engine whose registers are at @fe (by word offset): carry a command
 * out, and return the value to store.
 */
uint32_t airoha_ifc_write(AirohaIfc *ifc, uint32_t *fe, uint32_t off,
                          uint32_t val);

/* The frame engine whose registers are at @fe is reset */
void airoha_ifc_reset(AirohaIfc *ifc, uint32_t *fe);

/*
 * What the rules do with @frame (@len octets, its headers @p), which came for
 * QDMA @q: AIROHA_FE_EXT_NONE, _CPU (the ring *@ring of QDMA *@rq), _DROP or
 * _UNMODELED (airoha-fe.h). The caller has looked at the two enables.
 */
int airoha_ifc_classify(AirohaIfc *ifc, const uint32_t *fe, int q,
                        const uint8_t *frame, size_t len,
                        const AirohaFeParsed *p, int *rq, int *ring);

/* Log @what, @len octets, which the model does not have, with -d unimp
 * (rust/ifc.rs) */
void airoha_ifc_log_unimp(const char *what, int len);

#endif
