/*
 * A model of the EN7581 frame engine as the Linux airoha_eth driver uses it,
 * for -M virt (airoha-fe=<netdev id>). See rust/fe.rs.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_NET_AIROHA_FE_H
#define HW_NET_AIROHA_FE_H

#include "exec/hwaddr.h"
#include "hw/net/airoha-gsw.h"
#include "hw/net/airoha-ifc.h"
#include "hw/net/airoha-ppe.h"

typedef struct MemoryRegion MemoryRegion;
typedef struct DeviceState DeviceState;

#define AIROHA_FE_NUM_IRQS 8
#define AIROHA_NPU_NUM_IRQS 15

/*
 * The requester ID in the MemTxAttrs of the model's DMA into guest memory (the
 * CPUs leave it 0), so a region that answers every access can tell the frame
 * engine's DMA from a CPU's and count it
 */
#define AIROHA_FE_DMA_RID 0xafe0

/*
 * Map the model at @base, its switch at @base + 0x8000 and its NPU at @base + 1
 * MiB, its SOE at @base + 5 MiB, wire the frame engine's eight interrupt lines
 * to the GIC SPIs @spi_base..@spi_base + 7, the NPU's fifteen to the next ones
 * and the switch's one after them, attach it to the netdev @netdev and describe
 * it in @fdt, with the NPU's firmware region at the top 4 MiB of the RAM ending
 * at @ram_end. Returns the phandle of GDM2, the PON port.
 */
uint32_t airoha_fe_create(MemoryRegion *sysmem, hwaddr base, DeviceState *gic,
                          int spi_base, void *fdt, uint32_t gic_phandle,
                          const char *netdev, hwaddr ram_end);

/* A frame's headers, as the tables ahead of the PPE read them. rust/ifc.rs and
 * rust/fe_frame.rs have this structure again, and rust/fe_c.rs AirohaFeExt: a
 * change to one is a change to all */
typedef struct AirohaFeParsed {
    uint16_t etype;         /* past up to two VLAN tags */
    int ntags;
    uint16_t vid[2];        /* outer first */
    bool pppoe;
    uint16_t pppoe_sid;
    uint16_t ppp_proto;     /* a PPPoE session frame's PPP protocol */
    int ipv;                /* 4, 6, or 0 for neither */
    uint8_t ip_proto;       /* IPv4's protocol, IPv6's first next header */
    uint8_t l4_proto;       /* past IPv6's extension headers */
    bool l4_ok;             /* the L4 header is this frame's (no fragment) */
    size_t l4;              /* with ports: the L4 header's offset */
    bool ports;             /* TCP or UDP, its ports read */
    uint16_t sport, dport;
    uint16_t tcp_flags;     /* NS to FIN */
    uint8_t ttl, dscp, tclass;
    uint32_t flow_label;
    uint32_t sip4, dip4;
    uint8_t sip6[16], dip6[16];
} AirohaFeParsed;
_Static_assert(sizeof(AirohaFeParsed) == 96, "AirohaFeParsed: its copies in rust/ too");

/* What the classifier ahead of the VIP table does with a frame */
enum {
    AIROHA_FE_EXT_NONE,         /* leaves it alone */
    AIROHA_FE_EXT_CPU,          /* sends it to the CPU, on the ring it names */
    AIROHA_FE_EXT_DROP,
    AIROHA_FE_EXT_UNMODELED,
    AIROHA_FE_EXT_MODEL,        /* an extension's: leaves it to rust/ifc.rs */
};

/*
 * A model of blocks rust/fe.rs leaves out, in a file of its own. Each member
 * may be NULL.
 */
typedef struct AirohaFeExt {
    /* a write of @val to FE register @off, of the registers at @fe (by word
     * offset): returns the value to store. The model acts on that value, so
     * leave the tunnel table's registers alone (airoha-tunnel.h). For the IFC's
     * command register, one with AIROHA_IFC_CMD_DONE set says that it carried
     * the command out; without, rust/ifc.rs does */
    uint32_t (*fe_write)(uint32_t *fe, hwaddr off, uint32_t val);
    /* the same for register @off of a QDMA whose registers are at @qdma */
    uint32_t (*qdma_write)(uint32_t *qdma, hwaddr off, uint32_t val);
    /* whether the QDMA whose registers are at @qdma holds the interrupt of TX IRQ
     * queue 0 back until its threshold is reached */
    bool (*tx_irq_waits)(const uint32_t *qdma);
    /* the IFC, while it is on, on a frame from source port @sport to QDMA @q:
     * one of the above, and for the CPU the ring *@ring of QDMA *@rq. It comes
     * before rust/ifc.rs, which sees the frames it returns
     * AIROHA_FE_EXT_MODEL for. airoha_fe_ifc(@fe) is the table, unless
     * fe_write carries the commands out into one of its own */
    int (*classify)(const uint32_t *fe, int sport, int q, const uint8_t *frame,
                    size_t len, const AirohaFeParsed *p, int *rq, int *ring);
    /* whether a GDM drops an arriving frame of @len octets (no FCS) as too
     * long, by its registers from its forward configuration on, at @gdm */
    bool (*gdm_long)(const uint32_t *gdm, size_t len);
    /* the switch, on a machine that sets gsw-hw-defaults, */
    const AirohaGswExt *gsw;
    /* and there the other offset in the frame engine's window that a write to
     * @off lands on too, 0 for none */
    hwaddr (*alias)(hwaddr off);
    /* the PPE's */
    const AirohaPpeExt *ppe;
} AirohaFeExt;
_Static_assert(sizeof(AirohaFeExt) == 64, "AirohaFeExt: its copies in rust/ too");

/* Use @ext, for every frame engine; called from a type_init() */
void airoha_fe_set_ext(const AirohaFeExt *ext);

/* The IFC's table, of the frame engine whose registers are at @fe */
AirohaIfc *airoha_fe_ifc(const uint32_t *fe);

#endif
