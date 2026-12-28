/*
 * A model of the EN7581 PON PHY, its GPON and 10G MACs and the Q1000K's two
 * optics, for -M virt (airoha-pon=<netdev id>). See rust/pon.rs.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_NET_AIROHA_PON_H
#define HW_NET_AIROHA_PON_H

#include "exec/hwaddr.h"

typedef struct MemoryRegion MemoryRegion;
typedef struct DeviceState DeviceState;

#define AIROHA_PON_NUM_IRQS 2
/* the PHY line's SPI from @spi_base: @spi_base + 2 is the GPIO controller's */
#define AIROHA_PON_PHY_SPI 3

/*
 * Map the model at @base, wire its MAC and power-fail lines to the GIC SPIs
 * @spi_base and @spi_base + 1 and its PHY line to @spi_base +
 * AIROHA_PON_PHY_SPI, attach it to the netdev @netdev and describe
 * it in @fdt, its MAC node pointing at the frame engine's PON port
 * @pon_port_phandle, its PHY's and MAC's optics lines at the EN7581 GPIO
 * controller @gpio_phandle (airoha_gpio_create's, which comes first: the
 * model is the board on its lines). The 10G MAC's MIC engine reads and
 * writes DRAM, which starts at @dram_base. It also creates the optics' laser
 * driver, an EN7572 on the EN7581's I2C master (airoha-i2c.h), at
 * AIROHA_I2C_VIRT_BASE, the MAC's second PHY when its "laser-phy" property
 * is on.
 */
void airoha_pon_create(MemoryRegion *sysmem, hwaddr base, DeviceState *gic,
                       int spi_base, void *fdt, uint32_t gic_phandle,
                       uint32_t pon_port_phandle, uint32_t gpio_phandle,
                       const char *netdev, hwaddr dram_base);

/*
 * The frame engine's GDM2 sent (@tx) or received a frame of @bytes on GEM
 * port @port: the MAC whose port table holds the port counts it. Nothing when
 * the machine has no PON model. @bytes is the frame's plaintext.
 */
void airoha_pon_gem_count(unsigned int port, bool tx, size_t bytes);

/* why the MAC lost a downstream frame (airoha_pon_gem_rx) */
enum {
    AIROHA_PON_RX_LINE = 1,     /* no MAC receives in O5 */
    AIROHA_PON_RX_PORT = 2,     /* its Port-ID is not in the MAC's table */
    AIROHA_PON_RX_KEY = 3,      /* its key index names no valid key (10G) */
};

/*
 * A GEM frame's framing on the wire: what the line's own framing tells the MAC
 * about the frame, ahead of it. Octets 0-7 the big-endian AES-CTR counter of
 * its GEM header, in the standard's layout (GPON: G.984.3's 46-bit crypto
 * counter, the superframe in bits 45:16 and the frame's 4-octet word the
 * header starts in below; 10G: G.9807.1's SFC bits 49:0 in bits 63:14 and the
 * frame's or burst's 16-octet block the header starts in below), octet 8 the
 * key index (10G: 0 clear, 1 key 1, 2 key 2; GPON: 0, its port table decides),
 * the rest 0. The frame-engine wire's flag says a frame carries it
 * (rust/fe_wire.rs).
 */
#define AIROHA_PON_FRAMING_LEN  16

/*
 * A downstream frame of *@len octets at *@frame on GEM port @port, for GDM2:
 * 0 when the MAC passes it (and counts it), with *@oam whether the port is
 * the OMCC's, or an AIROHA_PON_RX_ reason. With @framed the frame starts
 * with its framing (at least AIROHA_PON_FRAMING_LEN octets), which the MAC
 * strips. A frame the MAC decrypts is decrypted into @buf, which has room for
 * *@len octets, without the framing; *@frame and *@len are then what GDM2 receives. In the
 * stand-in mode, or with no PON model on the machine, every frame passes
 * as the OLT sent it, its framing stripped, and *@oam is left as the OLT set
 * it.
 */
int airoha_pon_gem_rx(unsigned int port, const uint8_t **frame, size_t *len,
                      bool framed, uint8_t *buf, bool *oam);

/*
 * An upstream frame of *@len octets at @frame that GDM2 sends on GEM port
 * @port: true when the 10G MAC encrypted it, in place behind its framing,
 * *@len then the framed length (at most @room).
 */
bool airoha_pon_gem_tx(unsigned int port, uint8_t *frame, size_t *len,
                       size_t room);

/*
 * Upstream: whether the frames GDM2 sends wait in their T-CONT's queue for the
 * OLT's grants. Not in the stand-in mode, nor with no PON model on the
 * machine.
 */
bool airoha_pon_tx_gated(void);

/* one PON frame, the period of the OLT's bandwidth map */
#define AIROHA_PON_FRAME_NS 125000

/*
 * The octets the OLT's bandwidth map grants T-CONT @tcont in one PON frame:
 * 0 unless the MAC would answer a data grant to the T-CONT's Alloc-ID (in
 * O5; T-CONT 0 the default Alloc-ID, the ONU-ID; T-CONT n the Alloc-ID MAC
 * slot n holds valid) and the OLT's map grants (the model's op 0x1d).
 */
uint32_t airoha_pon_tcont_grant(unsigned int tcont);

/*
 * The DMAs the PON MAC model made that the guest's memory did not take since
 * the last call with @clear (the frame engine's op 0x28 and power-off); 0 with
 * no PON model on the machine.
 */
uint32_t airoha_pon_dma_faults(bool clear);

#endif
