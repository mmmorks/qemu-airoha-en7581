/*
 * A model of the EN7581 built-in switch as the Linux mt7530 driver (its
 * en7581 match, over MMIO) uses it. It is part of the frame-engine model
 * (rust/fe.rs), which maps its window, raises its interrupt and carries its
 * frames. See rust/gsw.rs.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_NET_AIROHA_GSW_H
#define HW_NET_AIROHA_GSW_H

#include "exec/hwaddr.h"
#include "hw/core/irq.h"

#define AIROHA_GSW_SIZE         0x8000
/* the switch's CPU port, on GDM1 */
#define AIROHA_GSW_CPU_PORT     6

/* why a frame arriving on a switch port does not reach the CPU port */
enum {
    AIROHA_GSW_RX_DOWN = 5,     /* the port's link, or its MAC, is down */
    AIROHA_GSW_RX_NOT_CPU = 6,  /* its port matrix leaves the CPU port out,
                                 * or the CPU port is down */
};

/* the model (rust/gsw.rs) */
typedef struct AirohaGsw AirohaGsw;

/* @irq: the line the switch raises, read each time it changes */
AirohaGsw *airoha_gsw_new(qemu_irq *irq);
uint32_t airoha_gsw_read(AirohaGsw *g, uint32_t off);
void airoha_gsw_write(AirohaGsw *g, uint32_t off, uint32_t val);
/* the switch's reset line was asserted */
void airoha_gsw_reset(AirohaGsw *g);
#define AIROHA_GSW_NUM_PORTS 7

/* What a machine's own model adds to the switch's registers, at @regs by word
 * offset. Both members are needed, and change nothing but what they are given.
 * rust/gsw.rs has this structure too: a change to one is a change to both. */
typedef struct AirohaGswExt {
    /* once they have been reset to 0 */
    void (*reset)(uint32_t *regs);
    /* a read of @off: true when *@val answers it. @speed: each port's PHY's
     * speed in Mbit/s, 0 without a link */
    bool (*read)(const uint32_t *regs, uint32_t off, const int *speed,
                 uint32_t *val);
} AirohaGswExt;
_Static_assert(sizeof(AirohaGswExt) == 16, "AirohaGswExt: its copies in rust/ too");

/* Use @ext on this switch, and reset it */
void airoha_gsw_set_ext(AirohaGsw *g, const AirohaGswExt *ext);

/*
 * Put lan2's RTL8261N on the switch's MDIO bus at address 8, its reset GPIO 27
 * of the GPIO model (rust/gpio.rs), low asserted. Without it nothing answers
 * at MDIO 8, as before.
 */
void airoha_gsw_set_rtl8261n(AirohaGsw *g);

/*
 * A frame of @len bytes from the CPU port: the ports it leaves on, given the
 * special tag the frame engine took from its TX message: those the tag names
 * whose link and MAC are up; none while the CPU port expects no tag or is
 * down. The port MIB counts it on the CPU port and on each of them.
 */
uint8_t airoha_gsw_tx(AirohaGsw *g, uint32_t sp_tag, const uint8_t *frame,
                      size_t len);

/*
 * A frame of @len bytes arriving on @port: 0 when the switch hands it to the
 * CPU port, with *@tagged set when it adds its special tag; an AIROHA_GSW_RX_
 * reason otherwise. The port MIB counts it on @port when its link and MAC are
 * up, and on the CPU port when it reaches it.
 */
int airoha_gsw_rx(AirohaGsw *g, int port, const uint8_t *frame, size_t len,
                  bool *tagged);

/*
 * Plug a link partner advertising up to @speed Mbit/s (10, 100 or 1000; 0
 * unplugs it) into the PHY of @port. False when the port has no PHY. Fills
 * @state with the partner's speed, the PHY's BMSR and the port's PMCR and PCR.
 * @port 8 is the RTL8261N at MDIO 8 (any speed, up to 10000): @state then
 * holds the partner's speed, its AN and PMA status words (7.1, 1.1) as the
 * bus answers them and the times the driver read its SerDes link word (its
 * SerDes poll, which runs once phylib has seen the link up).
 */
bool airoha_gsw_link(AirohaGsw *g, int port, uint32_t speed, uint32_t *state);

/*
 * lan2's RTL8261N as its USXGMII side shows it to GDM4's PCS (rust/pcs.rs):
 * false while that side is down (no RTL8261N, its reset GPIO low, or its patch
 * not loaded since); else true, with *@speed the line's rate in Mbit/s while
 * the line has a link (the fastest both ends advertise), 0 while it has none.
 */
bool airoha_gsw_xphy_usxgmii(AirohaGsw *g, uint32_t *speed);

/*
 * Read MMD register @reg of device @devad of the GbE PHY at MDIO @addr (9-12)
 * as the PHY answers it, into @val, and into @cycles the calibration cycles
 * the PHYs' calibration block completed since their last reset. False when
 * there is no such PHY or register. @addr 8, the RTL8261N: @val as a clause 45
 * read on the bus answers it (all ones in reset), @cycles the times its reset
 * was asserted since the machine started.
 */
bool airoha_gsw_phy_mmd(AirohaGsw *g, int addr, int devad, uint32_t reg,
                        uint32_t *val, uint32_t *cycles);

/*
 * Describe it in @fdt at @base: its interrupt the GIC SPI @spi, its reset line
 * @rst_line of the reset controller @rst_phandle, its CPU port on the GDM
 * node @gdm1_phandle.
 */
void airoha_gsw_fdt(void *fdt, hwaddr base, int spi, uint32_t gic_phandle,
                    uint32_t rst_phandle, int rst_line, uint32_t gdm1_phandle);

#endif
