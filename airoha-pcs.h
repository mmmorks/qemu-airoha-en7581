/*
 * A model of GDM4's PCS, the EN7581's Ethernet PCS (the box's eth_pcs,
 * airoha,an7581-pcs-eth), and the SCU block it reads, as OpenWrt's
 * drivers/net/pcs/airoha uses them. It is part of the frame-engine model
 * (rust/fe.rs), which creates it and carries its wire op. See rust/pcs.rs.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_NET_AIROHA_PCS_H
#define HW_NET_AIROHA_PCS_H

#include "exec/hwaddr.h"
#include "hw/net/airoha-gsw.h"

/* the box's addresses its windows mirror */
#define AIROHA_PCS_BOX_BASE     0x1fa00000
#define AIROHA_PCS_SIZE         0x80000
#define AIROHA_PCS_SCU_BOX_BASE 0x1fb00000
#define AIROHA_PCS_SCU_SIZE     0x1000

/* the model's device state (rust/pcs.rs) */
typedef struct AirohaPcsState AirohaPcs;

/*
 * Map the PCS at @base (the box's 0x1fa00000 there, AIROHA_PCS_SIZE) and the
 * SCU at @scu_base (the box's 0x1fb00000) into @sysmem, and describe both in
 * @fdt as an7581.dtsi has them: the SCU the clock and reset controller, the
 * PCS's resets its XSI MAC and PHY lines. Its lane follows lan2's RTL8261N
 * on the switch @gsw (airoha_gsw_xphy_usxgmii). The PCS node's phandle, for
 * GDM4's pcs-handle.
 */
uint32_t airoha_pcs_create(Object *owner, MemoryRegion *sysmem, hwaddr base,
                           hwaddr scu_base, void *fdt, AirohaGsw *gsw,
                           AirohaPcs **pcs);

/*
 * The word at the box's address @addr (in the PCS's or the SCU's window) as
 * the CPU reads it, into @msg[1], without counting it as one of the driver's
 * reads; into @msg[2] the times the driver read the in-band USXGMII word
 * (phylink's polls), into @msg[3] the times the XSI MAC or PHY reset line was
 * asserted. False for an address in neither window, or unaligned.
 */
bool airoha_pcs_wire(AirohaPcs *p, uint32_t addr, uint32_t *msg);

/* For airoha_pcs_create(): the lane of @p follows the RTL8261N on @gsw */
void airoha_pcs_attach(AirohaPcs *p, AirohaGsw *gsw);

#endif
