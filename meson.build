# SPDX-License-Identifier: GPL-2.0-or-later
# The models, hw/net/airoha/ in the QEMU tree (build.sh puts them there; virt-airoha-fe.patch adds
# the subdir). A new model file is named here, not in the patch.
system_ss.add(when: 'CONFIG_ARM_VIRT', if_true: files(
  'airoha-fe.c',
  'airoha-gpio.c',
  'airoha-gsw.c',
  'airoha-i2c.c',
  'airoha-ifc.c',
  'airoha-pcs.c',
  'airoha-pon.c',
  'airoha-ppe-hash.c',
  'airoha-ppe.c',
  'airoha-tunnel.c',
))
# The frame engine's blocks airoha-fe.c leaves out (AirohaFeExt, airoha-fe.h), when that file is here.
if fs.exists('q1000k-ext.c')
  system_ss.add(when: 'CONFIG_ARM_VIRT', if_true: files('q1000k-ext.c'))
endif
# A machine that boots the Q1000K's stock firmware, when its file is here. It
# builds per target: it wires the CPUs' timers and IRQ lines, whose names are target/arm's.
if fs.exists('q1000k-stock.c')
  specific_ss.add(when: 'CONFIG_ARM_VIRT', if_true: files('q1000k-stock.c'))
endif
