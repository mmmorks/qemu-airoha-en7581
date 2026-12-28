# SPDX-License-Identifier: GPL-2.0-or-later
# not cargo_ws.package(), as QEMU's own devices have it: that wants a Cargo.toml and a workspace entry
_airoha_gpio_rs = static_library('airoha_gpio', files('gpio.rs'),
  rust_abi: 'rust',
  override_options: ['rust_std=2021'],
  # the crates alone: util_rs and the rest bring libqemuutil.a, whose stubs
  # then come before the real functions and clash with them
  link_with: [_bql_rs, _common_rs, _hwcore_rs, _migration_rs, _qom_rs, _system_rs, _util_rs],
  dependencies: [qemu_macros])
rust_devices_ss.add(when: 'CONFIG_ARM_VIRT', if_true: [declare_dependency(
  link_whole: [_airoha_gpio_rs],
  variables: {'crate': 'airoha_gpio'},
)])

_airoha_i2c_rs = static_library('airoha_i2c', files('i2c/lib.rs'),
  rust_abi: 'rust',
  override_options: ['rust_std=2021'],
  link_with: [_bql_rs, _common_rs, _hwcore_rs, _migration_rs, _qom_rs, _system_rs, _util_rs],
  dependencies: [qemu_macros])
rust_devices_ss.add(when: 'CONFIG_ARM_VIRT', if_true: [declare_dependency(
  link_whole: [_airoha_i2c_rs],
  variables: {'crate': 'airoha_i2c'},
)])

_airoha_gsw_rs = static_library('airoha_gsw', files('gsw/lib.rs'),
  rust_abi: 'rust',
  override_options: ['rust_std=2021'],
  link_with: [_bql_rs, _util_rs])
rust_devices_ss.add(when: 'CONFIG_ARM_VIRT', if_true: [declare_dependency(
  link_whole: [_airoha_gsw_rs],
  variables: {'crate': 'airoha_gsw'},
)])

_airoha_pcs_rs = static_library('airoha_pcs', files('pcs/lib.rs'),
  rust_abi: 'rust',
  override_options: ['rust_std=2021'],
  link_with: [_bql_rs, _common_rs, _hwcore_rs, _migration_rs, _qom_rs, _system_rs, _util_rs],
  dependencies: [qemu_macros])
rust_devices_ss.add(when: 'CONFIG_ARM_VIRT', if_true: [declare_dependency(
  link_whole: [_airoha_pcs_rs],
  variables: {'crate': 'airoha_pcs'},
)])

# no crates: all it calls is C, so it also links into test/tunnel-test.sh
_airoha_ppe_rs = static_library('airoha_ppe', files('ppe/lib.rs'),
  rust_abi: 'rust',
  override_options: ['rust_std=2021'])
rust_devices_ss.add(when: 'CONFIG_ARM_VIRT', if_true: [declare_dependency(
  link_whole: [_airoha_ppe_rs],
  variables: {'crate': 'airoha_ppe'},
)])

# the same, for test/ifc-test.sh
_airoha_ifc_rs = static_library('airoha_ifc', files('ifc.rs'),
  rust_abi: 'rust',
  override_options: ['rust_std=2021'])
rust_devices_ss.add(when: 'CONFIG_ARM_VIRT', if_true: [declare_dependency(
  link_whole: [_airoha_ifc_rs],
  variables: {'crate': 'airoha_ifc'},
)])

# what airoha-fe and airoha-pon share: network backends, guest memory, bottom halves. A crate that uses it
# adds _airoha_qemu_io_rs to its link_with
_airoha_qemu_io_inc_rs = rust.bindgen(
  input: 'qemu_io.h',
  output: 'qemu_io.inc.rs',
  dependencies: common_ss.all_dependencies(),
  include_directories: bindings_incdir,
  bindgen_version: ['>=0.60.0'],
  c_args: bindgen_c_args,
  args: bindgen_args_common + [
    '--allowlist-function', 'qemu_(new_nic|get_queue|get_nic_opaque|send_packet|flush_queued_packets|format_nic_info_str|macaddr_default_if_unset)',
    '--allowlist-type', 'NetClientInfo|NetClientState|NICConf|NICState',
    '--allowlist-var', 'NET_CLIENT_DRIVER_NIC',
    '--blocklist-type', 'Error|Object|ObjectClass'])
_airoha_qemu_io_rs = static_library('airoha_qemu_io',
  structured_sources(['qemu_io.rs', _airoha_qemu_io_inc_rs]),
  rust_abi: 'rust',
  override_options: ['rust_std=2021'],
  link_with: [_bql_rs, _common_rs, _hwcore_rs, _migration_rs, _qom_rs, _system_rs, _util_rs],
  dependencies: [qemu_macros])

_airoha_pon_rs = static_library('airoha_pon', files('pon/lib.rs'),
  rust_abi: 'rust',
  override_options: ['rust_std=2021'],
  link_with: [_airoha_qemu_io_rs, _bql_rs, _common_rs, _hwcore_rs, _migration_rs, _qom_rs, _system_rs, _util_rs],
  dependencies: [qemu_macros])
rust_devices_ss.add(when: 'CONFIG_ARM_VIRT', if_true: [declare_dependency(
  link_whole: [_airoha_pon_rs],
  variables: {'crate': 'airoha_pon'},
)])

_airoha_fe_rs = static_library('airoha_fe', files('fe/lib.rs'),
  rust_abi: 'rust',
  override_options: ['rust_std=2021'],
  link_with: [_airoha_qemu_io_rs, _bql_rs, _common_rs, _hwcore_rs, _migration_rs, _qom_rs, _system_rs, _util_rs],
  dependencies: [qemu_macros])
rust_devices_ss.add(when: 'CONFIG_ARM_VIRT', if_true: [declare_dependency(
  link_whole: [_airoha_fe_rs],
  variables: {'crate': 'airoha_fe'},
)])
