# SPDX-License-Identifier: GPL-2.0-or-later
add_languages('rust', required: true, native: false)
sigbpf_bindings = rust.bindgen(
  input: 'nvme.h',
  output: 'sigbpf-bindings.rs',
  include_directories: include_directories('../..', '../../include', '../../linux-headers'),
  dependencies: [glib, declare_dependency(sources: genh)],
  c_args: ['-include', 'qemu/osdep.h', '-include', 'gmodule.h',
           '-include', 'migration/blocker.h', '-include', 'system/hostmem.h',
           '-include', 'qemu/log.h', '-include', 'system/block-backend.h',
           '-include', 'qemu/main-loop.h', '-include', 'block/thread-pool.h',
           '-include', 'block/block_int.h', '-include', 'qemu/timer.h',
           '-include', 'system/runstate.h', '-include', 'qemu/notify.h',
           '-include', 'qobject/qdict.h', '-include', 'hw/core/qdev-properties.h'],
  args: [
    '--allowlist-type', '^(NvmeCtrl|NvmeNamespace|NvmeCmd|NvmeRequest|NvmeSg|NvmeResetType|DeviceState|MemoryRegion|HostMemoryBackend|Error|GModule|AIOCBInfo)$',
    '--allowlist-function', '^(host_memory_backend_.*|memory_region_(size|get_ram_ptr|from_host|ref|unref)|migrate_(add|del)_blocker|error_setg_internal|g_module_(open|close|symbol|error)|g_malloc0|g_free|nvme_map_dptr|address_space_(map|unmap)|dma_buf_(read|write)|qemu_iovec_((to|from)_buf|init|add|destroy|reset)|qemu_log|qemu_aio_(get|unref)|qemu_bh_(new_full|schedule|schedule_idle|delete)|blk_(aio_(preadv|pwritev|pwrite_zeroes|flush|cancel_async)|ref|unref|inc_in_flight|dec_in_flight|getlength|drain)|object_(ref|unref))$',
    '--allowlist-function', '^thread_pool_submit_aio$',
    '--allowlist-function', '^(blk_bs|blk_is_writable|bdrv_get_format_name|bdrv_primary_child)$',
    '--opaque-type', '^BlockDriverState$',
    '--allowlist-type', '^BlockDriverState$',
    '--allowlist-function', '^(aio_poll|qemu_get_aio_context)$',
    '--allowlist-function', '^qemu_clock_get_ns$',
    '--allowlist-function', '^(timer_init_full|timer_mod_ns|timer_del)$',
    '--allowlist-function', '^error_free$',
    '--allowlist-function', '^(qdev_(new|realize|unrealize|prop_set_drive_err)|object_unparent|blk_new_open|qdict_(new|put_str))$',
    '--allowlist-function', '^(qemu_register_shutdown_notifier|notifier_remove)$',
    '--allowlist-var', '^(qemu_loglevel|LOG_TRACE)$',
    '--no-layout-tests', '--no-doc-comments', '--no-derive-debug', '--no-derive-default',
  ])
sigbpf_crypto_layout = configure_file(input: '../../block/crypto.c',
  output: 'sigbpf-crypto-layout.h', copy: true)
sigbpf_crypto_bindings = rust.bindgen(
  input: sigbpf_crypto_layout,
  output: 'sigbpf-crypto-bindings.rs',
  include_directories: include_directories('../..', '../../include', '../../linux-headers', '../../block'),
  dependencies: [glib, declare_dependency(sources: genh)],
  c_args: ['-include', 'qemu/osdep.h', '-include', 'crypto/blockpriv.h', '-include', 'qemu/main-loop.h'],
  args: [
    '--allowlist-type', '^(BlockCrypto|QCryptoBlock|QCryptoBlockCreateOptions|QCryptoBlockOpenOptions)$',
    '--allowlist-function', '^(qcrypto_block_(create|free|get_info|get_payload_offset)|qapi_free_QCryptoBlockInfo|qdict_get_try_str|bdrv_(co_pwritev|co_flush|drain_poll|do_drained_begin_quiesce|drained_end|child_refresh_perms|graph_co_rdlock|graph_co_rdunlock|graph_rdlock_main_loop|graph_rdunlock_main_loop|op_block_all|op_unblock_all|skip_filters|next_all_states|pwrite_sync|is_read_only)|qemu_coroutine_(create|enter)|qemu_in_(main_thread|coroutine)|geteuid|error_free)$',
    '--allowlist-var', '^O_NOFOLLOW$',
    '--wrap-unsafe-ops', '--no-layout-tests', '--no-doc-comments', '--no-derive-debug', '--no-derive-default',
  ])
sigbpf_bridge = static_library(
  'nvme_sigbpf',
  structured_sources(['sigbpf.rs', 'consts.rs', 'dispatch.rs', 'copy.rs', 'diagnostic.rs', 'telemetry.rs', 'persistent.rs', 'namespace.rs', 'firmware.rs', 'interrupts.rs', 'arbitration.rs', 'power.rs', 'crypto.rs', 'sanitize.rs', 'events.rs', 'errors.rs', 'execution.rs', sigbpf_bindings, sigbpf_crypto_bindings]),
  rust_abi: 'c',
  rust_args: ['-Cpanic=abort'],
  override_options: ['rust_std=2021'])
system_ss.add(when: 'CONFIG_NVME_PCI', if_true: [
  files('ctrl.c', 'dif.c', 'ns.c', 'subsys.c', 'nguid.c'),
  declare_dependency(link_with: sigbpf_bridge, link_args: ['-Wl,--wrap=qcrypto_block_open']),
])
