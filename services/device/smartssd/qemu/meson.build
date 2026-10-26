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
           '-include', 'block/block_int.h'],
  args: [
    '--allowlist-type', '^(NvmeCtrl|NvmeNamespace|NvmeCmd|NvmeRequest|NvmeSg|NvmeResetType|DeviceState|MemoryRegion|HostMemoryBackend|Error|GModule|AIOCBInfo)$',
    '--allowlist-function', '^(host_memory_backend_.*|memory_region_(size|get_ram_ptr|from_host|ref|unref)|migrate_(add|del)_blocker|error_setg_internal|g_module_(open|close|symbol|error)|g_malloc0|g_free|nvme_map_dptr|address_space_(map|unmap)|dma_buf_(read|write)|qemu_iovec_((to|from)_buf|init|add|destroy|reset)|qemu_log|qemu_aio_(get|unref)|qemu_bh_(new_full|schedule|schedule_idle|delete)|blk_(aio_(preadv|pwritev|pwrite_zeroes|flush|cancel_async)|ref|unref|inc_in_flight|dec_in_flight|getlength|drain)|object_(ref|unref))$',
    '--allowlist-function', '^thread_pool_submit_aio$',
    '--allowlist-function', '^(blk_bs|blk_is_writable|bdrv_get_format_name|bdrv_primary_child)$',
    '--opaque-type', '^BlockDriverState$',
    '--allowlist-type', '^BlockDriverState$',
    '--allowlist-function', '^(aio_poll|qemu_get_aio_context)$',
    '--allowlist-var', '^(qemu_loglevel|LOG_TRACE)$',
    '--no-layout-tests', '--no-doc-comments', '--no-derive-debug', '--no-derive-default',
  ])
sigbpf_bridge = static_library(
  'nvme_sigbpf',
  structured_sources(['sigbpf.rs', 'dispatch.rs', 'copy.rs', 'sanitize.rs', 'events.rs', 'errors.rs', 'execution.rs', sigbpf_bindings]),
  rust_abi: 'c',
  rust_args: ['-Cpanic=abort'],
  override_options: ['rust_std=2021'])
system_ss.add(when: 'CONFIG_NVME_PCI', if_true: [
  files('ctrl.c', 'dif.c', 'ns.c', 'subsys.c', 'nguid.c'),
  declare_dependency(link_with: sigbpf_bridge),
])
