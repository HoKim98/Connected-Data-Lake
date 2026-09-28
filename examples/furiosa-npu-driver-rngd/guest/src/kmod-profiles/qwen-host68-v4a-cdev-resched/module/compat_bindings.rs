// SPDX-License-Identifier: GPL-2.0
//! Ubuntu 6.8 generated-binding extensions backed by compat68.c.
use core::ffi::{c_char, c_int, c_ulong, c_void};
pub(crate) use kernel::bindings::*;

#[repr(C)] pub(crate) struct dma_buf { _opaque: [u8; 0] }
#[repr(C)] pub(crate) struct dma_buf_attachment { _opaque: [u8; 0] }
pub(crate) const PCI_IRQ_MSIX: u32 = 4;

extern "C" {
    #[link_name = "rngd68_pci_device"] pub(crate) fn pci_device(dev: *mut pci_dev) -> *mut device;
    #[link_name = "rngd68_pci_vendor"] pub(crate) fn pci_vendor(dev: *mut pci_dev) -> u16;
    #[link_name = "rngd68_pci_device_id"] pub(crate) fn pci_device_id_value(dev: *mut pci_dev) -> u16;
    #[link_name = "rngd68_pci_class"] pub(crate) fn pci_class(dev: *mut pci_dev) -> u32;
    #[link_name = "rngd68_pci_subsystem_vendor"] pub(crate) fn pci_subsystem_vendor(dev: *mut pci_dev) -> u16;
    #[link_name = "rngd68_pci_subsystem_device"] pub(crate) fn pci_subsystem_device(dev: *mut pci_dev) -> u16;
    #[link_name = "rngd68_pci_name"] pub(crate) fn pci_name(dev: *mut pci_dev) -> *const c_char;
    #[link_name = "rngd68_dma_buf_size"] pub(crate) fn dma_buf_size(buf: *mut dma_buf) -> usize;
    #[link_name = "rngd68_inode_cdev"] pub(crate) fn inode_cdev(inode: *mut inode) -> *mut cdev;
    #[link_name = "rngd68_inode_rdev"] pub(crate) fn inode_rdev(inode: *mut inode) -> dev_t;
    #[link_name = "rngd68_copy_from_user"] pub(crate) fn copy_from_user(dst: *mut c_void, src: *const c_void, n: usize) -> usize;
    #[link_name = "rngd68_copy_to_user"] pub(crate) fn copy_to_user(dst: *mut c_void, src: *const c_void, n: usize) -> usize;
    #[link_name = "rngd68_readl"] pub(crate) fn readl(addr: *const c_void) -> u32;
    #[link_name = "rngd68_writel"] pub(crate) fn writel(value: u32, addr: *mut c_void);
    #[link_name = "rngd68_pci_enable_device_mem"] pub(crate) fn pci_enable_device_mem(dev: *mut pci_dev) -> c_int;
    #[link_name = "rngd68_pci_set_master"] pub(crate) fn pci_set_master(dev: *mut pci_dev);
    #[link_name = "rngd68_pci_clear_master"] pub(crate) fn pci_clear_master(dev: *mut pci_dev);
    #[link_name = "rngd68_pci_disable_device"] pub(crate) fn pci_disable_device(dev: *mut pci_dev);
    #[link_name = "rngd68_dma_set_mask_and_coherent"] pub(crate) fn dma_set_mask_and_coherent(dev: *mut device, mask: u64) -> c_int;
    #[link_name = "rngd68_pci_save_state"] pub(crate) fn pci_save_state(dev: *mut pci_dev) -> c_int;
    #[link_name = "rngd68_pci_select_bars"] pub(crate) fn pci_select_bars(dev: *mut pci_dev, flags: c_ulong) -> c_int;
    #[link_name = "rngd68_pci_request_selected_regions"] pub(crate) fn pci_request_selected_regions(dev: *mut pci_dev, bars: c_int, name: *const c_char) -> c_int;
    #[link_name = "rngd68_pci_release_selected_regions"] pub(crate) fn pci_release_selected_regions(dev: *mut pci_dev, bars: c_int);
    #[link_name = "rngd68_pci_resource_start"] pub(crate) fn pci_resource_start(dev: *mut pci_dev, bar: c_int) -> u64;
    #[link_name = "rngd68_pci_resource_len"] pub(crate) fn pci_resource_len(dev: *mut pci_dev, bar: c_int) -> u64;
    #[link_name = "rngd68_dev_set_drvdata"] pub(crate) fn dev_set_drvdata(dev: *mut device, value: *mut c_void);
    #[link_name = "rngd68_dev_get_drvdata"] pub(crate) fn dev_get_drvdata(dev: *const device) -> *mut c_void;
    #[link_name = "rngd68_pci_alloc_irq_vectors"] pub(crate) fn pci_alloc_irq_vectors(dev: *mut pci_dev, min: u32, max: u32, flags: u32) -> c_int;
    #[link_name = "rngd68_pci_irq_vector"] pub(crate) fn pci_irq_vector(dev: *mut pci_dev, vector: u32) -> c_int;
    #[link_name = "rngd68_pci_free_irq_vectors"] pub(crate) fn pci_free_irq_vectors(dev: *mut pci_dev);
    #[link_name = "rngd68_request_threaded_irq"] pub(crate) fn request_threaded_irq(irq: u32, handler: Option<unsafe extern "C" fn(c_int, *mut c_void) -> irqreturn_t>, thread_fn: Option<unsafe extern "C" fn(c_int, *mut c_void) -> irqreturn_t>, flags: c_ulong, name: *const c_char, cookie: *mut c_void) -> c_int;
    #[link_name = "rngd68_free_irq"] pub(crate) fn free_irq(irq: u32, cookie: *mut c_void);
    #[link_name = "rngd68_rcu_read_lock"] pub(crate) fn rcu_read_lock();
    #[link_name = "rngd68_rcu_read_unlock"] pub(crate) fn rcu_read_unlock();
    #[link_name = "rngd68_dma_buf_get"] pub(crate) fn dma_buf_get(fd: c_int) -> *mut dma_buf;
    #[link_name = "rngd68_dma_buf_attach"] pub(crate) fn dma_buf_attach(buf: *mut dma_buf, dev: *mut device) -> *mut dma_buf_attachment;
    #[link_name = "rngd68_dma_buf_map_attachment"] pub(crate) fn dma_buf_map_attachment(attach: *mut dma_buf_attachment, dir: dma_data_direction) -> *mut sg_table;
    #[link_name = "rngd68_dma_buf_unmap_attachment"] pub(crate) fn dma_buf_unmap_attachment(attach: *mut dma_buf_attachment, table: *mut sg_table, dir: dma_data_direction);
    #[link_name = "rngd68_dma_buf_detach"] pub(crate) fn dma_buf_detach(buf: *mut dma_buf, attach: *mut dma_buf_attachment);
    #[link_name = "rngd68_dma_buf_put"] pub(crate) fn dma_buf_put(buf: *mut dma_buf);
    #[link_name = "rngd68_mutex_init"] pub(crate) fn mutex_init_generic(value: *mut mutex);
    #[link_name = "rngd68_cdev_init"] pub(crate) fn cdev_init(cdev: *mut cdev, fops: *const file_operations);
    #[link_name = "rngd68_cdev_add"] pub(crate) fn cdev_add(cdev: *mut cdev, dev: dev_t, count: u32) -> c_int;
    #[link_name = "rngd68_cdev_del"] pub(crate) fn cdev_del(cdev: *mut cdev);
}
