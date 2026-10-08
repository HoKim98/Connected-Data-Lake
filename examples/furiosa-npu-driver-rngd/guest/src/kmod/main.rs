// SPDX-License-Identifier: GPL-2.0
//! The kernel half of an RNGD driver built on wasm-direct-core.
//!
//! This file is the crate root Ubuntu's `rustc 1.91.1` compiles against the
//! kernel module tree. It is data to the workspace build: no cargo target
//! names it, and the runner copies it with the modules it declares into the
//! work directory before kbuild reads them.
//!
//! The freestanding half of the driver arrives as one relocatable object the
//! module links, and every call into it crosses a C boundary. The crate root
//! owns the module registration and the page geometry; each declared module
//! owns one driver stream and the calls that stream makes.
//!
//! The crate root owns the whole module lifetime. Its init prints the page
//! geometry, lets each stream report, and registers the PCI driver record
//! last, so every stream stands before a function can bind to it. Its `Drop`
//! runs [`teardown`], which releases the same things in the reverse order.
//! No stream registers a module notifier, because the teardown a notifier
//! would perform is the teardown this file performs.
//!
//! The level this file reaches on its own is a module that loads, reports what
//! the freestanding half answers, and carries a PCI driver record the bus
//! shows at `/sys/bus/pci/drivers/furiosa_rngd`. Binding a function,
//! publishing an hwmon chip and creating the character devices are each a
//! stream's work.
use kernel::prelude::*;

/// Linux 7.0 exports DMA-BUF attachment calls in the `DMA_BUF` namespace.
/// Emit an allocatable `.modinfo` entry matching `MODULE_IMPORT_NS`.
core::arch::global_asm!(
    ".pushsection .modinfo,\"a\"\n.asciz \"import_ns=DMA_BUF\"\n.popsection"
);

mod admin;
mod capture;
mod identity;
mod manage;
mod native_boot;
mod node;
mod p2pmem;
mod pe;
mod peer;
mod peer_pdma;
mod record;
mod table;
mod transfer;

/// The management window the RNGD contract states, as a device address.
const WINDOW_BASE: usize = 0x00c0_2000_0000;

/// The management window the RNGD contract states, as a byte count.
const WINDOW_SIZE: usize = (48usize << 30) - (512usize << 20);

extern "C" {
    fn rngd_page_size() -> usize;
    fn rngd_window_pages(size: usize) -> usize;
    fn rngd_page_aligned(value: usize) -> i32;
    fn furiosa_pdma_async_init() -> i32;
    fn furiosa_pdma_async_stop();
}

module! {
    type: FuriosaRngd,
    name: "furiosa_rngd",
    authors: ["Connected Data Lake"],
    description: "RNGD driver built on wasm-direct-core",
    license: "GPL",
}

/// The module this file registers.
struct FuriosaRngd;

impl kernel::Module for FuriosaRngd {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        // SAFETY: the three symbols are defined by the relocatable object
        // kbuild links beside this file, they take and answer plain integers,
        // and they read no memory the caller owns.
        let page = unsafe { rngd_page_size() };
        // SAFETY: as above.
        let pages = unsafe { rngd_window_pages(WINDOW_SIZE) };
        // SAFETY: as above.
        let aligned = unsafe { rngd_page_aligned(WINDOW_BASE) };
        pr_info!("page_size={page}\n");
        pr_info!("window_pages={pages}\n");
        pr_info!("window_base_aligned={aligned}\n");
        identity::report();
        node::report();
        transfer::report();
        manage::report();
        let queue = unsafe { furiosa_pdma_async_init() };
        if queue != 0 { return Err(Error::from_errno(queue)); }
        // The PCI driver record leaves this file and returns to it. The PCI
        // core keeps a record that points into this module's own text, so the
        // registration belongs to the init and the matching unregistration to
        // [`teardown`], which `Drop` runs. It is taken after every stream has
        // reported, because a matching function binds inside this call.
        let registered = identity::furiosa_rngd_register();
        if registered != 0 {
            pr_err!("the PCI core refused the driver record: {registered}\n");
            teardown();
            return Err(Error::from_errno(registered));
        }
        Ok(FuriosaRngd)
    }
}

impl Drop for FuriosaRngd {
    fn drop(&mut self) {
        teardown();
        pr_info!("unloaded\n");
    }
}

/// Releases everything the init took, in the reverse order it took it.
///
/// `Drop for FuriosaRngd` runs this on the module's own exit path, which the
/// module loader calls before it frees this module's text, and the one init
/// failure that has something to release runs it too.
///
/// This is where the teardown lives because a module notifier cannot hold it.
/// The kernel delivers `MODULE_STATE_GOING` from
/// `blocking_notifier_call_chain`, which holds the module notifier chain's
/// rwsem for read across every callback it runs, and a callback that reaches
/// `unregister_module_notifier` reaches `blocking_notifier_chain_unregister`,
/// which takes that same rwsem for write. A task holding an rwsem for read
/// cannot take it for write, so such a callback blocks the unloading task on
/// itself. The exit path this function runs on holds no such lock.
///
/// Each call releases what its own stream took, and each answers a stream that
/// took nothing without touching the kernel: the PCI record leaves the bus,
/// the node stream withdraws every character device and destroys its two
/// classes and two character-device regions, and the management stream removes
/// every management device, destroys its class and drops the module reference
/// it held while nothing called it.
fn teardown() {
    identity::furiosa_rngd_unregister();
    // Synthetic management devices may remain when no PCI function bound.
    // Remove them before the node stream frees the cdev number region.
    manage::detach_all();
    node::stop();
    manage::stop();
    unsafe { furiosa_pdma_async_stop() };
    // Every function left and every completion joined: the per-function
    // tables free their pages.
    capture::release();
    native_boot::release_tables();
    pe::release();
    peer::release();
    p2pmem::release();
    admin::release();
}
