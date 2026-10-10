//! A `fio` I/O engine that drives the wasm-direct runtime.
//!
//! # Building
//!
//! This crate binds `fio`'s engine ABI through `fio-sys`, whose build script
//! generates the bindings from `fio`'s own headers. `FIO_SRC` names the `fio`
//! source tree, which this repository carries at `3rd/fio`, and
//! `LIBCLANG_PATH` names a `libclang` that reads an implicit function
//! declaration as a warning:
//!
//! ```sh
//! FIO_SRC=$PWD/3rd/fio LIBCLANG_PATH=/usr/lib/llvm-18/lib \
//!     cargo check -p wasm-direct-fio
//! ```
//!
//! `fio`'s `arch/arch.h` reaches `atomic_load_explicit` and the memory orders
//! beside it through `os/os.h`, which every `fio` translation unit includes
//! first and this header set skips. The `libclang` of LLVM 18 parses the
//! headers as they stand, and the newer ones stop at that declaration.

#![feature(const_convert)]
#![feature(const_default)]
#![feature(const_trait_impl)]

mod consts;

use std::{
    ffi::CStr, mem, pin::Pin, ptr, task::Poll, thread::yield_now, time::Instant,
};

use fio_ioengine::{
    IoEngine, IoEngineExt, IoEngineInstance, IoEngineOptions, fio_ddir,
    fio_file, fio_ioengine_flags, fio_opt_type, fio_option, fio_q_status, io_u,
    ioengine_ops, opt_category, opt_category_group, thread_data, timespec,
};
use wasm_direct_core::{
    RuntimeBuilder,
    buf::{BufMut, DMABuf},
    default::TryDefault,
    error::{Error, bail, error},
    mmap::Mmap,
    page::PAGE_SIZE,
    primitive::{ShortPrimitive, SignedPrimitive, U64Primitive},
    result::Result,
    ring,
    runtime::LocalRuntime,
    sys::{
        bus::pci::{PciBusAddr, PciDevice},
        device::nvme::{
            self,
            controller::{NvmeControllerIdentity, NvmeNamespaceIdentity},
        },
    },
};

use crate::consts::{MAX_IODEPTH, NSID_DISPLACEMENT};

/// The options this engine reads from a `fio` job.
///
/// `fio` reads an option at offset 0 as an absent one, so a padding pointer
/// leads the block and every option stands past it.
#[derive(Clone, Debug)]
#[repr(C)]
pub(crate) struct WasmDirectOptions {
    /// Keeps `off1` of every option above 0.
    __pad: *const (),
    /// The NVMe namespace the engine drives.
    pub(crate) nsid: u32,
}

impl IoEngineOptions for WasmDirectOptions {
    const OPTIONS: &'static [fio_option] = {
        &[
            fio_option {
                name: c"nsid".as_ptr(),
                lname: c"nsid".as_ptr(),
                type_: fio_opt_type::FIO_OPT_STR,
                off1: NSID_DISPLACEMENT,
                help: c"NVMe Namespace ID".as_ptr(),
                def: c"1".as_ptr(),
                category: u64::from(opt_category::FIO_OPT_C_ENGINE),
                group: opt_category_group::FIO_OPT_G_INVALID,
                ..Default::default()
            },
            fio_option {
                name: ptr::null(), // EOS
                ..Default::default()
            },
        ]
    };
}

/// The engine one `fio` job opens: the NVMe device and its identities.
#[derive(Debug)]
struct WasmDirect {
    /// The runtime configuration every job thread builds its runtime from.
    builder: RuntimeBuilder,
    /// The NVMe device the job drives.
    device: nvme::NvmeDevice<PciDevice>,
    /// The identity of the NVMe controller.
    controller: NvmeControllerIdentity,
    /// The identity of the namespace the job drives.
    ns: NvmeNamespaceIdentity,
    // Virtual cache line 1
    /// The NVMe namespace the job drives.
    nsid: u32,
}

impl IoEngine for WasmDirect {
    type Error = Error;
    type Instance = WasmDirectInstance;
    type Options = WasmDirectOptions;

    const FLAGS: fio_ioengine_flags::Type = fio_ioengine_flags::FIO_RAWIO
        | fio_ioengine_flags::FIO_DISKLESSIO
        | fio_ioengine_flags::FIO_NOEXTEND
        | fio_ioengine_flags::FIO_NODISKUTIL
        | fio_ioengine_flags::FIO_MEMALIGN;
    const NAME: &'static CStr = c"wasm-direct";

    fn new(td: &mut thread_data) -> Result<Self> {
        // SAFETY: `fio` hands over the option block `OPTIONS` registers.
        let &WasmDirectOptions { __pad: _, nsid } =
            unsafe { Self::options(td) };

        let o = &mut td.o;

        // SAFETY: `fio` hands over a NUL-terminated filename, and a PCI
        // address spells it in ASCII.
        let filename = unsafe {
            str::from_utf8_unchecked(CStr::from_ptr(o.filename).to_bytes())
        };

        // Clamp the options
        let nsid = nsid.max(1);
        if o.iodepth > u32::from(MAX_IODEPTH) {
            bail!(InvalidInput, "too large iodepth (must be <= {MAX_IODEPTH})")
        }
        if o.use_thread != 1 {
            bail!(
                InvalidInput,
                "must set thread=1 when using wasm-direct plugin"
            )
        }

        // Parse options
        let pci_addr: PciBusAddr = filename.parse()?;

        // Apply options
        let mut builder = RuntimeBuilder::try_default()?;
        builder.edma.io_uring.capacity = o.iodepth.next_power_of_two();

        // Build a thread-local runtime
        let rt = builder.clone().build_local()?;

        // Initialize an NVMe device
        let device = rt.block_on(PciDevice::open(pci_addr))?;
        let device = rt.block_on(nvme::NvmeDevice::init(device))?;

        // Identify
        let controller = rt.block_on(device.identify())?;

        // Fetch the namespace
        let ns = rt.block_on(device.namespace(nsid)).ok_or_else(|| {
            error!(NotFound, "the NVMe namespace {nsid} is absent")
        })?;
        let block_size = ns.block_size();
        let total_blocks = ns.namespace_size();
        o.size = block_size.saturating_mul(total_blocks);

        Ok(Self {
            builder,
            device,
            controller,
            ns,
            // Virtual cache line 1
            nsid,
        })
    }

    fn init(&self, td: &mut thread_data) -> Result<Self::Instance> {
        let o = &mut td.o;

        let &Self {
            ref builder,
            ref device,
            ref controller,
            ns,
            nsid,
        } = self;

        // Build a thread-local runtime
        let rt = builder.clone().build_local()?;

        // Limit the maximum number of LBAs per operation (MDTS) by 25%
        let batch_size_lba = controller
            .maximum_data_transfer_size()
            .saturating_sub(2)
            .max(1);

        let Ok(batch_size_poll) =
            u16::try_from((o.iodepth.next_power_of_two() >> 2).max(1))
        else {
            bail!(
                InvalidInput,
                "an iodepth of {} names more completions per operation than \
                 a queue index carries",
                o.iodepth
            )
        };

        let Ok(queue_size) = u16::try_from(o.iodepth) else {
            bail!(
                InvalidInput,
                "an iodepth of {} names a deeper queue than an index carries",
                o.iodepth
            )
        };
        let queue_capacity = (queue_size + 1).next_power_of_two().max(512);
        let mut queue = rt.block_on(device.create_queue(queue_capacity))?;
        rt.block_on(queue.alloc_namespace(nsid))?;

        Ok(WasmDirectInstance {
            iobuf: mem::MaybeUninit::uninit(),
            ns,
            queue,
            rt,
            sq: SubmissionQueue::with_capacity(queue_capacity),
            cq: CompletionQueue::with_capacity(queue_capacity),
            // Virtual cache line 1
            nsid,
            sq_len: 0,
            q_len: queue_size,
            batch_size_lba,
            batch_size_poll,
        })
    }
}

/// One submitted `io_u` and the commands it still waits for.
#[derive(Copy, Clone, Debug, Default)]
#[repr(align(16))]
struct SubmissionEntry {
    /// The unit `fio` submitted.
    io_u: *mut io_u,
    /// The commands of the unit still running.
    count: u16,
}

/// The ring of submitted units, indexed by command identifier.
#[derive(Debug, Default)]
struct SubmissionQueue {
    /// The submitted units.
    array: Box<[SubmissionEntry]>,
    /// The capacity minus one, masking a tail into an index.
    mask: u16,
    /// The next command identifier.
    tail: u16,
}

impl SubmissionQueue {
    /// Creates a ring of `capacity` units, a power of two.
    #[inline]
    fn with_capacity(capacity: u16) -> Self {
        debug_assert!(capacity.is_power_of_two());
        Self {
            array: vec![Default::default(); capacity.to_usize()].into(),
            mask: capacity - 1,
            tail: 0,
        }
    }

    /// Counts one completion against its unit, answering the unit once its
    /// last command completes.
    #[inline]
    fn complete(
        &mut self,
        cqe: &ring::CompletionQueueEntry<u16, Pin<&mut nvme::cqueue::Entry>>,
    ) -> Option<*mut io_u> {
        // Decrease the counter
        let cid = cqe.value.cid().to_usize();
        let entry = &mut self.array[cid];
        debug_assert!(entry.count > 0);
        entry.count -= 1;

        // Handle error(s)
        if let Err(error) = cqe.value.handle_error() {
            // SAFETY: The `io_u` must be initialized.
            unsafe {
                (*entry.io_u).error = i32::from(error).to_unsigned();
            }
        }

        // Consume
        if entry.count == 0 {
            Some(entry.io_u)
        } else {
            None
        }
    }

    /// Registers `io_u` with `count` commands, answering its command
    /// identifier.
    #[inline]
    fn push_back(&mut self, io_u: *mut io_u, count: u16) -> u16 {
        // Peek
        let tail = self.tail & self.mask;
        self.tail += 1;

        // Push
        self.array[tail.to_usize()] = SubmissionEntry { io_u, count };

        // Complete
        tail
    }
}

/// The completed units of one `get_events` call, indexed by event.
#[derive(Debug, Default)]
struct CompletionQueue {
    /// The completed units.
    array: Box<[*mut io_u]>,
}

impl CompletionQueue {
    /// Creates a table of `capacity` events, a power of two.
    #[inline]
    fn with_capacity(capacity: u16) -> Self {
        debug_assert!(capacity.is_power_of_two());
        Self {
            array: vec![ptr::null_mut(); capacity.to_usize()].into(),
        }
    }

    /// Answers the unit of `event`.
    #[inline]
    fn get(&self, event: i32) -> *mut io_u {
        self.array[event.to_usize()]
    }

    /// Stores the unit of `event`.
    #[inline]
    fn insert(&mut self, event: i32, io_u: *mut io_u) {
        self.array[event.to_usize()] = io_u
    }
}

/// The engine state of one `fio` job thread.
#[derive(Debug)]
#[repr(align(64))]
struct WasmDirectInstance {
    /// The DMA I/O buffer `iomem_alloc` attaches.
    iobuf: mem::MaybeUninit<DMABuf<'static, u8, Mmap>>,
    /// The identity of the namespace the thread drives.
    ns: NvmeNamespaceIdentity,
    /// The queue pair of the thread.
    queue: nvme::NvmeQueue<PciDevice>,
    /// The thread-local runtime.
    rt: LocalRuntime,
    /// The submitted units.
    sq: SubmissionQueue,
    /// The completed units.
    cq: CompletionQueue,
    // Virtual cache line 1
    /// The NVMe namespace the thread drives.
    nsid: u32,
    /// The commands running on the queue.
    sq_len: u16,
    /// The commands the queue holds at once.
    q_len: u16,
    /// The base-2 logarithm of the blocks one command carries.
    batch_size_lba: u8,
    /// The completions one `get_events` call consumes before it answers.
    batch_size_poll: u16,
}

impl Drop for WasmDirectInstance {
    #[inline]
    fn drop(&mut self) {
        self.rt.block_on(self.queue.delete())
    }
}

impl IoEngineInstance for WasmDirectInstance {
    type Error = Error;

    fn queue(
        &mut self,
        _td: &mut thread_data,
        io_u: &mut io_u,
    ) -> fio_q_status::Type {
        // Load the DMA I/O buffer
        // SAFETY: The I/O buffer must be initialized.
        let iobuf = unsafe { self.iobuf.assume_init_mut() };

        // Get LBA index
        let block_size = self.ns.block_size();
        let mut lba = io_u.offset / block_size;

        let Ok(mut nlb_remaining) =
            u16::try_from(io_u.xfer_buflen / block_size)
        else {
            io_u.error = i32::from(error!(InvalidInput)).to_unsigned();
            return fio_q_status::FIO_Q_COMPLETED;
        };
        let nlb_unit: u16 = 1 << self.batch_size_lba;
        let nlb_unit_bytes = (u64::from(nlb_unit) * block_size).to_usize();

        // Calculate the number of operations
        let count = (nlb_remaining >> self.batch_size_lba).max(1);

        // Answer busy while the sq is full
        if self.sq_len.saturating_add(count) > self.q_len {
            return fio_q_status::FIO_Q_BUSY;
        }

        // Get DMA address
        let offset = io_u.buf.expose_provenance();
        // SAFETY: `fio` carves every `io_u` buffer out of `iobuf`, which
        // `iomem_alloc` attaches to the controller.
        let mut addr = unsafe { iobuf.phy_addr().byte_add(offset) };

        // Register
        let cid = self.sq.push_back(io_u, count);

        // Get current namespace
        let nsid = self.nsid;

        // Define handlers
        let mut enqueue_io = |opcode| loop {
            // Take
            let nlb = nlb_remaining.min(nlb_unit);
            nlb_remaining -= nlb;
            let is_last = nlb_remaining == 0;

            // Submit an entry
            // SAFETY: `sq_len` stays under `q_len`, so the queue holds room
            // for every entry, and `addr` lies inside the attached buffer.
            unsafe {
                self.queue
                    .request_io_unchecked(opcode, cid, nsid, lba, nlb, addr);
            }

            // Next
            if is_last {
                break;
            }
            lba += u64::from(nlb_unit);
            // SAFETY: `nlb_remaining` blocks follow, so the next unit lies
            // inside the `io_u` buffer.
            addr = unsafe { addr.byte_add(nlb_unit_bytes) };
        };

        // Enqueue
        match io_u.ddir {
            fio_ddir::DDIR_READ => {
                let opcode = nvme::squeue::NvmeCommandOpcode::Read;
                enqueue_io(opcode)
            }
            fio_ddir::DDIR_WRITE => {
                let opcode = nvme::squeue::NvmeCommandOpcode::Write;
                enqueue_io(opcode)
            }
            _ => {
                io_u.error = i32::from(error!(Unsupported)).to_unsigned();
                return fio_q_status::FIO_Q_COMPLETED;
            }
        }

        // Commit
        self.queue.submit();
        self.sq_len += count;

        // Continue
        fio_q_status::FIO_Q_QUEUED
    }

    /// Answers how many submitted units have completed.
    ///
    /// The timeout is read to whole seconds, which is the resolution the
    /// `SPDK` engine reads it to, so a job's timeout keeps one meaning on
    /// both engines.
    fn get_events(
        &mut self,
        _td: &mut thread_data,
        min: u32,
        max: u32,
        t: Option<&timespec>,
    ) -> Result<i32> {
        let mut instant = mem::MaybeUninit::uninit();
        let timeout_sec = match t {
            Some(t) => {
                instant.write(Instant::now());
                t.tv_sec.to_u64().max(1)
            }
            None => 0,
        };

        // Start polling
        let mut consumed = 0;
        let mut events: i32 = 0;
        'batch: while self.sq_len > 0 {
            // Poll
            let mut task = self.queue.peek();
            let cqe = 'poll: loop {
                match task.try_poll() {
                    Poll::Ready(cqe) => break cqe,
                    Poll::Pending => {
                        // Yield
                        if events.to_unsigned() == min {
                            break 'batch;
                        }

                        yield_now();
                        continue 'poll;
                    }
                }
            };
            consumed += 1;
            self.sq_len -= 1;

            // Complete an operation
            let io_u = match self.sq.complete(&cqe) {
                Some(io_u) => io_u,
                None => continue 'batch,
            };

            // Enqueue
            self.cq.insert(events, io_u);

            // Update the counter
            events += 1;

            // Limit the maximum number of completions per operation
            if events.to_unsigned() == max
                || events.to_unsigned() >= min
                    && consumed >= self.batch_size_poll
            {
                break;
            }

            // Timeout
            if timeout_sec > 0 {
                // SAFETY: The instant must be initialized.
                let elapsed = unsafe { instant.assume_init_ref().elapsed() };
                if timeout_sec <= elapsed.as_secs() {
                    break 'batch;
                }
            }
        }
        Ok(events)
    }

    #[inline]
    fn event(&mut self, _td: &mut thread_data, event: i32) -> *mut io_u {
        self.cq.get(event)
    }

    #[inline]
    fn open_file(
        &mut self,
        _td: &mut thread_data,
        _f: &mut fio_file,
    ) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn close_file(
        &mut self,
        _td: &mut thread_data,
        _f: &mut fio_file,
    ) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn invalidate(
        &mut self,
        _td: &mut thread_data,
        _f: &mut fio_file,
    ) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn iomem_alloc(
        &mut self,
        td: &mut thread_data,
        size: usize,
    ) -> Result<bool> {
        // Align the LBA block to the page size
        let paged_block_size = PAGE_SIZE.max(self.ns.block_size().to_usize());

        // The buffer holds one paged block per queue slot
        let iodepth = td.o.iodepth.to_usize().next_power_of_two();
        debug_assert!(paged_block_size.strict_mul(iodepth) <= size);

        // Create a DMA I/O buffer
        let size = size.next_power_of_two();
        let mut iobuf = self.rt.block_on(async {
            let buf = DMABuf::anonymous(size)?;
            self.queue.device().attach_dma_buffer(buf).await
        })?;

        // Register the buffer
        td.orig_buffer = iobuf.as_mut_ptr().cast::<i8>();
        self.iobuf.write(iobuf);

        Ok(false)
    }

    #[inline]
    fn iomem_free(&mut self, td: &mut thread_data) {
        // Unregister the buffer
        td.orig_buffer = ptr::null_mut();

        // Free
        // SAFETY: The I/O buffer must be initialized.
        unsafe { self.iobuf.assume_init_drop() }
    }
}

/// The engine table `fio` looks up as `dlsym(..., "ioengine")`, the symbol
/// every external engine exports.
#[unsafe(export_name = "ioengine")]
static mut IOENGINE: ioengine_ops = <WasmDirect as IoEngineExt>::IOENGINE;
