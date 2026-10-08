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

#[derive(Debug)]
struct WasmDirect {
    builder: RuntimeBuilder,
    device: nvme::NvmeDevice<PciDevice>,
    controller: NvmeControllerIdentity,
    ns: NvmeNamespaceIdentity,
    // virtual cache line 1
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
        // SAFETY: Valid `fd`
        let &WasmDirectOptions { __pad: _, nsid } =
            unsafe { Self::options(td) };

        let o = &mut td.o;

        // SAFETY: `fio` verifies the filename pointer before it hands
        // the options over.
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

        // parse options
        let pci_addr: PciBusAddr = filename.parse()?;

        // apply options
        let mut builder = RuntimeBuilder::try_default()?;
        builder.edma.io_uring.capacity = o.iodepth.next_power_of_two();

        // build a thread-local runtime
        let rt = builder.clone().build_local()?;

        // initialize an NVMe device
        let device = rt.block_on(PciDevice::open(pci_addr))?;
        let device = rt.block_on(nvme::NvmeDevice::init(device))?;

        // identify
        let controller = rt.block_on(device.identify())?;

        // fetch the namespace
        let ns = rt.block_on(device.namespace(nsid)).ok_or_else(|| {
            error!(NotFound, "no such NVMe namespace: {nsid}")
        })?;
        let block_size = ns.block_size();
        let total_blocks = ns.namespace_size();
        o.size = block_size.saturating_mul(total_blocks);

        Ok(Self {
            builder,
            device,
            controller,
            ns,
            // virtual cache line 1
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

        // build a thread-local runtime
        let rt = builder.clone().build_local()?;

        // limit the maximum number of LBAs per operation (MDTS) by 25%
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
            //
            sq: SubmissionQueue::with_capacity(queue_capacity),
            cq: CompletionQueue::with_capacity(queue_capacity),
            // virtual cache line 1
            nsid,
            sq_len: 0,
            q_len: queue_size,
            batch_size_lba,
            batch_size_poll,
        })
    }
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(align(16))]
struct SubmissionEntry {
    io_u: *mut io_u,
    count: u16,
}

#[derive(Debug, Default)]
struct SubmissionQueue {
    array: Box<[SubmissionEntry]>,
    mask: u16,
    tail: u16,
}

impl SubmissionQueue {
    #[inline]
    fn with_capacity(capacity: u16) -> Self {
        debug_assert!(capacity.is_power_of_two());
        Self {
            array: vec![Default::default(); capacity.to_usize()].into(),
            mask: capacity - 1,
            tail: 0,
        }
    }

    #[inline]
    fn complete(
        &mut self,
        cqe: &ring::CompletionQueueEntry<u16, Pin<&mut nvme::cqueue::Entry>>,
    ) -> Option<*mut io_u> {
        // decrease the counter
        let cid = cqe.value.cid().to_usize();
        let entry = &mut self.array[cid];
        debug_assert!(entry.count > 0);
        entry.count -= 1;

        // handle error(s)
        if let Err(error) = cqe.value.handle_error() {
            // SAFETY: The `io_u` must be initialized.
            unsafe {
                (*entry.io_u).error = i32::from(error).to_unsigned();
            }
        }

        // consume
        if entry.count == 0 {
            Some(entry.io_u)
        } else {
            None
        }
    }

    #[inline]
    fn push_back(&mut self, io_u: *mut io_u, count: u16) -> u16 {
        // peek
        let tail = self.tail & self.mask;
        self.tail += 1;

        // push
        self.array[tail.to_usize()] = SubmissionEntry { io_u, count };

        // complete
        tail
    }
}

#[derive(Debug, Default)]
struct CompletionQueue {
    array: Box<[*mut io_u]>,
}

impl CompletionQueue {
    #[inline]
    fn with_capacity(capacity: u16) -> Self {
        debug_assert!(capacity.is_power_of_two());
        Self {
            array: vec![ptr::null_mut(); capacity.to_usize()].into(),
        }
    }

    #[inline]
    fn get(&self, event: i32) -> *mut io_u {
        self.array[event.to_usize()]
    }

    #[inline]
    fn insert(&mut self, event: i32, io_u: *mut io_u) {
        self.array[event.to_usize()] = io_u
    }
}

#[derive(Debug)]
#[repr(align(64))]
struct WasmDirectInstance {
    iobuf: mem::MaybeUninit<DMABuf<'static, u8, Mmap>>,
    ns: NvmeNamespaceIdentity,
    queue: nvme::NvmeQueue<PciDevice>,
    rt: LocalRuntime,
    //
    sq: SubmissionQueue,
    cq: CompletionQueue,
    // virtual cache line 1
    nsid: u32,
    sq_len: u16,
    q_len: u16,
    batch_size_lba: u8,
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
        // load the DMA I/O buffer
        // SAFETY: The I/O buffer must be initialized.
        let iobuf = unsafe { self.iobuf.assume_init_mut() };

        // get LBA index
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

        // calculate the number of operations
        let count = (nlb_remaining >> self.batch_size_lba).max(1);

        // do nothing if the sq is full
        if self.sq_len.saturating_add(count) > self.q_len {
            return fio_q_status::FIO_Q_BUSY;
        }

        // get DMA address
        let offset = io_u.buf.expose_provenance();
        let mut addr = unsafe { iobuf.phy_addr().byte_add(offset) };

        // register
        let cid = self.sq.push_back(io_u, count);

        // get current namespace
        let nsid = self.nsid;

        // define handlers
        let mut enqueue_io = |opcode| loop {
            // take
            let nlb = nlb_remaining.min(nlb_unit);
            nlb_remaining -= nlb;
            let is_last = nlb_remaining == 0;

            // submit an entry
            // SAFETY: Valid I/O parameters and queue size
            unsafe {
                self.queue
                    .request_io_unchecked(opcode, cid, nsid, lba, nlb, addr);
            }

            // next
            // SAFETY: Valid memory space
            if is_last {
                break;
            }
            lba += u64::from(nlb_unit);
            addr = unsafe { addr.byte_add(nlb_unit_bytes) };
        };

        // enqueue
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

        // commit
        self.queue.submit();
        self.sq_len += count;

        // continue
        fio_q_status::FIO_Q_QUEUED
    }

    /// Answers how many submitted units have completed.
    ///
    /// The timeout is read to whole seconds, which is the resolution the
    /// `SPDK` engine reads it to, so an engine swap does not change what a
    /// job's timeout means.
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

        // start polling
        let mut consumed = 0;
        let mut events: i32 = 0;
        'batch: while self.sq_len > 0 {
            // poll
            let mut task = self.queue.peek();
            let cqe = 'poll: loop {
                match task.try_poll() {
                    Poll::Ready(cqe) => break cqe,
                    Poll::Pending => {
                        // yield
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

            // complete an operation
            let io_u = match self.sq.complete(&cqe) {
                Some(io_u) => io_u,
                None => continue 'batch,
            };

            // enqueue
            self.cq.insert(events, io_u);

            // update the counter
            events += 1;

            // limit the maximum number of completions per operation
            if events.to_unsigned() == max
                || events.to_unsigned() >= min
                    && consumed >= self.batch_size_poll
            {
                break;
            }

            // timeout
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
        // align the LBA block to the page size
        let paged_block_size = PAGE_SIZE.max(self.ns.block_size().to_usize());

        // validate the buffer size
        let iodepth = td.o.iodepth.to_usize().next_power_of_two();
        debug_assert!(paged_block_size.strict_mul(iodepth) <= size);

        // create a DMA I/O buffer
        let size = size.next_power_of_two();
        let mut iobuf = self.rt.block_on(async {
            let buf = DMABuf::anonymous(size)?;
            self.queue.device().attach_dma_buffer(buf).await
        })?;

        // register the buffer
        td.orig_buffer = iobuf.as_mut_ptr().cast::<i8>();
        self.iobuf.write(iobuf);

        Ok(false)
    }

    #[inline]
    fn iomem_free(&mut self, td: &mut thread_data) {
        // unregister the buffer
        td.orig_buffer = ptr::null_mut();

        // free
        // SAFETY: The I/O buffer must be initialized.
        unsafe { self.iobuf.assume_init_drop() }
    }
}

/// The engine table `fio` looks up as `dlsym(..., "ioengine")`, the symbol
/// every external engine exports.
#[unsafe(export_name = "ioengine")]
static mut IOENGINE: ioengine_ops = <WasmDirect as IoEngineExt>::IOENGINE;
