extern crate alloc;

use alloc::{collections::BTreeMap, sync::Arc};
use core::{fmt, mem};

use futures::lock::Mutex;

use crate::{
    buf::{Buf, BufMut, DMABuf, MmapDMABuf},
    error::{bail, error},
    future::yield_now,
    mem::PhyAddr,
    page::PAGE_SIZE,
    primitive::{Primitive, ShortPrimitive, SplitPrimitive, U64Primitive},
    result::Result,
    ring::{
        CompletionQueue, CompletionQueueRxExt, CompletionQueueRxNext,
        SubmissionQueue, SubmissionQueueRef, SubmissionQueueTx,
        SubmissionQueueTxExt, UpperRingExt,
    },
    seed::{BTreeSeed, PartialSeed, UniqueSeed},
};

use super::{
    super::super::bus::{Device, DeviceExt, RegisterMap},
    controller::{NvmeControllerStatus, NvmeNamespaceIdentity, NvmeRegister},
};

/// # Safety
///
/// The buffer should be large enough to load/store **ALL** blocks.
#[inline]
unsafe fn build_io_entry(
    opcode: super::squeue::NvmeCommandOpcode,
    cid: u16,
    nsid: u32,
    lba: u64,
    nlb: u16,
    addr: PhyAddr,
) -> super::squeue::Entry {
    super::squeue::Entry {
        opcode,
        cid,
        nsid,
        dptr: usize::from(addr).to_u64(),
        cdw10: lba.low_half(),  // Starting LBA (SLBA); 31:00
        cdw11: lba.high_half(), // Starting LBA (SLBA); 63:32
        cdw12: {
            let lr = 0b0 << 31; // Limited Retry (LR)
            let fua = 0b0 << 30; // Force Unit Access (FUA)
            let prinfo = 0x0 << 26; // Protection Information Field (PRINFO)
            let nlb = u32::from(nlb.strict_sub(1)); // Number of Logical Blocks (NLB)
            lr | fua | prinfo | nlb
        },
        cdw13: {
            #[expect(
                clippy::let_and_return,
                clippy::unusual_byte_groupings,
                reason = "the binding names the command field the specification \
                          names, and that name is what the value means; the \
                          groups are the specification's field boundaries rather \
                          than bytes"
            )]
            let dsm = 0b_00_00_0000; // Dataset Management (DSM)
            dsm
        },
        cdw14: {
            #[expect(
                clippy::let_and_return,
                reason = "the binding names the command field the specification \
                          names, and that name is what the value means"
            )]
            let eilbrt = 0x00000000; // Expected Initial Logical Block Reference Tag (EILBRT)
            eilbrt
        },
        cdw15: {
            let elbatm = 0x0000 << 16; // Expected Logical Block Application Tag Mask (ELBATM)
            let elbat = 0x0000; // Expected Logical Block Application Tag (ELBAT)
            elbatm | elbat
        },
        ..Default::default()
    }
}

#[derive(Clone, Debug)]
pub struct NvmeNamespace {
    pub block_size: u64,
}

#[derive(Debug)]
struct NvmeNamespaceContext {
    identity: NvmeNamespaceIdentity,
    used: u32,
}

impl NvmeNamespaceContext {
    #[inline]
    const fn allocate(&mut self) -> NvmeNamespace {
        self.used += 1;
        NvmeNamespace {
            block_size: self.identity.block_size(),
        }
    }

    #[inline]
    const fn deallocate(&mut self) {
        self.used -= 1
    }
}

struct NvmeDeviceContext<T>
where
    T: Device,
{
    buf: MmapDMABuf<'static>,
    capability: super::controller::NvmeCapability,
    device: T,
    identity: Option<super::controller::NvmeControllerIdentity>,
    namespaces: BTreeMap<u32, NvmeNamespaceContext>,
    ring: super::ring::NvmeRing,
    seed: BTreeSeed<u16>,
}

impl<T> fmt::Debug for NvmeDeviceContext<T>
where
    T: Device + fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvmeDeviceContext")
            .field("buf", &self.buf)
            .field("capability", &self.capability)
            .field("device", &self.device)
            .field("identity", &self.identity)
            .field("io_queues", &self.num_io_queues())
            .field("namespaces", &self.namespaces)
            .field("ring", &self.ring)
            .finish()
    }
}

impl<T> NvmeDeviceContext<T>
where
    T: Device,
{
    /// Returns the target [super::controller::NvmeControllerIdentity].
    async fn identify(
        &mut self,
    ) -> Result<&super::controller::NvmeControllerIdentity> {
        // Try hitting the cache
        if self.identity.is_none() {
            // Load
            // SAFETY: Valid arguments
            let buf = unsafe {
                let cns = 0x01; // Identify Controller data structure (CNS 01h)
                let nsid = 0x00000000; // Not used
                let cntid = 0x0000; // Not used
                self.identify_with(cns, nsid, cntid).await?
            };

            // Store
            self.identity = Some(
                super::controller::NvmeControllerIdentity::from_bytes(*buf),
            );
        }

        // SAFETY: The field is filled
        Ok(unsafe { self.identity.as_ref().unwrap_unchecked() })
    }

    /// Returns the target identity with given arguments.
    ///
    /// # Safety
    ///
    /// The arguments should be valid.
    /// The output's length should be valid.
    async unsafe fn identify_with<const SIZE: usize>(
        &mut self,
        cns: u8,
        nsid: u32,
        cntid: u16,
    ) -> Result<&[u8; SIZE]> {
        // Load
        let sqe = super::squeue::Entry {
            opcode: super::squeue::NvmeCommandOpcode::AdminIdentify,
            nsid,
            dptr: usize::from(self.buf.phy_addr()).to_u64(),
            cdw10: {
                let cntid = u32::from(cntid) << 16; // Controller Identifier (CNTID)
                let cns = u32::from(cns); // Controller or Namespace Structure (CNS)
                cntid | cns
            },
            cdw11: {
                #[expect(
                    clippy::let_and_return,
                    reason = "the binding names the command field the specification \
                              names, and that name is what the value means"
                )]
                let nvmsetid = 0x00; // NVM Set Identifier (NVMSETID)
                nvmsetid
            },
            ..Default::default()
        };

        let result = self.ring.push_and_submit_and_wait_one(sqe);
        let entry = result.unwrap().await;
        entry.value.handle_error()?;

        // Read buffers
        // SAFETY: Valid buffer
        Ok(unsafe {
            self.buf.as_slice()[..SIZE]
                .assume_init_ref()
                .as_array()
                .unwrap_unchecked()
        })
    }

    /// Returns the number of active I/O buffers.
    #[inline]
    fn num_io_queues(&self) -> u16 {
        // SAFETY: The seed hands out `u16` queue identifiers, so it holds at
        // most one entry per `u16` and the count less the admin queue is a
        // value that type names.
        unsafe { (self.seed.len() - 1).to_u16_unchecked() }
    }
}

impl<T> Drop for NvmeDeviceContext<T>
where
    T: Device,
{
    fn drop(&mut self) {
        // Validate the I/O queues
        debug_assert_eq!(self.seed.len(), 1, "Active I/O queues still exist");

        // Validate the namespaces

        debug_assert!(
            self.namespaces.values().all(|ns| ns.used == 0),
            "Active namespaces still exist",
        );

        // Disable the controller
        // SAFETY: Valid register
        let map = self.device.register_map();
        unsafe {
            // Fetch
            let reg = NvmeRegister::CC;
            let mask = !(1 << 0); // Enable (EN)
            let value: u32 = map.read(reg);

            // Store
            #[expect(
                clippy::identity_op,
                reason = "the zero is the offset the specification names, so \
                          folding it away hides which field this is"
            )]
            let value = value & mask | (0b0 << 0);
            map.write(reg, value)
        }
    }
}

struct NvmeDeviceInner<T>
where
    T: Device,
{
    cap: super::controller::NvmeCapability,
    ctx: Mutex<NvmeDeviceContext<T>>,
    map: RegisterMap,
}

impl<T> fmt::Debug for NvmeDeviceInner<T>
where
    T: Device + fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ctx.try_lock() {
            Some(ctx) => (*ctx).fmt(f),
            None => {
                f.debug_struct("NvmeDevice").field("locked", &true).finish()
            }
        }
    }
}

pub struct NvmeDevice<T>(Arc<NvmeDeviceInner<T>>)
where
    T: Device;

/// # Safety
///
/// The register map is read-only, and its lifecycle is bound to this.
unsafe impl<T> Sync for NvmeDevice<T> where T: Device {}

impl<T> Clone for NvmeDevice<T>
where
    T: Device,
{
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> fmt::Debug for NvmeDevice<T>
where
    T: Device + fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<T> NvmeDevice<T>
where
    T: Device,
{
    /// Initializes an NVMe device.
    pub async fn init(mut device: T) -> Result<Self> {
        let queue_size: u16 = 1024;

        // Validate the queue size
        debug_assert!(queue_size.is_power_of_two(), "invalid NVMe queue size");

        // Validate the class
        if device.class() != 0x0108 {
            let id = device.addr();
            bail!(InvalidData, "not an NVMe device: {id}")
        }

        // Read metadata
        // SAFETY: Valid register
        let map = device.register_map();
        let capability: super::controller::NvmeCapability = unsafe {
            let reg = NvmeRegister::CAP;
            map.read(reg) // equal as `from_bits_retain`
        };

        let enable_controller = async |enable: bool| {
            // Configure the controller
            // SAFETY: Valid register
            unsafe {
                // Fetch
                let reg = NvmeRegister::CC;
                let mask = !(1 << 0); // Enable (EN)
                let value: u32 = map.read(reg);
                if value == 0 && enable {
                    bail!(Other, "NVMe Configuration not found");
                }

                // Store
                #[expect(
                    clippy::identity_op,
                    reason = "the zero is the offset the specification names, so \
                              folding it away hides which field this is"
                )]
                let value = value & mask | (u32::from(enable) << 0);
                map.write(reg, value)
            }

            // Wait for the controller
            {
                let reg = NvmeRegister::CSTS;

                // SAFETY: Valid register
                loop {
                    let csts =
                        unsafe { map.read::<_, NvmeControllerStatus>(reg) };
                    if csts.RDY() == enable {
                        break;
                    }
                    yield_now().await;
                }
            }
            Ok(())
        };

        let validate_controller = || {
            let reg = NvmeRegister::CSTS;

            // SAFETY: Valid register
            let csts: NvmeControllerStatus = unsafe { map.read(reg) };
            if csts.CFS() {
                Err(error!(
                    Other,
                    "A fatal error occurred while enabling the controller"
                ))
            } else {
                Ok(())
            }
        };

        // Disable the controller
        enable_controller(false).await?;

        // Create a new queue seed
        let mut seed = BTreeSeed::default();

        // Reserve an admin queue ID
        // SAFETY: fresh seed
        let qid = unsafe { seed.try_generate().unwrap_unchecked() };
        debug_assert_eq!(qid, 0);

        // Create a new admin queue buffers
        let ring = super::ring::NvmeRing::open(
            &mut device,
            capability,
            map,
            qid,
            queue_size,
        )?;

        // Register the admin queue buffers
        ring.register_admin().await?;

        // Enable the controller
        enable_controller(true).await?;
        validate_controller()?;

        // Create an empty data buffer
        let buf = {
            let capacity = const { 4096.max(PAGE_SIZE) };
            let buf = DMABuf::anonymous(capacity)?;
            device.attach_dma_buffer(buf)?
        };

        let mut ctx = NvmeDeviceContext {
            buf,
            capability,
            device,
            identity: None,
            namespaces: Default::default(),
            ring,
            seed,
        };

        // List active namespaces
        let active_namespaces = {
            type List = [u32; 1024];

            let buf: &[u8; size_of::<List>()] = unsafe {
                let cns = 0x02; // Active Namespace ID list (CNS 02h)
                let nsid = 0x00000000; // All namespaces (>=1h)
                let cntid = 0x0000; // Not used
                ctx.identify_with(cns, nsid, cntid).await?
            };

            // SAFETY: The length is fixed
            // SAFETY: The buffer's inner data will be copied
            let list: &List = unsafe {
                buf.as_ptr().cast::<u32>().cast_array().as_ref_unchecked()
            };
            let mut len = 0;
            while len < list.len() && list[len] != 0 {
                len += 1;
            }
            list[..len].to_vec()
        };

        // Store namespaces
        for nsid in active_namespaces {
            let buf = unsafe {
                let cns = 0x00; // Identify Namespace data structure (CNS 00h)
                let cntid = 0x0000; // Not used
                ctx.identify_with(cns, nsid, cntid).await?
            };

            let namespace = NvmeNamespaceContext {
                identity: super::controller::NvmeNamespaceIdentity::from_bytes(
                    *buf,
                ),
                used: 0,
            };
            ctx.namespaces.insert(nsid, namespace);
        }

        Ok(Self(Arc::new(NvmeDeviceInner {
            cap: capability,
            ctx: Mutex::new(ctx),
            map,
        })))
    }

    /// Attaches a DMA buffer into the device.
    #[inline]
    pub async fn attach_dma_buffer<'a, B>(
        &self,
        buf: DMABuf<'a, u8, B>,
    ) -> Result<DMABuf<'a, u8, B>>
    where
        B: Buf<Item = mem::MaybeUninit<u8>>,
    {
        let mut ctx = self.0.ctx.lock().await;
        ctx.device.attach_dma_buffer(buf)
    }

    /// Returns the target [super::controller::NvmeCapability].
    #[inline]
    pub fn capabilities(&self) -> super::controller::NvmeCapability {
        self.0.cap
    }

    /// Returns the NVMe Controller registers (CSTS).
    #[inline]
    pub fn controller_status(&self) -> NvmeControllerStatus {
        let reg = NvmeRegister::CSTS;

        // SAFETY: Valid register
        unsafe { self.0.map.read::<_, NvmeControllerStatus>(reg) }
    }

    /// Creates a new [NvmeQueue] with given capacity.
    pub async fn create_queue(&self, capacity: u16) -> Result<NvmeQueue<T>> {
        // Lock the context
        let mut ctx = self.0.ctx.lock().await;

        // Generate a queue ID
        let qid = ctx
            .seed
            .try_generate()
            .ok_or_else(|| error!(QuotaExceeded, "Too many queues"))?;

        // Create a new I/O queue buffers
        let capability = ctx.capability;
        let map = self.0.map;
        let queue_size = capacity.next_power_of_two();
        let ring = super::ring::NvmeRing::open(
            &mut ctx.device,
            capability,
            map,
            qid,
            queue_size,
        )
        .inspect_err(|_| ctx.seed.free(qid))?;

        // Register the I/O queue completion queue (CQ)
        let sqe = super::squeue::Entry {
            opcode:
                super::squeue::NvmeCommandOpcode::AdminCreateIOCompletionQueue,
            dptr: usize::from(ring.cq_buf().phy_addr()).to_u64(),
            cdw10: {
                let qsize = (u32::from(queue_size) - 1) << 16; // Queue Size (QSIZE)
                let qid = u32::from(ring.qid()); // Queue Identifier (QID)
                qsize | qid
            },
            cdw11: {
                let iv = 0x0000 << 16; // Interrupt Vector (IV)
                let ien = 0b0 << 1; // Interrupts Enabled (IEN)
                let pc = 0b1; // Physically Contiguous (PC)
                iv | ien | pc
            },
            cdw12: {
                #[expect(
                    clippy::let_and_return,
                    reason = "the binding names the command field the specification \
                              names, and that name is what the value means"
                )]
                let nvmsetid = 0x00; // NVM Set Identifier (NVMSETID)
                nvmsetid
            },
            ..Default::default()
        };
        let cqe = ctx.ring.push_and_submit_and_wait_one(sqe).unwrap().await;
        if let Err(error) = cqe.value.handle_error() {
            ctx.seed.free(qid);
            return Err(error);
        }

        // Register the I/O queue submission queue (SQ)
        let sqe = super::squeue::Entry {
            opcode:
                super::squeue::NvmeCommandOpcode::AdminCreateIOSubmissionQueue,
            dptr: usize::from(ring.sq_buf().phy_addr()).to_u64(),
            cdw10: {
                let qsize = u32::from(queue_size - 1) << 16; // Queue Size (QSIZE)
                let qid = u32::from(ring.qid()); // Queue Identifier (QID)
                qsize | qid
            },
            cdw11: {
                let cqid = u32::from(ring.cqid()) << 16; // Completion Queue Identifier (CQID)
                let qprio = 0b10 << 1; // Queue Priority (QPRIO) = Medium
                let pc = 0b1; // Physically Contiguous (PC)
                cqid | qprio | pc
            },
            cdw12: {
                #[expect(
                    clippy::let_and_return,
                    reason = "the binding names the command field the specification \
                              names, and that name is what the value means"
                )]
                let nvmsetid = 0x00; // NVM Set Identifier (NVMSETID)
                nvmsetid
            },
            ..Default::default()
        };
        let cqe = ctx.ring.push_and_submit_and_wait_one(sqe).unwrap().await;
        if let Err(error) = cqe.value.handle_error() {
            ctx.seed.free(qid);
            return Err(error);
        }

        Ok(NvmeQueue {
            device: self.clone(),
            #[cfg(debug_assertions)]
            is_active: true,
            namespaces: Default::default(),
            ring,
        })
    }

    /// Returns the target [super::controller::NvmeControllerIdentity].
    #[inline]
    pub async fn identify(
        &self,
    ) -> Result<super::controller::NvmeControllerIdentity> {
        let mut ctx = self.0.ctx.lock().await;
        ctx.identify().await.copied()
    }

    #[inline]
    pub async fn namespace(
        &self,
        nsid: u32,
    ) -> Option<super::controller::NvmeNamespaceIdentity> {
        let ctx = self.0.ctx.lock().await;
        ctx.namespaces.get(&nsid).map(|ns| ns.identity)
    }

    /// Returns the number of active I/O buffers.
    #[inline]
    pub async fn num_io_queues(&self) -> u16 {
        let ctx = self.0.ctx.lock().await;
        ctx.num_io_queues()
    }
}

/// An NVMe queue.
///
/// This struct should be deleted manually by [NvmeQueue::delete].
/// When [::std::future::AsyncDrop] trait stabilized, it would be called
/// automatically.
pub struct NvmeQueue<T>
where
    T: Device,
{
    device: NvmeDevice<T>,
    #[cfg(debug_assertions)]
    is_active: bool,
    namespaces: BTreeMap<u32, NvmeNamespace>,
    ring: super::ring::NvmeRing,
}

impl<T> fmt::Debug for NvmeQueue<T>
where
    T: Device,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvmeQueue")
            .field("namespaces", &self.namespaces)
            .field("ring", &self.ring)
            .finish()
    }
}

impl<T> NvmeQueue<T>
where
    T: Device,
{
    /// Allocates a namespace by ID.
    #[inline]
    pub async fn alloc_namespace(
        &mut self,
        nsid: u32,
    ) -> Result<&NvmeNamespace> {
        // Do nothing if it exists
        if !self.namespaces.contains_key(&nsid) {
            // Fetch the namespace identity
            let mut ctx = self.device.0.ctx.lock().await;
            let namespace = ctx
                .namespaces
                .get_mut(&nsid)
                .ok_or_else(|| error!(NotFound, "No such namespace: {nsid}"))?;

            // Allocate
            let namespace = namespace.allocate();
            drop(ctx);

            // Store
            self.namespaces.insert(nsid, namespace);
        }

        // SAFETY: The entry must be set.
        Ok(unsafe { self.namespaces.get(&nsid).unwrap_unchecked() })
    }

    /// Deallocates a namespace by ID.
    #[inline]
    pub async fn dealloc_namespace(&mut self, nsid: u32) {
        // Do nothing if not exists
        if !self.namespaces.contains_key(&nsid) {
            return;
        }

        // Fetch the namespace identity
        let mut ctx = self.device.0.ctx.lock().await;
        let namespace = match ctx.namespaces.get_mut(&nsid) {
            Some(namespace) => namespace,
            None => return,
        };

        // Deallocate
        namespace.deallocate();
        drop(ctx);

        // Drop
        self.namespaces.remove(&nsid);
    }

    /// Returns the reference of inner device.
    #[inline]
    pub const fn device(&self) -> &NvmeDevice<T> {
        &self.device
    }

    /// Returns the allocated namespace spec if exists.
    #[inline]
    pub fn get_namespace(&self, nsid: u32) -> Option<&NvmeNamespace> {
        self.namespaces.get(&nsid)
    }

    /// Returns the current queue mask.
    ///
    /// # Safety
    ///
    /// The submission queue may not be empty.
    #[inline]
    pub const fn mask(&mut self) -> u16 {
        // SAFETY: The submission queue may not be empty.
        self.ring.mask_tail()
    }

    /// Polls a completion queue entry asynchronously.
    ///
    /// The error should be handled by [super::cqueue::Entry::handle_error].
    #[inline]
    pub fn peek(&mut self) -> CompletionQueueRxNext<'_, super::ring::NvmeRing> {
        self.ring.cq_next()
    }

    /// Submits an entry.
    ///
    /// The namespace should be registered ahead.
    ///
    /// # Safety
    ///
    /// The submission queue should not be full.
    #[inline]
    pub unsafe fn push(&mut self, entry: super::squeue::Entry) -> u16 {
        // SAFETY: The submission queue should not be full.
        unsafe { self.ring.sq_push(entry) }
    }

    /// Reads LBA blocks.
    ///
    /// The namespace should be registered ahead.
    #[inline]
    pub async fn read<'a>(
        &mut self,
        cid: u16,
        nsid: u32,
        lba: u64,
        count: u16,
        buf: &'a mut DMABuf<'_>,
    ) -> Result<&'a mut [u8]> {
        // Validate the namespace
        let namespace = self
            .namespaces
            .get(&nsid)
            .ok_or_else(|| error!(NotFound, "No such namespace: {nsid}"))?;
        let block_size = namespace.block_size;

        // Clamp the number of LBAs to the buffer size
        let nlb = buf.len().to_u64().div_floor(block_size).min(count.into());

        // Execute
        // SAFETY: Valid nlb and buffer
        let opcode = super::squeue::NvmeCommandOpcode::Read;
        let addr = buf.phy_addr();
        let Some(blocks) = nlb.try_to_u16() else {
            bail!(
                InvalidInput,
                "a read spans more blocks than one command names: {nlb}"
            )
        };
        unsafe {
            self.submit_io_unchecked(opcode, cid, nsid, lba, blocks, addr)
        }
        .await?;

        // Slice
        // SAFETY: Valid slice
        let len = (block_size * nlb).to_usize();
        Ok(unsafe { buf.as_mut_slice()[..len].assume_init_mut() })
    }

    /// Executes a Read/Write operation without accessing to the namespace
    /// database. Returns the submitted entry's SQ tail.
    ///
    /// The namespace should be registered ahead.
    ///
    /// # Safety
    ///
    /// The buffer should be large enough to load/store **ALL** blocks.
    /// The submission queue should not be full.
    #[inline]
    pub unsafe fn request_io_unchecked(
        &mut self,
        opcode: super::squeue::NvmeCommandOpcode,
        cid: u16,
        nsid: u32,
        lba: u64,
        nlb: u16,
        addr: PhyAddr,
    ) -> u16 {
        debug_assert!(lba > 0);
        let entry =
            unsafe { build_io_entry(opcode, cid, nsid, lba, nlb, addr) };
        // SAFETY: The submission queue should not be full.
        unsafe { self.push(entry) }
    }

    /// Returns the current submission queue tail index.
    ///
    /// # Safety
    ///
    /// The submission queue may not be empty.
    #[inline]
    pub const fn sq_tail(&mut self) -> u16 {
        // SAFETY: The submission queue may not be empty.
        self.ring.tail()
    }

    /// Submits all submission entries.
    ///
    /// # Safety
    ///
    /// The submission queue may not be empty.
    #[inline]
    pub fn submit(&mut self) {
        // SAFETY: The submission queue may not be empty.
        unsafe { self.ring.sq_sync() }
    }

    /// Executes a Read/Write operation without accessing to the namespace
    /// database.
    ///
    /// The namespace should be registered ahead.
    ///
    /// # Safety
    ///
    /// The buffer should be large enough to load/store **ALL** blocks.
    #[inline]
    pub async unsafe fn submit_io_unchecked(
        &mut self,
        opcode: super::squeue::NvmeCommandOpcode,
        cid: u16,
        nsid: u32,
        lba: u64,
        nlb: u16,
        addr: PhyAddr,
    ) -> Result<()> {
        let sqe = unsafe { build_io_entry(opcode, cid, nsid, lba, nlb, addr) };
        let cqe = self.ring.push_and_submit_and_wait_one(sqe).unwrap().await;
        cqe.value.handle_error().map(|_| ())
    }

    /// Writes LBA blocks.
    ///
    /// The namespace should be registered ahead.
    #[inline]
    pub async fn write(
        &mut self,
        cid: u16,
        nsid: u32,
        lba: u64,
        count: u16,
        buf: &mut MmapDMABuf<'_>,
    ) -> Result<()> {
        // Validate the namespace
        let namespace = self
            .namespaces
            .get(&nsid)
            .ok_or_else(|| error!(NotFound, "No such namespace: {nsid}"))?;
        let block_size = namespace.block_size;

        // Clamp the number of LBAs to the buffer size
        let nlb = buf.len().to_u64().div_floor(block_size).min(count.into());

        // Execute
        // SAFETY: Valid nlb and buffer
        let opcode = super::squeue::NvmeCommandOpcode::Write;
        let addr = buf.phy_addr();
        let Some(blocks) = nlb.try_to_u16() else {
            bail!(
                InvalidInput,
                "a write spans more blocks than one command names: {nlb}"
            )
        };
        unsafe {
            self.submit_io_unchecked(opcode, cid, nsid, lba, blocks, addr)
        }
        .await
    }

    /// Destructs the queue.
    ///
    /// # Panics
    ///
    /// - Panics if the method is called twice.
    /// - Panics if there is an error occurred.
    #[inline]
    pub async fn delete(&mut self) {
        let result = self.try_delete().await;
        if let Err(error) = result {
            panic!("Failed to delete an NVMe queue: {error}")
        }
    }

    /// Tries destructing the queue.
    ///
    /// # Panics
    ///
    /// Panics if the method is called twice.
    async fn try_delete(&mut self) -> Result<()> {
        let &mut Self {
            ref device,
            #[cfg(debug_assertions)]
            ref mut is_active,
            ref namespaces,
            ref ring,
        } = self;

        #[cfg(debug_assertions)]
        if !*is_active {
            panic!("Already deleted")
        }

        // Lock the context
        let mut ctx = device.0.ctx.lock().await;

        // Release the queue ID
        ctx.seed.free(ring.qid());

        // Deallocate all namespaces
        for nsid in namespaces.keys() {
            // SAFETY: Namespace identity should be exist
            let namespace =
                unsafe { ctx.namespaces.get_mut(nsid).unwrap_unchecked() };
            namespace.deallocate()
        }

        // Delete the I/O queue submission queue (SQ)
        let cid = ring.tail();
        let sqe = super::squeue::Entry {
            opcode:
                super::squeue::NvmeCommandOpcode::AdminDeleteIOSubmissionQueue,
            cid,
            dptr: usize::from(ring.sq_buf().phy_addr()).to_u64(),
            cdw10: {
                #[expect(
                    clippy::let_and_return,
                    reason = "the binding names the command field the specification \
                              names, and that name is what the value means"
                )]
                let qid = u32::from(ring.qid()); // Queue Identifier (QID)
                qid
            },
            ..Default::default()
        };
        let cqe = ctx.ring.push_and_submit_and_wait_one(sqe).unwrap().await;
        cqe.value.handle_error()?;

        // Delete the I/O queue completion queue (CQ)
        let sqe = super::squeue::Entry {
            opcode:
                super::squeue::NvmeCommandOpcode::AdminDeleteIOCompletionQueue,
            dptr: usize::from(ring.cq_buf().phy_addr()).to_u64(),
            cdw10: {
                #[expect(
                    clippy::let_and_return,
                    reason = "the binding names the command field the specification \
                              names, and that name is what the value means"
                )]
                let qid = u32::from(ring.qid()); // Queue Identifier (QID)
                qid
            },
            ..Default::default()
        };
        let cqe = ctx.ring.push_and_submit_and_wait_one(sqe).unwrap().await;
        cqe.value.handle_error()?;

        #[cfg(debug_assertions)]
        {
            *is_active = false
        }
        Ok(())
    }
}

// impl<T> AsyncDrop for NvmeQueue<T>
// where
//     T: Device,
// {
//     async fn drop(mut self: Pin<&mut Self>) {
//         // SAFETY: This method should be called once
//         unsafe { self.delete().await }
//     }
// }

impl<T> Drop for NvmeQueue<T>
where
    T: Device,
{
    #[inline]
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        if self.is_active
            && let Err(error) = crate::future::block_on(self.try_delete())
        {
            crate::tracing::warn!("failed to delete a queue: {error}");
        }
    }
}
