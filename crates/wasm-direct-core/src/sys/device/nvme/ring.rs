use core::{cell::UnsafeCell, fmt, mem, pin::Pin};

use crate::{
    buf::{ChunkedBufMut, TypedMmapDMABuf},
    future::yield_now,
    mem::PhyAddr,
    primitive::U64Primitive,
    result::Result,
    ring::{
        CQEntry, CompletionQueue, CompletionQueueRef, CompletionQueueRx,
        CompletionQueueRxRef, SubmissionQueue, SubmissionQueueRef,
        SubmissionQueueTx, SubmissionQueueTxRef, UpperRing,
    },
};

use super::{
    super::super::bus::{Device, DeviceExt, RegisterMap},
    controller::{NvmeControllerStatus, NvmeRegister},
};

type SQ = TypedMmapDMABuf<'static, super::squeue::Entry, u16>;
type CQ = TypedMmapDMABuf<'static, super::cqueue::Entry, u16>;

#[inline]
fn register_admin_buffer(
    map: &RegisterMap,
    reg: super::controller::NvmeRegister,
    addr: PhyAddr,
) {
    // SAFETY: Valid register and physical queue memory address
    unsafe {
        let value = usize::from(addr).to_u64();
        map.write(reg, value)
    }
}

pub struct NvmeRing<S = SQ, C = CQ> {
    capacity: u16,
    dstrd: u16,
    id: u16,
    tail: UnsafeCell<u16>,
    head: UnsafeCell<u16>,
    sq: S,
    cq: C,
    map: RegisterMap,
    phase: bool,
}

impl<S, C> fmt::Debug for NvmeRing<S, C> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvmeRing")
            .field("dstrd", &self.dstrd)
            .field("id", &self.id)
            .field("tail", &self.tail)
            .field("head", &self.head)
            .finish()
    }
}

impl NvmeRing {
    /// Creates a new [NvmeRing].
    #[inline]
    pub(super) fn open<D>(
        device: &mut D,
        capability: super::controller::NvmeCapability,
        map: RegisterMap,
        id: u16,
        capacity: u16,
    ) -> Result<Self>
    where
        D: Device,
    {
        let capacity = capacity.next_power_of_two();

        #[inline]
        fn create_dma_buffer<D, T>(
            device: &mut D,
            capacity: u16,
        ) -> Result<TypedMmapDMABuf<'static, T, u16>>
        where
            D: Device,
            T: Copy,
        {
            let buf = TypedMmapDMABuf::anonymous_typed(capacity)?;
            device.attach_dma_buffer(buf)
        }

        Ok(Self {
            capacity,
            dstrd: capability.DSTRD(),
            id,
            tail: UnsafeCell::new(0),
            head: UnsafeCell::new(0),
            sq: create_dma_buffer(device, capacity)?,
            cq: create_dma_buffer(device, capacity)?,
            map,
            phase: true,
        })
    }

    pub(super) async fn register_admin(&self) -> Result<()> {
        // Register the queue address
        {
            let map = &self.map;
            let reg = super::controller::NvmeRegister::ASQ;
            let addr = self.sq_buf().phy_addr();
            register_admin_buffer(map, reg, addr)
        }
        {
            let map = &self.map;
            let reg = super::controller::NvmeRegister::ACQ;
            let addr = self.cq_buf().phy_addr();
            register_admin_buffer(map, reg, addr)
        }

        // Register the queue size
        // SAFETY: Valid register
        unsafe {
            let capacity: u32 = self.capacity.into();
            let mask = capacity - 1;

            let reg = super::controller::NvmeRegister::AQA;
            let value: u32 = mask << 16; // Admin Completion Queue Size (ACQS)
            let value: u32 = value | mask; // Admin Submission Queue Size (ASQS)
            self.map.write(reg, value)
        }
        unsafe {
            const SQE_SIZE: usize = size_of::<super::squeue::Entry>();
            debug_assert_eq!(
                SQE_SIZE, 64,
                "invalid NVMe command squeue entry size"
            );
            debug_assert!(
                SQE_SIZE.is_power_of_two(),
                "invalid NVMe command squeue entry size",
            );

            const CQE_SIZE: usize = size_of::<super::cqueue::Entry>();
            debug_assert_eq!(
                CQE_SIZE, 16,
                "invalid NVMe command cqueue entry size"
            );
            debug_assert!(
                CQE_SIZE.is_power_of_two(),
                "invalid NVMe command cqueue entry size",
            );

            const SQE_EXP: u32 = SQE_SIZE.highest_one().unwrap() as _;
            debug_assert_eq!(
                SQE_EXP, 6,
                "invalid NVMe command squeue entry alignment"
            );

            const CQE_EXP: u32 = CQE_SIZE.highest_one().unwrap() as _;
            debug_assert_eq!(
                CQE_EXP, 4,
                "invalid NVMe command cqueue entry alignment"
            );

            let reg = super::controller::NvmeRegister::CC;
            loop {
                let last: u32 = self.map.read(reg);
                let next = last & !(0b1111 << 16) | (SQE_EXP << 16); // I/O Submission Queue Entry Size (IOSQES)
                let next = next & !(0b1111 << 20) | (CQE_EXP << 20); // I/O Completion Queue Entry Size (IOCQES)

                // Retry while completed
                if last == next {
                    break Ok(());
                } else {
                    self.map.write(reg, next);
                    yield_now().await;
                    continue;
                }
            }
        }
    }
}

impl<S, C> NvmeRing<S, C> {
    /// Returns the Queue Identifier (QID).
    #[inline]
    pub(crate) const fn qid(&self) -> u16 {
        self.id
    }

    /// Returns the Completion Queue Identifier (CQID)
    #[inline]
    pub(crate) const fn cqid(&self) -> u16 {
        // NOTE: We identify the CQID as a QID.
        self.qid()
    }

    /// Returns the NVMe Controller registers (CSTS).
    #[inline]
    pub fn controller_status(&self) -> NvmeControllerStatus {
        let reg = NvmeRegister::CSTS;

        // SAFETY: Valid register
        unsafe { self.map.read::<_, NvmeControllerStatus>(reg) }
    }
}

const unsafe impl<S, C> SubmissionQueueRef for NvmeRing<S, C> {
    type SQTail = u16;

    #[inline]
    fn capacity_tail(&self) -> <Self as SubmissionQueueRef>::SQTail {
        self.capacity
    }

    #[inline]
    fn tail_raw(&self) -> &UnsafeCell<<Self as SubmissionQueueRef>::SQTail> {
        &self.tail
    }
}

const unsafe impl<S, C> SubmissionQueueTxRef for NvmeRing<S, C> {}

const unsafe impl<S, C> SubmissionQueue for NvmeRing<S, C>
where
    S: [const] ChunkedBufMut<
            <Self as SubmissionQueueRef>::SQTail,
            Chunk = mem::MaybeUninit<super::squeue::Entry>,
        >,
{
    type SQBuf = S;

    #[inline]
    fn sq_buf(&self) -> &<Self as SubmissionQueue>::SQBuf {
        &self.sq
    }

    #[inline]
    fn sq_buf_mut(&mut self) -> &mut <Self as SubmissionQueue>::SQBuf {
        &mut self.sq
    }
}

unsafe impl<S, C> SubmissionQueueTx for NvmeRing<S, C>
where
    S: ChunkedBufMut<
            <Self as SubmissionQueueRef>::SQTail,
            Chunk = mem::MaybeUninit<super::squeue::Entry>,
        >,
{
    #[inline]
    unsafe fn sq_sync(&mut self) {
        // Update the SQ tail
        // SAFETY: Valid register
        unsafe {
            let y = self.id;
            let dstrd = self.dstrd;

            // Submission Queue y Tail Doorbell (SQyTDBL)
            let reg = super::controller::NvmeRegister::SQyTDBL(y, dstrd);
            let value: u32 = self.tail().into();
            self.map.write(reg, value)
        }
    }
}

const unsafe impl<S, C> CompletionQueueRef for NvmeRing<S, C> {
    type CQHead = u16;

    #[inline]
    fn capacity_head(&self) -> <Self as CompletionQueueRef>::CQHead {
        self.capacity
    }

    #[inline]
    fn head_raw(&self) -> &UnsafeCell<<Self as CompletionQueueRef>::CQHead> {
        &self.head
    }
}

const unsafe impl<S, C> CompletionQueueRxRef for NvmeRing<S, C> {}

const unsafe impl<S, C> CompletionQueue for NvmeRing<S, C>
where
    C: [const] ChunkedBufMut<
            <Self as CompletionQueueRef>::CQHead,
            Chunk = mem::MaybeUninit<super::cqueue::Entry>,
        >,
{
    type CQBuf = C;

    #[inline]
    fn cq_buf(&self) -> &<Self as CompletionQueue>::CQBuf {
        &self.cq
    }

    #[inline]
    fn cq_buf_mut(&mut self) -> &mut <Self as CompletionQueue>::CQBuf {
        &mut self.cq
    }
}

unsafe impl<S, C> CompletionQueueRx for NvmeRing<S, C>
where
    C: ChunkedBufMut<
            <Self as CompletionQueueRef>::CQHead,
            Chunk = mem::MaybeUninit<super::cqueue::Entry>,
        >,
{
    #[inline]
    fn cq_ready(
        &self,
        _: <Self as CompletionQueueRef>::CQHead,
        entry: Pin<&CQEntry<Self>>,
    ) -> bool {
        // SAFETY: We can check the CQE status even if the data is not
        // initialized.
        unsafe { entry.get_ref().assume_init_ref().is_ready(self.phase) }
    }

    #[inline]
    unsafe fn cq_sync(&mut self) {
        // Update the CQ head
        // SAFETY: Valid register
        unsafe {
            let y = self.id;
            let dstrd = self.dstrd;

            // Completion Queue y Head Doorbell (CQyHDBL)
            let reg = super::controller::NvmeRegister::CQyHDBL(y, dstrd);
            let value: u32 = self.head().into();
            self.map.write(reg, value);

            // Flip the phase if cycled
            self.phase ^= value == 0;
        }
    }
}

unsafe impl<S, C> UpperRing for NvmeRing<S, C>
where
    S: ChunkedBufMut<
            <Self as CompletionQueueRef>::CQHead,
            Chunk = mem::MaybeUninit<super::squeue::Entry>,
        >,
    C: ChunkedBufMut<
            <Self as SubmissionQueueRef>::SQTail,
            Chunk = mem::MaybeUninit<super::cqueue::Entry>,
        >,
{
}
