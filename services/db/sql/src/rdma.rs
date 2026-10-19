use alloc::{collections::{BTreeMap, VecDeque}, rc::Rc, vec::Vec};
use core::{any::Any, ffi::{c_char, c_int, c_uint, c_void}, ptr::NonNull};
use std::{ffi::{CStr, CString}, io, time::{Duration, Instant}};
use serde::Serialize;
use crate::{subring::Entry, subring_carrier::Remote};

unsafe extern "C" {
    fn cdl_rdma_open(device: *const c_char, port: c_uint, gid: c_int,
        base: *mut c_void, length: usize, error: *mut c_int) -> *mut c_void;
    fn cdl_rdma_close(session: *mut c_void);
    fn cdl_rdma_stop(session: *mut c_void);
    fn cdl_rdma_submit(session: *mut c_void, address: *mut c_void, length: usize,
        expected: u64, request: u64, wide: c_int, message: *mut c_char, message_size: usize) -> c_int;
    fn cdl_rdma_poll(session: *mut c_void, request: *mut u64, message: *mut c_char, message_size: usize) -> c_int;
    fn cdl_rdma_packet_bytes() -> usize;
    fn cdl_rdma_prepare(session: *mut c_void, packet: *mut u8, address: *mut u8, length: usize,
        expected: u64, request: u64, wide: c_int) -> c_int;
    fn cdl_rdma_post_cohort(session: *mut c_void, packets: *mut u8, stride: usize,
        inputs: *const Submission, count: usize) -> c_int;
}

#[derive(Clone, Copy)]
pub struct Configuration<'a> { pub device: &'a str, pub port: u8, pub gid: u8 }

pub(crate) enum Source { Carrier(Remote) }

impl Source {
    fn region(&self) -> (*mut u8, usize) {
        match self { Self::Carrier(carrier) => (carrier.pointer(), 48) }
    }
}

struct Operation { entry: Entry, _source: Source, submitted: Instant }

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Submission {
    pub address: *mut u8, pub length: usize, pub expected: u64, pub request: u64, pub wide: u64,
}

#[derive(Clone, Copy, Default, Serialize)]
struct CohortMetrics {
    cohort_limit: usize, cohort_posts: u64, cohort_requests: u64, cohort_peak: usize,
    cohort_fences: u64, single_posts: u64, preparation_ns: u64,
    cohort_packet_bytes: usize, cohort_input_bytes: usize, cohort_stack_bytes: usize,
    cohort_boundaries: u64, cohort_credit_drains: u64,
}

#[derive(Serialize)]
pub(crate) struct Metrics {
    #[serde(flatten)] jit: crate::subring_jit::Metrics,
    #[serde(flatten)] cohort: CohortMetrics,
}

pub(crate) struct Native {
    session: NonNull<c_void>, _owner: Rc<dyn Any>, pending: BTreeMap<u64, Operation>,
    ready: VecDeque<Entry>, active: bool, peak: usize,
    jit: crate::subring_jit::Cache,
    queued: Vec<Submission>, packets: Vec<core::mem::MaybeUninit<u64>>, stride: usize, cohort: CohortMetrics,
}

impl Native {
    /// # Safety
    /// The retained mapping is coherent registered RAM. Its peers grant the
    /// device exclusive carrier access through the completed response write.
    pub(crate) unsafe fn open(config: Configuration<'_>, base: *mut u8, length: usize,
        owner: Rc<dyn Any>) -> io::Result<Self>
    {
        let device = CString::new(config.device)?;
        let mut error = 0;
        let session = unsafe { cdl_rdma_open(device.as_ptr(), config.port.into(), config.gid.into(),
            base.cast(), length, &mut error) };
        let session = NonNull::new(session).ok_or_else(|| io::Error::from_raw_os_error(error))?;
        Ok(Self { session, _owner: owner, pending: BTreeMap::new(), ready: VecDeque::new(), active: true, peak: 0,
            jit: crate::subring_jit::Cache::new(), queued: Vec::new(), packets: Vec::new(),
            stride: unsafe { cdl_rdma_packet_bytes() }, cohort: CohortMetrics::default() })
    }

    pub(crate) fn credit(&self) -> bool { self.pending.len() < 256 && self.ready.is_empty() }
    pub(crate) fn busy(&self) -> bool { !self.pending.is_empty() || !self.ready.is_empty() }
    pub(crate) fn peak(&self) -> usize { self.peak }
    pub(crate) fn pending(&self) -> usize { self.pending.len() }
    pub(crate) fn specialization(&mut self, enabled: bool) { self.jit.enabled(enabled); }
    pub(crate) fn graph_specialization(&mut self, enabled: bool) { self.jit.graph_enabled(enabled); }
    pub(crate) fn execution(&self) -> Metrics { Metrics { jit: self.jit.metrics(), cohort: self.cohort } }
    pub(crate) fn cohort(&mut self, limit: usize) -> io::Result<()> {
        if limit > 256 { return Err(io::Error::other("Native cohort requires at most 256 requests")); }
        self.flush();
        self.cohort.cohort_limit = limit;
        Ok(())
    }

    pub(crate) fn publish(&mut self) {
        self.cohort.cohort_boundaries += 1;
        self.flush();
    }

    pub(crate) fn drain_credit(&mut self) {
        self.cohort.cohort_credit_drains += 1;
        self.flush();
    }

    fn completion(entry: Entry, status: u64) -> Entry { Entry { arguments: [entry.arguments[2] >> 32, 0, status, 0], ..entry } }

    pub(crate) fn reject(&mut self, entry: Entry, error: io::Error) {
        std::eprintln!("{error}");
        self.ready.push_back(Self::completion(entry, u64::from(error.raw_os_error().unwrap_or(libc::EIO).unsigned_abs())));
    }

    fn stop(&mut self, status: u64) {
        unsafe { cdl_rdma_stop(self.session.as_ptr()); }
        self.active = false;
        self.queued.clear();
        // Queue destruction retires native access before these owners return.
        for (_, operation) in core::mem::take(&mut self.pending) {
            self.ready.push_back(Self::completion(operation.entry, status));
        }
    }

    pub(crate) fn submit(&mut self, entry: Entry, source: Source, expected: u64) {
        if !self.active { self.ready.push_back(Self::completion(entry, libc::ENOTCONN as u64)); return; }
        if self.pending.contains_key(&entry.request) {
            self.stop(libc::EINVAL as u64);
            self.ready.push_back(Self::completion(entry, libc::EINVAL as u64));
            return;
        }
        let (address, length) = source.region();
        let request = entry.request;
        self.pending.insert(request, Operation { entry, _source: source, submitted: Instant::now() });
        self.peak = self.peak.max(self.pending.len());
        let wide = entry.command == crate::subring_device::WIDE_COMPARE;
        if self.cohort.cohort_limit > 0 {
            self.queued.push(Submission { address, length, expected, request, wide: u64::from(wide) });
            if self.queued.len() >= self.cohort.cohort_limit { self.flush(); }
            return;
        }
        let mut message = [0 as c_char; 256];
        let status = unsafe { self.jit.submit(self.session.as_ptr(), address, length, expected, request, wide) }
            .unwrap_or_else(|| unsafe { cdl_rdma_submit(self.session.as_ptr(), address.cast(), length,
                expected, request, i32::from(wide), message.as_mut_ptr(), message.len()) });
        if status != 0 {
            std::eprintln!("RNIC submission: {}: {}", io::Error::from_raw_os_error(status),
                unsafe { CStr::from_ptr(message.as_ptr()) }.to_string_lossy());
            self.stop(u64::from(status.unsigned_abs()));
        } else {
            self.cohort.single_posts += 1;
        }
    }

    pub(crate) fn flush(&mut self) {
        let count = self.queued.len();
        if count == 0 { return; }
        let started = Instant::now();
        let words = count * self.stride / 8;
        if self.packets.len() < words { self.packets.resize_with(words, core::mem::MaybeUninit::uninit); }
        let status = if let Some(status) = unsafe { self.jit.graph(self.session.as_ptr(),
            self.packets.as_mut_ptr().cast(), self.stride, &self.queued) } { status }
        else {
            for index in 0..count {
                let input = self.queued[index];
                let packet = unsafe { self.packets.as_mut_ptr().cast::<u8>().add(index * self.stride) };
                let status = unsafe { self.jit.prepare(self.session.as_ptr(), packet, input.address,
                    input.length, input.expected, input.request, input.wide != 0) }
                    .unwrap_or_else(|| unsafe { cdl_rdma_prepare(self.session.as_ptr(), packet, input.address,
                        input.length, input.expected, input.request, input.wide as c_int) });
                if status != 0 { self.stop(u64::from(status.unsigned_abs())); return; }
            }
            unsafe { cdl_rdma_post_cohort(self.session.as_ptr(), self.packets.as_mut_ptr().cast(),
                self.stride, self.queued.as_ptr(), count) }
        };
        self.cohort.preparation_ns += started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        if status != 0 {
            std::eprintln!("RNIC cohort submission: {}", io::Error::from_raw_os_error(status));
            self.stop(u64::from(status.unsigned_abs()));
            return;
        }
        self.cohort.cohort_posts += 1;
        self.cohort.cohort_requests += count as u64;
        self.cohort.cohort_peak = self.cohort.cohort_peak.max(count);
        self.cohort.cohort_fences += 1 + u64::from(self.queued.iter().any(|input| input.wide != 0));
        self.cohort.cohort_packet_bytes = self.packets.capacity() * core::mem::size_of::<u64>();
        self.cohort.cohort_input_bytes = self.queued.capacity() * core::mem::size_of::<Submission>();
        self.cohort.cohort_stack_bytes = 256 * core::mem::size_of::<usize>();
        self.queued.clear();
    }

    pub(crate) fn poll(&mut self) -> Option<Entry> {
        if let Some(entry) = self.ready.pop_front() { return Some(entry); }
        if self.pending.is_empty() { return None; }
        let mut message = [0 as c_char; 256];
        let mut request = 0;
        let status = unsafe { cdl_rdma_poll(self.session.as_ptr(), &mut request, message.as_mut_ptr(), message.len()) };
        if status == 1 {
            if let Some(operation) = self.pending.remove(&request) {
                // The request's last native source read and write completed.
                return Some(Self::completion(operation.entry, 0));
            }
            self.stop(libc::EIO as u64);
        } else if status < 0 {
            std::eprintln!("RNIC completion: {}", unsafe { CStr::from_ptr(message.as_ptr()) }.to_string_lossy());
            self.stop(u64::from(status.unsigned_abs()));
        } else if self.pending.first_key_value().is_some_and(|(_, operation)| operation.submitted.elapsed() > Duration::from_secs(5)) {
            self.stop(libc::ETIMEDOUT as u64);
        }
        self.ready.pop_front()
    }
}

impl Drop for Native {
    fn drop(&mut self) { unsafe { cdl_rdma_close(self.session.as_ptr()); } }
}
