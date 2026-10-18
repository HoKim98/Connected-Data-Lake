use alloc::{collections::{BTreeMap, VecDeque}, rc::Rc};
use core::{any::Any, ffi::{c_char, c_int, c_uint, c_void}, ptr::NonNull};
use std::{ffi::{CStr, CString}, io, time::{Duration, Instant}};
use crate::{subring::Entry, subring_carrier::Remote};

unsafe extern "C" {
    fn cdl_rdma_open(device: *const c_char, port: c_uint, gid: c_int,
        base: *mut c_void, length: usize, error: *mut c_int) -> *mut c_void;
    fn cdl_rdma_close(session: *mut c_void);
    fn cdl_rdma_stop(session: *mut c_void);
    fn cdl_rdma_submit(session: *mut c_void, address: *mut c_void, length: usize,
        expected: u64, request: u64, wide: c_int, message: *mut c_char, message_size: usize) -> c_int;
    fn cdl_rdma_poll(session: *mut c_void, request: *mut u64, message: *mut c_char, message_size: usize) -> c_int;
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

pub(crate) struct Native {
    session: NonNull<c_void>, _owner: Rc<dyn Any>, pending: BTreeMap<u64, Operation>,
    ready: VecDeque<Entry>, active: bool, peak: usize,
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
        Ok(Self { session, _owner: owner, pending: BTreeMap::new(), ready: VecDeque::new(), active: true, peak: 0 })
    }

    pub(crate) fn credit(&self) -> bool { self.pending.len() < 256 && self.ready.is_empty() }
    pub(crate) fn busy(&self) -> bool { !self.pending.is_empty() || !self.ready.is_empty() }
    pub(crate) fn peak(&self) -> usize { self.peak }
    pub(crate) fn pending(&self) -> usize { self.pending.len() }

    fn completion(entry: Entry, status: u64) -> Entry { Entry { arguments: [entry.arguments[2] >> 32, 0, status, 0], ..entry } }

    pub(crate) fn reject(&mut self, entry: Entry, error: io::Error) {
        std::eprintln!("{error}");
        self.ready.push_back(Self::completion(entry, u64::from(error.raw_os_error().unwrap_or(libc::EIO).unsigned_abs())));
    }

    fn stop(&mut self, status: u64) {
        unsafe { cdl_rdma_stop(self.session.as_ptr()); }
        self.active = false;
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
        let mut message = [0 as c_char; 256];
        let status = unsafe { cdl_rdma_submit(self.session.as_ptr(), address.cast(), length,
            expected, request, i32::from(entry.command == crate::subring_device::WIDE_COMPARE), message.as_mut_ptr(), message.len()) };
        if status != 0 {
            std::eprintln!("RNIC submission: {}: {}", io::Error::from_raw_os_error(status),
                unsafe { CStr::from_ptr(message.as_ptr()) }.to_string_lossy());
            self.stop(u64::from(status.unsigned_abs()));
        }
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
