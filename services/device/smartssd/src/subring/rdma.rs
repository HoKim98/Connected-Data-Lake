//! Reliable connected SEND/RECV queues retaining the shared arena's pages.

use super::Arena;
use alloc::boxed::Box;
use core::{mem, ptr};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read},
};

#[allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code
)]
mod abi {
    include!(concat!(env!("OUT_DIR"), "/rdma.rs"));
}

#[derive(Clone, Copy, Debug)]
pub struct Address {
    pub gid: [u8; 16],
    pub queue: u32,
    pub sequence: u32,
    pub mtu: u32,
    pub lid: u16,
}

struct State {
    context: *mut abi::ibv_context,
    domain: *mut abi::ibv_pd,
    completion: *mut abi::ibv_cq,
    queue: *mut abi::ibv_qp,
    memory: *mut abi::ibv_mr,
    arena: Arena,
    address: Address,
    port: u8,
    gid_index: u8,
    connected: bool,
}

/// A private RNIC queue and local-write registration. Remote memory access
/// stays disabled; each receive grants the RNIC one submitted payload extent.
pub struct Queue {
    state: Option<Box<State>>,
}

pub(super) struct Completion {
    pub request: u64,
    pub status: u32,
    pub vendor: u32,
    pub bytes: u32,
}

fn result(code: i32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.abs()))
    }
}

fn present<T>(pointer: *mut T) -> io::Result<*mut T> {
    if pointer.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(pointer)
    }
}

impl State {
    fn stop(&mut self) -> io::Result<()> {
        if !self.queue.is_null() {
            // SAFETY: Queue destruction joins the device's access before the
            // caller returns any outstanding frame to the shared allocator.
            result(unsafe { abi::ibv_destroy_qp(self.queue) })?;
            self.queue = ptr::null_mut();
        }
        self.connected = false;
        Ok(())
    }

    fn release(&mut self) -> io::Result<()> {
        self.stop()?;
        unsafe {
            if !self.memory.is_null() {
                result(abi::ibv_dereg_mr(self.memory))?;
                self.memory = ptr::null_mut();
            }
            if !self.completion.is_null() {
                result(abi::ibv_destroy_cq(self.completion))?;
                self.completion = ptr::null_mut();
            }
            if !self.domain.is_null() {
                result(abi::ibv_dealloc_pd(self.domain))?;
                self.domain = ptr::null_mut();
            }
            if !self.context.is_null() {
                result(abi::ibv_close_device(self.context))?;
                self.context = ptr::null_mut();
            }
        }
        Ok(())
    }
}

impl Queue {
    pub fn open(
        arena: Arena,
        device: &str,
        port: u8,
        gid_index: u8,
        capacity: u32,
    ) -> io::Result<Self> {
        let (base, length) =
            arena.region().ok_or(io::ErrorKind::InvalidInput)?;
        let entries = capacity
            .checked_mul(2)
            .filter(|value| *value <= i32::MAX as u32)
            .ok_or(io::ErrorKind::InvalidInput)?;
        if port == 0 || capacity == 0 || length == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let name = CString::new(device)?;
        let mut sequence = [0u8; 4];
        File::open("/dev/urandom")?.read_exact(&mut sequence)?;
        let mut owner = Self {
            state: Some(Box::new(State {
                context: ptr::null_mut(),
                domain: ptr::null_mut(),
                completion: ptr::null_mut(),
                queue: ptr::null_mut(),
                memory: ptr::null_mut(),
                arena,
                address: Address {
                    gid: [0; 16],
                    queue: 0,
                    sequence: u32::from_ne_bytes(sequence) & 0xff_ffff,
                    mtu: 0,
                    lid: 0,
                },
                port,
                gid_index,
                connected: false,
            })),
        };
        let state = owner.state.as_mut().unwrap();
        // SAFETY: Each newly acquired resource immediately belongs to owner.
        // Public verbs declarations and layouts come from the selected ABI.
        unsafe {
            let mut count = 0;
            let devices = present(abi::ibv_get_device_list(&mut count))?;
            for index in 0..count {
                let device = *devices.add(index as usize);
                if CStr::from_ptr(abi::ibv_get_device_name(device))
                    == name.as_c_str()
                {
                    state.context = abi::ibv_open_device(device);
                    break;
                }
            }
            abi::ibv_free_device_list(devices);
            if state.context.is_null() {
                return Err(io::ErrorKind::NotFound.into());
            }
            let mut attributes: abi::ibv_port_attr = mem::zeroed();
            result(abi::ibv_query_port(
                state.context,
                port,
                (&mut attributes as *mut abi::ibv_port_attr).cast(),
            ))?;
            if attributes.state != abi::IBV_PORT_ACTIVE
                || i32::from(gid_index) >= attributes.gid_tbl_len
            {
                return Err(io::ErrorKind::NotConnected.into());
            }
            let mut gid: abi::ibv_gid = mem::zeroed();
            result(abi::ibv_query_gid(
                state.context,
                port,
                i32::from(gid_index),
                &mut gid,
            ))?;
            state.address.gid = gid.raw;
            state.address.mtu = attributes.active_mtu;
            state.address.lid = attributes.lid;
            state.domain = present(abi::ibv_alloc_pd(state.context))?;
            state.completion = present(abi::ibv_create_cq(
                state.context,
                entries as i32,
                ptr::null_mut(),
                ptr::null_mut(),
                0,
            ))?;
            state.memory = present(abi::ibv_reg_mr(
                state.domain,
                base.cast(),
                length,
                abi::IBV_ACCESS_LOCAL_WRITE as i32,
            ))?;
            let mut init: abi::ibv_qp_init_attr = mem::zeroed();
            init.send_cq = state.completion;
            init.recv_cq = state.completion;
            init.qp_type = abi::IBV_QPT_RC;
            init.cap.max_send_wr = capacity;
            init.cap.max_recv_wr = capacity;
            init.cap.max_send_sge = 1;
            init.cap.max_recv_sge = 1;
            state.queue = present(abi::ibv_create_qp(state.domain, &mut init))?;
            state.address.queue = (*state.queue).qp_num;
            let mut attr: abi::ibv_qp_attr = mem::zeroed();
            attr.qp_state = abi::IBV_QPS_INIT;
            attr.port_num = port;
            result(abi::ibv_modify_qp(
                state.queue,
                &mut attr,
                (abi::IBV_QP_STATE
                    | abi::IBV_QP_PORT
                    | abi::IBV_QP_PKEY_INDEX
                    | abi::IBV_QP_ACCESS_FLAGS) as i32,
            ))?;
        }
        Ok(owner)
    }

    pub fn address(&self) -> Address {
        self.state.as_ref().unwrap().address
    }

    pub fn connect(&mut self, remote: Address) -> io::Result<()> {
        let state = self.state.as_mut().unwrap();
        if state.connected
            || state.queue.is_null()
            || remote.queue == 0
            || remote.queue > 0xff_ffff
            || remote.sequence > 0xff_ffff
            || !(1..=5).contains(&remote.mtu)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        unsafe {
            let mut attr: abi::ibv_qp_attr = mem::zeroed();
            attr.qp_state = abi::IBV_QPS_RTR;
            attr.path_mtu = state.address.mtu.min(remote.mtu);
            attr.dest_qp_num = remote.queue;
            attr.rq_psn = remote.sequence;
            attr.min_rnr_timer = 12;
            attr.ah_attr.is_global = 1;
            attr.ah_attr.port_num = state.port;
            attr.ah_attr.dlid = remote.lid;
            attr.ah_attr.grh.dgid.raw = remote.gid;
            attr.ah_attr.grh.sgid_index = state.gid_index;
            attr.ah_attr.grh.hop_limit = 64;
            result(abi::ibv_modify_qp(
                state.queue,
                &mut attr,
                (abi::IBV_QP_STATE
                    | abi::IBV_QP_AV
                    | abi::IBV_QP_PATH_MTU
                    | abi::IBV_QP_DEST_QPN
                    | abi::IBV_QP_RQ_PSN
                    | abi::IBV_QP_MAX_DEST_RD_ATOMIC
                    | abi::IBV_QP_MIN_RNR_TIMER) as i32,
            ))?;
            attr.qp_state = abi::IBV_QPS_RTS;
            attr.sq_psn = state.address.sequence;
            attr.timeout = 14;
            attr.retry_cnt = 3;
            attr.rnr_retry = 3;
            result(abi::ibv_modify_qp(
                state.queue,
                &mut attr,
                (abi::IBV_QP_STATE
                    | abi::IBV_QP_SQ_PSN
                    | abi::IBV_QP_TIMEOUT
                    | abi::IBV_QP_RETRY_CNT
                    | abi::IBV_QP_RNR_RETRY
                    | abi::IBV_QP_MAX_QP_RD_ATOMIC) as i32,
            ))?;
        }
        state.connected = true;
        Ok(())
    }

    pub(super) fn belongs_to(&self, arena: &Arena) -> bool {
        let state = self.state.as_ref().unwrap();
        state.arena.id() == arena.id() && state.arena.region() == arena.region()
    }

    pub(super) unsafe fn post(
        &mut self,
        request: u64,
        address: *mut u8,
        length: u32,
        receive: bool,
    ) -> io::Result<()> {
        let state = self.state.as_mut().unwrap();
        if !state.connected {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let (base, bytes) = state.arena.region().unwrap();
        let offset = address
            .addr()
            .checked_sub(base.addr())
            .ok_or(io::ErrorKind::InvalidInput)?;
        if offset
            .checked_add(length as usize)
            .is_none_or(|end| end > bytes)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: The driver retains exclusive payload ownership through WC
        // or successful QP destruction. SEND uses one SGE and zero inline data.
        unsafe {
            let mut data = abi::ibv_sge {
                addr: address.expose_provenance() as u64,
                length,
                lkey: (*state.memory).lkey,
            };
            if receive {
                let mut wr: abi::ibv_recv_wr = mem::zeroed();
                wr.wr_id = request;
                wr.sg_list = &mut data;
                wr.num_sge = 1;
                let mut failed = ptr::null_mut();
                let post = (*state.context)
                    .ops
                    .post_recv
                    .ok_or(io::ErrorKind::Unsupported)?;
                result(post(state.queue, &mut wr, &mut failed))
            } else {
                let mut wr: abi::ibv_send_wr = mem::zeroed();
                wr.wr_id = request;
                wr.sg_list = &mut data;
                wr.num_sge = 1;
                wr.opcode = abi::IBV_WR_SEND;
                wr.send_flags = abi::IBV_SEND_SIGNALED;
                let mut failed = ptr::null_mut();
                let post = (*state.context)
                    .ops
                    .post_send
                    .ok_or(io::ErrorKind::Unsupported)?;
                result(post(state.queue, &mut wr, &mut failed))
            }
        }
    }

    pub(super) fn poll(&mut self) -> io::Result<Option<Completion>> {
        let state = self.state.as_mut().unwrap();
        unsafe {
            let mut wc: abi::ibv_wc = mem::zeroed();
            let poll = (*state.context)
                .ops
                .poll_cq
                .ok_or(io::ErrorKind::Unsupported)?;
            match poll(state.completion, 1, &mut wc) {
                0 => Ok(None),
                1 => Ok(Some(Completion {
                    request: wc.wr_id,
                    status: wc.status,
                    vendor: wc.vendor_err,
                    bytes: wc.byte_len,
                })),
                _ => Err(io::Error::other("RNIC completion queue")),
            }
        }
    }

    pub(super) fn stop(&mut self) -> io::Result<()> {
        self.state.as_mut().unwrap().stop()
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        if let Some(mut state) = self.state.take() {
            if state.release().is_err() {
                // Retain registrations and arena when the device keeps an
                // owner. The driver also retains outstanding frame references.
                mem::forget(state);
            }
        }
    }
}
