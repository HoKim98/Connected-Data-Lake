//! Linear-class residency: one claimed PE holding a guest's whole linear
//! block, the page log, the register file and native stack, the lowered text
//! and the resident launcher.
//!
//! Region (offsets from [`LinearResident::region_base`], laid out by the
//! caller): guest block, page log, register file and native stack, text,
//! written-granule list, call block and upload list. The own bootstrap maps
//! every HBM GiB twice, the identity Device map and the write-back alias at
//! `PA + pe_bootstrap::HBM_WRITE_BACK_ALIAS`, so the launcher and the body
//! reach the region through the PE caches. The launcher runs as resident
//! task [`LinearResident::TASK`] on one PE of the claimed cluster.

use std::io;

use super::{
    DeviceBuffer, DmaDirection, DmaTransfer, DriverConfig, RngdSession,
    backend, pe_bootstrap,
};
use crate::consts::runtime::linear::{
    GROUP, LOAD_ALIGNMENT, REGION_ALIGNMENT, SCATTER_BATCH, ZERO_CHUNK,
};

/// A claimed PE with one HBM region and the resident launcher.
pub(crate) struct LinearResident {
    session: RngdSession,
    /// The polylogy graph vertex of the leased card.
    vertex: Option<String>,
    _reserve: DeviceBuffer,
    region_base: u64,
    region_bytes: u64,
    launcher: Option<DeviceBuffer>,
}

impl LinearResident {
    /// Resident task id of the launcher.
    pub(crate) const TASK: u32 = 1;

    /// Takes one RNGD card with one free PE cluster through a plan and its
    /// deployment, starts the cluster's lowest PE with the own bootstrap and
    /// reserves `region_bytes` of HBM.
    pub(crate) fn open(region_bytes: u64, timeout_ms: u64) -> io::Result<Self> {
        let (sessions, group, _) =
            backend::sessions(1, 1, region_bytes, &DriverConfig::default(), 1)?;
        let mut session = sessions.into_iter().next().ok_or_else(|| {
            io::Error::other("the deployment needs one RNGD function")
        })?;
        let vertex = group
            .devices
            .iter()
            .min_by_key(|device| device.ordinal)
            .map(|device| device.id.clone());
        session.configure_window()?;
        let image = pe_bootstrap::emit_image().map_err(io::Error::other)?;
        session.upload_bootstrap(&image)?;
        session.start_pe()?;
        session.init_runtime(GROUP, timeout_ms)?;
        let reserve = session
            .allocate(region_bytes + REGION_ALIGNMENT, REGION_ALIGNMENT)?;
        let region_base = reserve.address.next_multiple_of(REGION_ALIGNMENT);
        Ok(Self {
            session,
            vertex,
            _reserve: reserve,
            region_base,
            region_bytes,
            launcher: None,
        })
    }

    /// The polylogy graph vertex of the leased card.
    pub(crate) fn vertex(&self) -> Option<&str> {
        self.vertex.as_deref()
    }

    /// PE physical address of region byte 0.
    pub(crate) fn region_base(&self) -> u64 {
        self.region_base
    }

    fn span(&self, offset: u64, len: u64) -> io::Result<u64> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::other("region span overflow"))?;
        if end > self.region_bytes {
            return Err(io::Error::other(format!(
                "region span {offset:#x}+{len:#x} leaves the region of {:#x}",
                self.region_bytes
            )));
        }
        Ok(self.region_base + offset)
    }

    /// Writes zeros over `[offset, offset + len)`.
    pub(crate) fn zero(&mut self, offset: u64, len: u64) -> io::Result<()> {
        let zeros = vec![0_u8; ZERO_CHUNK.min(len as usize)];
        let mut done = 0_u64;
        while done < len {
            let amount = (len - done).min(zeros.len() as u64) as usize;
            self.upload(offset + done, &zeros[..amount])?;
            done += amount as u64;
        }
        Ok(())
    }

    pub(crate) fn upload(
        &mut self,
        offset: u64,
        bytes: &[u8],
    ) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let address = self.span(offset, bytes.len() as u64)?;
        self.session.upload(address, bytes)
    }

    pub(crate) fn download(
        &mut self,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let address = self.span(offset, out.len() as u64)?;
        self.session.download(address, out)
    }

    /// Host bytes to region offsets, many transfers per PDMA submission.
    ///
    /// # Safety
    /// Each `(host, offset, len)` source stays readable through the call.
    pub(crate) unsafe fn upload_runs(
        &mut self,
        runs: &[(*const u8, u64, u64)],
    ) -> io::Result<()> {
        unsafe {
            self.scatter(
                DmaDirection::HostToDevice,
                runs.iter()
                    .map(|&(host, offset, len)| (host as u64, offset, len))
                    .collect(),
            )
        }
    }

    /// Region offsets to host bytes, many transfers per PDMA submission.
    ///
    /// # Safety
    /// Each `(host, offset, len)` destination stays writable and unaliased
    /// through the call.
    pub(crate) unsafe fn download_runs(
        &mut self,
        runs: &[(*mut u8, u64, u64)],
    ) -> io::Result<()> {
        unsafe {
            self.scatter(
                DmaDirection::DeviceToHost,
                runs.iter()
                    .map(|&(host, offset, len)| (host as u64, offset, len))
                    .collect(),
            )
        }
    }

    unsafe fn scatter(
        &mut self,
        direction: DmaDirection,
        runs: Vec<(u64, u64, u64)>,
    ) -> io::Result<()> {
        let mut transfers = Vec::with_capacity(runs.len().min(SCATTER_BATCH));
        for (host, offset, len) in runs {
            if len == 0 {
                continue;
            }
            let device =
                self.session.dma_address(self.span(offset, len)?, len)?;
            transfers.push(match direction {
                DmaDirection::HostToDevice => DmaTransfer {
                    src: host,
                    dst: device,
                    len,
                },
                _ => DmaTransfer {
                    src: device,
                    dst: host,
                    len,
                },
            });
            if transfers.len() == SCATTER_BATCH {
                unsafe {
                    self.session.scatter(0, direction, &transfers)?;
                }
                transfers.clear();
            }
        }
        unsafe { self.session.scatter(0, direction, &transfers) }
    }

    /// Loads the launcher (at most 1 MiB) once as resident task
    /// [`Self::TASK`], entered at byte 0.
    pub(crate) fn load_launcher(&mut self, program: &[u8]) -> io::Result<()> {
        let buffer = self
            .session
            .allocate(program.len() as u64, LOAD_ALIGNMENT)?;
        self.session.upload(buffer.address, program)?;
        self.session.load_task(
            GROUP,
            Self::TASK,
            buffer.address,
            program.len() as u32,
            0,
        )?;
        self.launcher = Some(buffer);
        Ok(())
    }

    /// Runs the launcher with `words` and waits for the bootstrap's reply.
    /// Reply status -5 names a PE exception or a device fault.
    pub(crate) fn call(&mut self, words: &[u64]) -> io::Result<()> {
        if self.launcher.is_none() {
            return Err(io::Error::other("a call needs the loaded launcher"));
        }
        self.session.run_task(GROUP, Self::TASK, words)
    }
}
