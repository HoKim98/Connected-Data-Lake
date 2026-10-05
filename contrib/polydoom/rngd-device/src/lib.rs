//! Real Furiosa RNGD PE backend for polydoom over the repo's own driver.
//!
//! [`PeDevice`] brings up one PE group through [`RngdSession`] (the own
//! `furiosa_rngd` kernel module and the own PE bootstrap), reserves one HBM
//! region for everything a polydoom run keeps on the device, loads the
//! polydoom-rngd stub once as a resident task and calls it once per entry.
//!
//! Region (offsets from [`PeDevice::region_base`], laid out by the runner):
//!   `[0, L)`                 guest linear memory: static data, heap, guest
//!                            frames, host area (call block, mailbox,
//!                            arguments, WAD)
//!   `[L, L + 2 MiB)`         PolyASM register file and native stack
//!   `[L + 2 MiB, end)`       lowered entry text (code images), 64 KiB aligned
//! The own bootstrap maps every HBM GiB twice: the identity Device map and
//! the write-back alias at `PA + pe_bootstrap::HBM_WRITE_BACK_ALIAS`, so the
//! region reads and runs through the PE caches wherever the driver places it.
//!
//! Task ABI of the own bootstrap (`polytime-machine-npu`
//! `runtime/pe_bootstrap.rs`):
//!   * `load_task` records the HBM program address and size (at most 1 MiB) for
//!     a task id.
//!   * `run_task(group, task_id, words)` sends a Run frame. The bootstrap
//!     copies the program to PE-local address 0, runs `IC IALLU`, and enters it
//!     at the entry offset with X0 = the launch words (PE-local `0x2a0018`) and
//!     SP = `0xe8000`.
//!   * The task exits through the firmware switch pointer at `[0xfb000 +
//!     0x4fc0]`; status 0 completes the Run, a task exception answers -5
//!     (ESR_EL1 and FAR_EL1 land in PE-local `0x2b00b0` and `0x2b00b8`), a Run
//!     frame outside the task table answers -22.
//!
//! The stub (`polydoom-rngd` `asm/launch.S`, 340 B) calls lowered text that
//! stays in the region, so text size is bounded by the region, and the 1 MiB
//! program window holds the stub alone.

use std::{io, path::PathBuf};

use polydoom_pure::{mailbox::OFF_FRAME_SEQ, protocol::FRAME_BYTES};
use polytime_machine_npu::runtime::{
    ClaimRequest, DeviceBuffer, DeviceClaim, DriverConfig, RngdSession,
    driver::{HBM_BASE, PE_MEMORY_BASE},
    pe_bootstrap,
};

/// The only PE group this backend drives.
const GROUP: usize = 0;
/// Load alignment the resident loader keeps for a program image.
const LOAD_ALIGNMENT: u64 = 256;
/// Every task program copies into a PE-local window of at most this size.
const PROGRAM_LIMIT: usize = 0x10_0000;
/// Size granule of the region.
const REGION_GRANULE: u64 = 2 << 20;
/// Resident task id of the polydoom-rngd stub.
pub const STUB_TASK: u32 = 1;
/// A Run frame carries at most this many launch words.
pub const LAUNCH_WORDS: usize = 122;

/// Call block the stub writes after each entry: native status, R0, R1.
pub const CALL_BLOCK_BYTES: usize = 24;

fn other(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, message.into())
}

/// How to reach one PE and the HBM region a [`PeDevice`] owns.
#[derive(Clone, Debug)]
pub struct DeviceConfig {
    /// Directory holding the own driver's character devices (`/dev/rngd`)
    /// of a card named by `chip`; a lease takes the directory polylogy
    /// reports.
    pub devfs: PathBuf,
    /// Management index of a card the own module serves. `None`
    /// leases one free card through polylogy, which resets it, loads the own
    /// module, binds the card and releases both when the device closes.
    pub chip: Option<u32>,
    /// PE selection mask; `0x01` drives the first PE. On a leased card the
    /// mask counts from the first PE of the leased cluster.
    pub pe_mask: u8,
    /// Signed bootloader image, read and kept as pass-through data: the own
    /// module brings the PE up through the bootstrap upload.
    pub bootloader: PathBuf,
    /// Firmware image, pass-through data like `bootloader`.
    pub firmware: PathBuf,
    /// Region bytes: linear memory + register file and native stack + code
    /// images.
    pub arena_bytes: u64,
    /// Bound on each resident IPC wait, in milliseconds.
    pub timeout_ms: u64,
}

/// How a Run of the stub ended, from the status `run_task` returns. The
/// session reports the bootstrap's reply status and the transport's errno
/// (uring_cmd CQE, ioctl, a short reply) through one
/// `io::Error` code, so -5 and -22 name the PE reply first and a driver or
/// device fault second.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunStatus {
    /// Reply status 0: the stub reached its exit and wrote the call block.
    Completed,
    /// Status -5 (EIO): the PE took a synchronous exception inside the stub
    /// or the lowered body (ESR_EL1/FAR_EL1 in PE-local 0x2b00b0/0x2b00b8),
    /// or the driver completed the Run with -EIO (a device fault leaves
    /// ESR_EL1/FAR_EL1 at their previous values).
    TaskException,
    /// Status -22 (EINVAL): the bootstrap refused the Run frame (task id
    /// outside the table, word count above 122, or no program loaded for the
    /// id), or the driver refused the request.
    Rejected,
    /// Any other reply or transport status (errno), with the driver's text.
    Failed(i32, String),
}

impl RunStatus {
    fn from_result(result: io::Result<()>) -> Self {
        match result {
            Ok(()) => Self::Completed,
            Err(error) => match error.raw_os_error() {
                Some(5) => Self::TaskException,
                Some(22) => Self::Rejected,
                Some(code) => Self::Failed(code, error.to_string()),
                None => Self::Failed(-1, error.to_string()),
            },
        }
    }

    /// `exit` for a completed Run, otherwise the reason the runner prints.
    pub fn reason(&self) -> String {
        match self {
            Self::Completed => "exit".into(),
            Self::TaskException => "task exception or driver EIO (status -5; a PE exception leaves ESR_EL1/FAR_EL1 at PE-local 0x2b00b0/0x2b00b8, a device fault leaves them unchanged)".into(),
            Self::Rejected => "run rejected (status -22: task id, word count or program, or the driver refused the request)".into(),
            Self::Failed(code, text) => format!("run failed (errno {code}: {text})"),
        }
    }
}

/// The call block the stub stores after the lowered body returns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallBlock {
    /// Lowered body's X0: 0 returned, 1 host service trap.
    pub native_status: u64,
    /// PolyASM R0: the entry's i32 answer, or 0xD0 for a host service trap.
    pub r0: u64,
    /// PolyASM R1: the host service record number of a trap.
    pub r1: u64,
}

impl CallBlock {
    pub fn parse(bytes: &[u8; CALL_BLOCK_BYTES]) -> Self {
        let word = |at: usize| {
            u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or([0; 8]))
        };
        Self {
            native_status: word(0),
            r0: word(8),
            r1: word(16),
        }
    }

    /// The entry's answer when the body returned normally.
    pub fn answer(&self) -> Option<i32> {
        (self.native_status == 0).then_some(self.r0 as i32)
    }

    pub fn describe(&self) -> String {
        match self.native_status {
            0 => format!("returned {}", self.r0 as i32),
            1 => format!(
                "host service trap, record {} (R0 {:#x})",
                self.r1, self.r0
            ),
            other => format!(
                "native status {other}, R0 {:#x}, R1 {:#x}",
                self.r0, self.r1
            ),
        }
    }
}

/// One session on a card a polylogy lease grants, narrowed to `pe_mask`
/// counted from the first PE of the leased cluster. The session holds the
/// lease and releases it when it closes.
fn leased(pe_mask: u8) -> io::Result<RngdSession> {
    let claim = DeviceClaim::acquire(ClaimRequest { chips: 1, clusters_per_chip: 1 })?;
    let function = claim.functions().first().ok_or_else(|| other("polylogy lease grants zero RNGD cards"))?;
    let cluster = function.pe_mask;
    let mask = pe_mask.checked_shl(cluster.trailing_zeros()).unwrap_or(0) & cluster;
    if mask == 0 {
        return Err(other(format!("PE mask {pe_mask:#04x} lies outside the leased cluster {cluster:#04x}")));
    }
    let mut driver = DriverConfig::default();
    driver.devfs = claim.devfs().to_path_buf();
    driver.chip = function.chip;
    driver.pe_mask = mask;
    eprintln!("polydoom-rngd: lease {} card {} chip {} PE mask {mask:#04x}", claim.lease().id, function.address,
        function.chip);
    let mut session = RngdSession::open(driver)?;
    session.retain_claim(claim);
    Ok(session)
}

/// A brought-up PE with one GiB-aligned HBM region and the resident stub.
pub struct PeDevice {
    session: RngdSession,
    /// Allocation that holds the region (one GiB of slack for alignment).
    _reserve: DeviceBuffer,
    region_base: u64,
    region_bytes: u64,
    stub: Option<DeviceBuffer>,
    runs: u64,
    bootloader: Vec<u8>,
    firmware: Vec<u8>,
}

impl PeDevice {
    /// Brings up the PE group with the own bootstrap, initializes the
    /// resident runtime and reserves the region. The
    /// secure-boot pair named by `config` is read and kept as pass-through
    /// data ([`PeDevice::bootloader`], [`PeDevice::firmware`]); the bring-up
    /// itself runs through the bootstrap upload.
    pub fn open(config: DeviceConfig) -> io::Result<Self> {
        let bootloader = std::fs::read(&config.bootloader)?;
        let firmware = std::fs::read(&config.firmware)?;
        let region_bytes = config.arena_bytes.next_multiple_of(REGION_GRANULE);

        let mut session = match config.chip {
            Some(chip) => {
                let mut driver = DriverConfig::default();
                driver.devfs = config.devfs;
                driver.chip = chip;
                driver.pe_mask = config.pe_mask;
                RngdSession::open(driver)?
            }
            None => leased(config.pe_mask)?,
        };
        session.configure_window()?;
        let image = pe_bootstrap::emit_image().map_err(other)?;
        session.upload_bootstrap(&image)?;
        // Node open starts the PE and runs INIT with the default bound.
        session.start_pe()?;
        session.init_runtime(GROUP, config.timeout_ms)?;
        let reserve = session.allocate(region_bytes, REGION_GRANULE)?;
        let region_base = reserve.address;
        Ok(Self {
            session,
            _reserve: reserve,
            region_base,
            region_bytes,
            stub: None,
            runs: 0,
            bootloader,
            firmware,
        })
    }

    /// PE physical address of region byte 0 (2 MiB aligned, inside the
    /// identity-mapped HBM window at `0xc0_0000_0000`).
    pub fn region_base(&self) -> u64 {
        self.region_base
    }

    pub fn region_bytes(&self) -> u64 {
        self.region_bytes
    }

    pub fn bootloader(&self) -> &[u8] {
        &self.bootloader
    }

    pub fn firmware(&self) -> &[u8] {
        &self.firmware
    }

    /// Stub Runs since open.
    pub fn runs(&self) -> u64 {
        self.runs
    }

    fn span(&self, offset: u64, len: u64) -> io::Result<u64> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| other("region span overflow"))?;
        if end > self.region_bytes {
            return Err(other(format!(
                "region span {offset:#x}+{len:#x} leaves the region of {:#x}",
                self.region_bytes
            )));
        }
        Ok(self.region_base + offset)
    }

    /// Copies host bytes into the region at `offset` (PDMA, 32 MiB chunks):
    /// static data, heap zero fill, host area, code images.
    pub fn write_linear(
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

    /// Reads region bytes at `offset` (PDMA).
    pub fn read_linear(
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

    /// Loads the stub (position independent, at most 1 MiB) once as
    /// resident task [`STUB_TASK`], entered at byte 0.
    pub fn load_stub(&mut self, program: &[u8]) -> io::Result<()> {
        if self.stub.is_some() {
            return Err(other("the stub is already resident"));
        }
        if program.is_empty() || program.len() > PROGRAM_LIMIT {
            return Err(other("the stub leaves the 1 MiB PE-local window"));
        }
        let buffer = self
            .session
            .allocate(program.len() as u64, LOAD_ALIGNMENT)?;
        self.session.upload(buffer.address, program)?;
        self.session.load_task(
            GROUP,
            STUB_TASK,
            buffer.address,
            program.len() as u32,
            0,
        )?;
        self.stub = Some(buffer);
        Ok(())
    }

    /// Runs the resident stub with `words` as its launch words and waits for
    /// the bootstrap's reply.
    pub fn call(&mut self, words: &[u64]) -> RunStatus {
        if self.stub.is_none() {
            return RunStatus::Failed(-1, "call precedes load_stub".into());
        }
        if words.len() > LAUNCH_WORDS {
            return RunStatus::Rejected;
        }
        self.runs += 1;
        RunStatus::from_result(self.session.run_task(GROUP, STUB_TASK, words))
    }

    /// Reads the call block at region offset `offset`.
    pub fn read_call_block(&mut self, offset: u64) -> io::Result<CallBlock> {
        let mut bytes = [0_u8; CALL_BLOCK_BYTES];
        self.read_linear(offset, &mut bytes)?;
        Ok(CallBlock::parse(&bytes))
    }

    /// Reads the `RUN/frame` image (65,032 B: seq, gametic, palette,
    /// indices) of the mailbox at region offset `mailbox` in one PDMA.
    pub fn read_frame(
        &mut self,
        mailbox: u64,
        out: &mut [u8; FRAME_BYTES],
    ) -> io::Result<()> {
        self.read_linear(mailbox + OFF_FRAME_SEQ as u64, out)
    }
}

/// HBM base of the PE address map.
pub const fn hbm_base() -> u64 {
    HBM_BASE
}

/// First HBM address the own driver hands to resident allocations.
pub const fn pe_memory_base() -> u64 {
    PE_MEMORY_BASE
}
