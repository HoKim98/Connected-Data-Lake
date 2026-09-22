//! Owned, synchronous RNGD PE0 inference session for the 2026.3.1 Linux driver.
//! Uses the driver's io_uring IPC and wasm-direct-core's synchronous ioctl.
//! Signed bootstrap/firmware images are external, hash-pinned inputs.
use super::{
    dot,
    image::{Chunk, Image},
    model, pcie, pcie_mapping, queue, transport, virt,
};
use crate::{Error, Result};
use io_uring::{
    IoUring,
    opcode::UringCmd16,
    types::{Fd, SubmitArgs, Timespec},
};
use std::{
    fs::{File, OpenOptions},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::Duration,
};
use wasm_direct_core::edma::blocking::ioctl::ioctl_unchecked;

pub const FIRMWARE_SHA256: &str =
    "f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486";
pub const BOOTLOADER_SHA256: &str =
    "b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543";
const NETWORK: model::Mlp16x8x8 = model::Mlp16x8x8 {
    input: 0xc010300000,
    output: 0xc010400000,
    preactivation: 0xc010500000,
    hidden: 0xc010500020,
    first_weights: 0xc010600000,
    second_weights: 0xc010700000,
};

#[repr(C, packed)]
struct Firmware {
    pes: u32,
    size: u32,
    data: u64,
}
#[repr(C, packed)]
struct Window {
    kind: u8,
    pes: u8,
    base: u64,
    size: u64,
}
#[repr(C, packed)]
struct Dma {
    source: u64,
    destination: u64,
    size: u32,
    flags: u32,
}

/// One exclusive chip reservation and initialized PE0. Reuse the session for
/// successive inputs; each launch waits for a matching successful response.
/// Only directly generated crate tasks are exposed through this safe API.
/// A failed IPC poisons the session: no later launch may reuse device buffers.
pub struct Session {
    ring: IoUring,
    pe: File,
    upload: File,
    download: File,
    _reservation: File,
    path: PathBuf,
    timeout: Duration,
    poisoned: bool,
    next_token: u64,
}

impl Session {
    /// Stream a row-major BF16 matrix through bounded native DPE task chunks.
    /// This correctness schedule keeps FP32 partial sums on device and avoids
    /// materializing the entire expanded weight layout or generated program.
    pub fn matvec_large(
        &mut self,
        input: &[u16],
        weights: &[u16],
        outputs: usize,
    ) -> Result<Vec<f32>> {
        use super::tensor::{INPUT, TENSORS, WEIGHTS};
        if input.is_empty()
            || input.len() > 32768
            || outputs == 0
            || outputs > 262144
            || input.len().checked_mul(outputs) != Some(weights.len())
            || input.iter().chain(weights).any(|v| v & 0x7f80 == 0x7f80)
        {
            return Err(Error::Invalid("invalid streaming BF16 matrix"));
        }
        let mut input_bytes: Vec<u8> =
            input.iter().flat_map(|v| v.to_le_bytes()).collect();
        input_bytes.resize(input.len().div_ceil(16) * 32, 0);
        self.write(INPUT, &input_bytes)?;
        let mut output_bytes = vec![0; outputs * 32];
        self.write(TENSORS, &output_bytes)?;
        let mut code = Vec::with_capacity(64 * 3584);
        let mut packed = Vec::with_capacity(64 * 2048);
        for row in 0..outputs {
            for block in 0..input.len().div_ceil(16) {
                let mut values = [0_u16; 16];
                let start = block * 16;
                let end = (start + 16).min(input.len());
                values[..end - start].copy_from_slice(
                    &weights
                        [row * input.len() + start..row * input.len() + end],
                );
                if values.iter().all(|v| v & 0x7fff == 0) {
                    continue;
                }
                let mut physical = [0_u8; 32];
                for (p, out) in
                    physical.as_chunks_mut::<2>().0.iter_mut().enumerate()
                {
                    out.copy_from_slice(
                        &values[p / 2 + 8 * (p % 2)].to_le_bytes(),
                    );
                }
                let offset = packed.len();
                packed.resize(offset + 2048, 0);
                for slice in (0..64).step_by(2) {
                    packed[offset + slice * 32..offset + slice * 32 + 32]
                        .copy_from_slice(&physical);
                }
                let task = dot::scalar_task(
                    INPUT + u64::try_from(block * 32).expect("input bound"),
                    WEIGHTS + u64::try_from(offset).expect("chunk bound"),
                    TENSORS + u64::try_from(row * 32).expect("output bound"),
                )?;
                if !code.is_empty() {
                    let start = code.len() - 3584;
                    model::link(&mut code[start..], dot::EXIT_OFFSET, 3584);
                }
                code.extend_from_slice(&task);
                if code.len() == 64 * 3584 {
                    self.write(WEIGHTS, &packed)?;
                    self.launch(&code)?;
                    code.clear();
                    packed.clear();
                }
            }
        }
        if !code.is_empty() {
            self.write(WEIGHTS, &packed)?;
            self.launch(&code)?;
        }
        self.read(TENSORS, &mut output_bytes)?;
        Ok(output_bytes
            .as_chunks::<32>()
            .0
            .iter()
            .map(|v| f32::from_le_bytes(v[..4].try_into().expect("FP32")))
            .collect())
    }

    /// Convert FP32 vectors to BF16 using the native commit engine. Rounded
    /// activation values are produced on RNGD, not by a host math fallback.
    pub fn to_bf16(&mut self, input: &[f32]) -> Result<Vec<u16>> {
        if input.is_empty() || input.len() > 262144 {
            return Err(Error::Invalid("invalid BF16 conversion length"));
        }
        let source = 0xc010300000;
        let destination = 0xc010800000;
        let mut bytes: Vec<u8> =
            input.iter().flat_map(|v| v.to_le_bytes()).collect();
        bytes.resize(input.len().div_ceil(8) * 32, 0);
        self.write(source, &bytes)?;
        let mut output = vec![0; bytes.len()];
        self.write(destination, &output)?;
        let mut code = Vec::with_capacity(128 * 1792);
        for block in 0..input.len().div_ceil(8) {
            let offset = u64::try_from(block * 32).expect("conversion bound");
            let mut task = super::task::relu_bf16_8(
                source + offset,
                destination + offset,
            )?;
            task[1024 + 0x100] = 1;
            if !code.is_empty() {
                let start = code.len() - 1792;
                model::link(&mut code[start..], 0x1e0, 1792);
            }
            code.extend_from_slice(&task);
            if code.len() == 128 * 1792 {
                self.launch(&code)?;
                code.clear();
            }
        }
        if !code.is_empty() {
            self.launch(&code)?;
        }
        self.read(destination, &mut output)?;
        let mut result = Vec::with_capacity(input.len());
        for block in output.as_chunks::<32>().0.iter() {
            for bytes in block[..16].as_chunks::<2>().0 {
                result.push(u16::from_le_bytes(*bytes));
            }
        }
        result.truncate(input.len());
        Ok(result)
    }

    /// The high and low brain float terms of one float vector. The high term
    /// is the nearest brain float, and the low term is the nearest brain
    /// float of the remainder, so the pair carries sixteen activation
    /// mantissa bits into a contraction. The difference runs on the
    /// floating-point cluster, so the split stays on the accelerator.
    pub fn split_bf16(&mut self, input: &[f32]) -> Result<(Vec<u16>, Vec<u16>)> {
        let high = self.to_bf16(input)?;
        if high.len() != input.len() {
            return Err(Error::Invalid("a brain float split changes length"));
        }
        let half = input.len();
        let mut joined = Vec::with_capacity(half * 2);
        joined.extend_from_slice(input);
        joined.extend(
            high.iter().map(|bits| f32::from_bits(u32::from(*bits) << 16)),
        );
        let mut program = super::compute::Program::new();
        let mut values = Vec::with_capacity(joined.len());
        for _ in &joined {
            values.push(program.input()?);
        }
        let mut outputs = Vec::with_capacity(half);
        for index in 0..half {
            outputs.push(program.binary(
                values[index],
                values[half + index],
                super::compute::Binary::Subtract,
            )?);
        }
        program.outputs(&outputs)?;
        let residue = self.run_program(&program, &joined)?;
        let low = self.to_bf16(&residue)?;
        Ok((high, low))
    }

    /// Execute a direct FP32 graph with all intermediate arithmetic on RNGD.
    pub fn run_program(
        &mut self,
        program: &super::compute::Program,
        inputs: &[f32],
    ) -> Result<Vec<f32>> {
        let mut bytes = program.initial_bytes(inputs)?;
        if bytes.is_empty() {
            return Err(Error::Invalid("empty FP program"));
        }
        self.write(super::compute::ARENA, &bytes)?;
        for chunk in program.chunks() {
            self.launch(chunk)?;
        }
        self.read(super::compute::ARENA, &mut bytes)?;
        program.decode_outputs(&bytes)
    }

    /// Verify image hashes, require a healthy idle RNGD, reserve it, and boot
    /// the pinned firmware. Does not rebind PCI devices or invoke a compiler.
    /// The timeout bounds each IPC wait (boot, initialize and launch).
    pub fn open(
        chip: u8,
        bootloader: &[u8],
        firmware: &[u8],
        timeout: Duration,
    ) -> Result<Self> {
        validate_firmware(bootloader, firmware)?;
        if timeout.is_zero() || timeout > Duration::from_secs(60) {
            return Err(Error::Invalid(
                "IPC timeout must be in (0, 60] seconds",
            ));
        }
        crate::device::Device::probe(
            Path::new("/sys"),
            crate::FuriosaArchitecture::Rngd,
            chip,
        )?;
        let node = |suffix: &str| {
            PathBuf::from(format!("/dev/rngd/npu{chip}{suffix}"))
        };
        let open = |suffix: &str| {
            let path = node(suffix);
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|source| Error::Io { path, source })
        };
        let reservation = open("dmar")?;
        reservation
            .try_lock()
            .map_err(|source| io_error(&node("dmar"), source.into()))?;
        let occupancy = PathBuf::from(format!(
            "/sys/class/rngd_mgmt/rngd!npu{chip}mgmt/pe_occupancy"
        ));
        let occupied = std::fs::read_to_string(&occupancy)
            .map_err(|source| io_error(&occupancy, source))?;
        if occupied.split_whitespace().count() != 8
            || occupied.split_whitespace().any(|v| v != "0")
        {
            return Err(Error::Unavailable(
                "inference session requires an idle RNGD chip",
            ));
        }
        let upload = open("ch0")?;
        let mut desc = Firmware {
            pes: 1,
            size: length(bootloader.len())?,
            data: pointer(bootloader.as_ptr())?,
        };
        // SAFETY: matching RNGD bootstrap descriptor; input outlives ioctl.
        unsafe {
            ioctl(&upload, 4, &mut desc, &node("ch0"))?;
        }
        let mgmt = open("mgmt")?;
        let mut window = Window {
            kind: 0,
            pes: 1,
            base: 0xc020000000,
            size: (48 << 30) - (512 << 20),
        };
        // SAFETY: exclusive chip reservation and the verified PE0 DRAM map.
        unsafe {
            ioctl(&mgmt, 3, &mut window, &node("mgmt"))?;
        }
        let pe = open("pe0")?;
        let download = open("ch4")?;
        let ring =
            IoUring::new(4).map_err(|source| io_error(&node("pe0"), source))?;
        let mut session = Self {
            ring,
            pe,
            upload,
            download,
            _reservation: reservation,
            path: node("pe0"),
            timeout,
            poisoned: false,
            next_token: 1,
        };
        session.write(0xc010100000, firmware)?;
        let mut readback = vec![0; firmware.len()];
        session.read(0xc010100000, &mut readback)?;
        if readback != firmware {
            return Err(Error::Unavailable("firmware DMA readback mismatch"));
        }
        let response = session.ipc(
            &[
                0xc010100000,
                u64::try_from(firmware.len())
                    .map_err(|_| Error::Invalid("firmware length"))?,
                0,
            ],
            24,
            24,
        )?;
        if response[..3] != [0, 0, 0] {
            return Err(Error::Unavailable("bootloader response mismatch"));
        }
        let response = session.ipc(
            &[
                0x0000000100030001,
                1,
                u64::from(chip) | (u64::from(chip) << 8) | (5 << 24),
            ],
            24,
            24,
        )?;
        if response[..3] != [0x0000000200020001, u64::from(chip) | (1 << 16), 0]
        {
            return Err(Error::Unavailable(
                "firmware initialization response mismatch",
            ));
        }
        Ok(session)
    }

    /// Bring RNGD up through virt-pci, with no vendor driver and no vendor
    /// node. `PciDevice` takes the function through vfio-pci, the PLDA bridge
    /// in BAR0 carries every control write, and the PLDA DMA channels carry
    /// the image transfers the vendor bootstrap and window ioctls perform.
    ///
    /// The opener walks [`virt::Stage::ORDER`]. It performs every stage this
    /// specification carries a contract for, and answers with the contract
    /// name of the first stage hardware establishes, which is [`virt::PENDING`].
    /// Each performed stage answers with its own error value on a device that
    /// declines it.
    pub fn open_virt(
        address: crate::pci::Address,
        bootloader: &[u8],
        firmware: &[u8],
        timeout: Duration,
    ) -> Result<Self> {
        validate_firmware(bootloader, firmware)?;
        if timeout.is_zero() || timeout > Duration::from_secs(60) {
            return Err(Error::Invalid(
                "IPC timeout must be in (0, 60] seconds",
            ));
        }
        // Stage::OpenFunction and Stage::MatchIdentity.
        let function = virt::Function::open(address)?;
        if !function.covers(virt::BRIDGE_WINDOW)?
            || !function.covers(virt::MANAGEMENT_WINDOW)?
        {
            return Err(Error::Unavailable(
                "BAR0 mapping omits the PLDA bridge or the MSI-X source block",
            ));
        }
        let submission = virt::queue_window(queue::PeRange::new(0, 1)?)?;
        if !submission.fits(function.bar_size(virt::BAR_QUEUE)?)? {
            return Err(Error::Unavailable(
                "BAR2 is smaller than the PE0 submission window",
            ));
        }
        // The staged images travel over the physical function's own channels,
        // which this exclusive vfio-pci ownership reserves whole.
        // SAFETY: vfio-pci ownership of the function excludes every other
        // host writer, including the vendor driver, from these channels and
        // from the BAR0 mapping the bridge reads and writes.
        let mut bridge = unsafe {
            pcie_mapping::Bridge::from_function(
                function.into_device(),
                pcie::CHANNEL_MASK_ALL,
            )?
        };
        // Stage::ReadBridgeVersion.
        if !bridge.identity()?.recognized() {
            return Err(Error::Unavailable(
                "BAR0 does not carry the PLDA bridge product identity",
            ));
        }
        // Stage::ReadLinkStatus.
        if bridge.link()?.link_width() == 0 {
            return Err(Error::Unavailable(
                "RNGD reports no negotiated PCIe lane",
            ));
        }
        // Stage::QuiesceChannels: every channel starts idle and carries no
        // stale end or error bit before the first staged transfer.
        for channel in 0..pcie::CHANNELS {
            bridge.request_stop(channel)?;
            bridge.acknowledge(channel)?;
        }
        Err(virt::pending_refusal())
    }

    /// 8×16 row-major BF16 matrix times 16 BF16 inputs; eight FP32 results.
    /// Operands are BF16 bits. NaN and infinity are rejected. Native evidence
    /// covers finite exact fixtures; arbitrary rounding/subnormal behavior is
    /// not specified by this API. No host arithmetic computes the result.
    pub fn matvec(
        &mut self,
        input: &[u16; 16],
        weights: &[[u16; 16]; 8],
    ) -> Result<[f32; 8]> {
        finite(input.iter().chain(weights.iter().flatten()))?;
        let task =
            dot::task(NETWORK.input, NETWORK.first_weights, NETWORK.output)?;
        self.write(NETWORK.first_weights, &dot::pack_weights(weights))?;
        self.prepare(input)?;
        self.launch(&task)?;
        self.output()
    }

    /// Dense16→ReLU8→Dense8, without bias. Matrices are row-major BF16.
    /// Padding, weight packing and intermediate device storage are managed
    /// internally. The second matrix has eight columns, with eight zero
    /// columns added for the native 16-wide kernel. Numerical scope is the
    /// same as `matvec`, plus native FP32→BF16 ReLU conversion.
    pub fn mlp(
        &mut self,
        input: &[u16; 16],
        first: &[[u16; 16]; 8],
        second: &[[u16; 8]; 8],
    ) -> Result<[f32; 8]> {
        finite(
            input
                .iter()
                .chain(first.iter().flatten())
                .chain(second.iter().flatten()),
        )?;
        let padded = std::array::from_fn(|r| {
            std::array::from_fn(|j| if j < 8 { second[r][j] } else { 0 })
        });
        self.write(NETWORK.first_weights, &dot::pack_weights(first))?;
        self.write(NETWORK.second_weights, &dot::pack_weights(&padded))?;
        self.write(NETWORK.preactivation, &[0; 64])?;
        self.prepare(input)?;
        self.launch(&NETWORK.encode()?)?;
        self.output()
    }

    #[cfg(feature = "polyasm")]
    pub(crate) fn execute_integer_record(
        &mut self,
        program: &[u8],
        windows: [u64; 3],
        input: &[u8; 32],
    ) -> Result<[u8; 32]> {
        super::dot::validate_windows(&windows.map(|address| (address, 32)))?;
        // These per-session windows cannot alias firmware, image or weights.
        for address in windows {
            if !(0xc010300000..0xc010600000).contains(&address) {
                return Err(Error::Invalid(
                    "machine tensor binding is outside its session arena",
                ));
            }
        }
        self.write(windows[0], input)?;
        self.write(windows[1], &[0xa5; 32])?;
        self.write(windows[2], &[0; 32])?;
        self.launch(program)?;
        let mut output = [0; 32];
        self.read(windows[1], &mut output)?;
        Ok(output)
    }

    /// Execute a caller-generated task with explicit device buffers.
    ///
    /// # Safety
    /// The task must implement the pinned coroutine ABI, terminate, and
    /// access only caller-owned PE0 memory/registers. Upload/output ranges
    /// must not overlap firmware or the task image at 0xc010100000/200000.
    /// The caller must validate task contents and all device-side addresses.
    pub unsafe fn execute_task(
        &mut self,
        task: &[u8],
        uploads: &[(u64, &[u8])],
        output: u64,
        into: &mut [u8],
    ) -> Result<()> {
        for &(address, bytes) in uploads {
            self.write(address, bytes)?;
        }
        self.launch(task)?;
        self.read(output, into)
    }

    /// Execute a compiled, shape-checked dense/ReLU network. All partial sums
    /// and hidden activations remain on the accelerator across task chunks.
    pub fn run_network(
        &mut self,
        plan: &super::tensor::Plan,
        input: &[u16],
    ) -> Result<Vec<f32>> {
        use super::tensor;
        if input.len() != plan.inputs() {
            return Err(Error::Invalid("network input shape mismatch"));
        }
        finite(input.iter())?;
        let mut bytes = vec![0; input.len().div_ceil(16) * 32];
        for (out, value) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(input) {
            out.copy_from_slice(&value.to_le_bytes());
        }
        self.write(tensor::INPUT, &bytes)?;
        self.write(tensor::WEIGHTS, plan.weights())?;
        self.write(tensor::TENSORS, plan.initial_tensors())?;
        for chunk in plan.chunks() {
            self.launch(chunk)?;
        }
        let mut result = vec![0; plan.outputs() * 32];
        self.read(plan.output_address(), &mut result)?;
        Ok(result
            .as_chunks::<32>()
            .0
            .iter()
            .map(|row| {
                if plan.output_is_bf16() {
                    f32::from_bits(
                        u32::from(u16::from_le_bytes([row[0], row[1]])) << 16,
                    )
                } else {
                    f32::from_le_bytes(row[..4].try_into().expect("four bytes"))
                }
            })
            .collect())
    }

    fn prepare(&mut self, input: &[u16; 16]) -> Result<()> {
        let mut bytes = [0; 32];
        for (pair, value) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(input)
        {
            pair.copy_from_slice(&value.to_le_bytes());
        }
        self.write(NETWORK.input, &bytes)?;
        self.write(NETWORK.output, &[0xa5; 32])
    }

    fn output(&self) -> Result<[f32; 8]> {
        let mut bytes = [0; 32];
        self.read(NETWORK.output, &mut bytes)?;
        Ok(std::array::from_fn(|i| {
            f32::from_le_bytes(
                bytes[i * 4..i * 4 + 4]
                    .try_into()
                    .expect("four output bytes"),
            )
        }))
    }

    fn launch(&mut self, task: &[u8]) -> Result<()> {
        let columns = [task];
        let chunks = [Chunk { clusters: &columns }];
        let image = Image {
            chips: 1,
            pes: 1,
            chunks: &chunks,
            weight: None,
            stacks: &[],
            slots: &[],
            inputs: &[],
            outputs: &[],
        };
        let mut bytes = vec![0; image.encoded_len()?];
        image.encode(&mut bytes)?;
        let token = self.next_token;
        self.next_token = self
            .next_token
            .checked_add(1)
            .ok_or(Error::Unavailable("image staging token exhausted"))?;
        self.write(0xc010200000, &bytes)?;
        let response = self.ipc(
            &[
                0x00080001,
                2,
                0,
                0,
                0xc010200000,
                u64::try_from(bytes.len())
                    .map_err(|_| Error::Invalid("image length"))?,
                token,
                0,
            ],
            1000,
            64,
        )?;
        if response[..3] != [0x0000000100030001, 0, 0] {
            self.poisoned = true;
            return Err(Error::Unavailable("RNGD task launch failed"));
        }
        Ok(())
    }

    fn write(&self, address: u64, bytes: &[u8]) -> Result<()> {
        if self.poisoned {
            return Err(Error::Unavailable("RNGD session is poisoned"));
        }
        let mut transfer = Dma {
            source: pointer(bytes.as_ptr())?,
            destination: host_address(address)?,
            size: length(bytes.len())?,
            flags: 0,
        };
        // SAFETY: private fixed device window and live synchronous source.
        unsafe { ioctl(&self.upload, 2, &mut transfer, &self.path) }
    }

    fn read(&self, address: u64, bytes: &mut [u8]) -> Result<()> {
        if self.poisoned {
            return Err(Error::Unavailable("RNGD session is poisoned"));
        }
        let mut transfer = Dma {
            source: host_address(address)?,
            destination: pointer(bytes.as_mut_ptr())?,
            size: length(bytes.len())?,
            flags: 0,
        };
        // SAFETY: private device window and exclusively borrowed destination.
        unsafe { ioctl(&self.download, 3, &mut transfer, &self.path) }
    }

    fn ipc(
        &mut self,
        words: &[u64],
        capacity: u16,
        request: u16,
    ) -> Result<Box<[u64; 125]>> {
        if self.poisoned {
            return Err(Error::Unavailable("RNGD session is poisoned"));
        }
        let mut data = Box::new([0; 125]);
        data[..words.len()].copy_from_slice(words);
        let (opcode, command) =
            transport::ipc_command(pointer(data.as_ptr())?, capacity, request)?;
        let entry = UringCmd16::new(Fd(self.pe.as_raw_fd()), opcode)
            .cmd(command)
            .build()
            .user_data(1);
        // SAFETY: exclusively owned stable Box retained through matching CQE.
        unsafe { self.ring.submission().push(&entry) }
            .map_err(|_| Error::Unavailable("IPC submission queue full"))?;
        let timeout = Timespec::from(self.timeout);
        let args = SubmitArgs::new().timespec(&timeout);
        if let Err(source) = self.ring.submitter().submit_with_args(1, &args) {
            self.poisoned = true;
            // A submission error/timeout does not prove the kernel released
            // this buffer. Keep it alive even if the caller drops Session.
            // This leaks at most one 1000-byte request per failed session.
            let _ = Box::leak(data);
            return Err(io_error(&self.path, source));
        }
        let completion = self.ring.completion().next();
        match completion {
            Some(c) if c.user_data() == 1 && c.result() >= 0 => Ok(data),
            Some(c) if c.user_data() == 1 => {
                self.poisoned = true;
                Err(io_error(
                    &self.path,
                    std::io::Error::from_raw_os_error(-c.result()),
                ))
            }
            _ => {
                self.poisoned = true;
                let _ = Box::leak(data);
                Err(Error::Unavailable("missing or mismatched IPC completion"))
            }
        }
    }
}

/// Check both binary identities before any writable device access.
pub fn validate_firmware(bootloader: &[u8], firmware: &[u8]) -> Result<()> {
    for (bytes, expected) in
        [(bootloader, BOOTLOADER_SHA256), (firmware, FIRMWARE_SHA256)]
    {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let actual: String =
            digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        if actual != expected {
            return Err(Error::Invalid(
                "images do not match the pinned RNGD firmware ABI",
            ));
        }
    }
    Ok(())
}
fn finite<'a>(values: impl Iterator<Item = &'a u16>) -> Result<()> {
    if values.into_iter().any(|&v| v & 0x7f80 == 0x7f80) {
        return Err(Error::Invalid("nonfinite BF16 operand"));
    }
    Ok(())
}
fn host_address(address: u64) -> Result<u64> {
    address
        .checked_add(0x10000000)
        .ok_or(Error::Invalid("PDMA address overflow"))
}
fn pointer<T>(pointer: *const T) -> Result<u64> {
    u64::try_from(pointer.expose_provenance())
        .map_err(|_| Error::Invalid("host pointer exceeds u64"))
}
fn length(size: usize) -> Result<u32> {
    u32::try_from(size).map_err(|_| Error::Invalid("DMA size exceeds u32"))
}
fn io_error(path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        path: path.into(),
        source,
    }
}
unsafe fn ioctl<T>(
    file: &File,
    number: u32,
    desc: &mut T,
    path: &Path,
) -> Result<()> {
    let request =
        0xc0004e00 | (length(core::mem::size_of::<T>())? << 16) | number;
    // SAFETY: caller provides the node-specific ABI and buffer lifetime.
    let result = unsafe {
        ioctl_unchecked(
            file.as_raw_fd(),
            request.into(),
            core::ptr::from_mut(desc),
        )
    };
    if result < 0 {
        Err(io_error(path, std::io::Error::last_os_error()))
    } else {
        Ok(())
    }
}
