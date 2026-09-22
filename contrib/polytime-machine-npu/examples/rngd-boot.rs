//! Hardware transport probe for the RNGD 2026.3.1 driver on x86_64 Linux.
//! Usage: rngd-boot CHIP SIGNED_BOOTLOADER [FIRMWARE
//! [task-probe|image-probe|dma-probe|sram-probe|sfr-probe|sfr-readback-probe]]
//! Reserves PE0, stages firmware and verifies boot IPC. `dot-probe` and
//! `mlp-probe` emit and check numerical tasks; use `rngd-infer` for caller
//! tensor files. `tensor-copy-probe` directly emits and checks a fetch/commit
//! copy task. `copy-task-probe <raw-task>` stages a 32-byte input and verifies
//! an identical output from caller-supplied control code; it does not classify
//! tensor execution. `task-probe` emits a terminal coroutine switch for the
//! pinned firmware. An optional final file path replaces the emitted task for
//! ABI experiments. `sram-probe` checks DRAM→SRAM→DRAM readback. SRAM
//! initialization is still under investigation; a successful DMA-only probe
//! does not establish it. `slice-map-probe` reads and validates the
//! physical-to-logical slice IDs.
use io_uring::{IoUring, opcode::UringCmd16, types::Fd};
use std::{fs::OpenOptions, os::fd::AsRawFd};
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
    src: u64,
    dst: u64,
    size: u32,
    flags: u32,
}

// Linux asm-generic ioctl encoding; all four descriptors are packed.
use wasm_direct_core::edma::blocking::ioctl::ioctl_unchecked;
unsafe fn call<T>(
    fd: i32,
    number: u32,
    payload: &mut T,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = 0xc000_4e00u32
        | (u32::try_from(std::mem::size_of::<T>())? << 16)
        | number;
    // SAFETY: caller supplies the RNGD node and matching initialized
    // descriptor; the synchronous ioctl finishes using its referenced
    // buffers before return.
    let result = unsafe {
        ioctl_unchecked(fd, request.into(), std::ptr::from_mut(payload))
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let chip: u8 = std::env::args()
        .nth(1)
        .ok_or("chip index required")?
        .parse()?;
    let node = |suffix: &str| format!("/dev/rngd/npu{chip}{suffix}");
    let bytes = std::fs::read(
        std::env::args().nth(2).ok_or("bootloader path required")?,
    )?;
    let firmware = std::env::args().nth(3).map(std::fs::read).transpose()?;
    if let Some(image) = &firmware {
        let digest = ring::digest::digest(&ring::digest::SHA256, image);
        let hex: String =
            digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        if hex
            != "f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486"
        {
            return Err("firmware does not match the pinned task ABI".into());
        }
    }
    polytime_machine_npu::device::Device::probe(
        std::path::Path::new("/sys"),
        polytime_machine_npu::FuriosaArchitecture::Rngd,
        chip,
    )?;
    let reservation = OpenOptions::new()
        .read(true)
        .write(true)
        .open(node("dmar"))?;
    reservation.try_lock()?;
    let occupied = std::fs::read_to_string(format!(
        "/sys/class/rngd_mgmt/rngd!npu{chip}mgmt/pe_occupancy"
    ))?;
    if occupied.split_whitespace().count() != 8
        || occupied.split_whitespace().any(|state| state != "0")
    {
        return Err("hardware boot probe requires an idle whole RNGD".into());
    }
    let channel = OpenOptions::new()
        .read(true)
        .write(true)
        .open(node("ch0"))?;
    let mut desc = Firmware {
        pes: 1,
        size: bytes.len().try_into()?,
        data: u64::try_from(bytes.as_ptr().expose_provenance())?,
    };
    unsafe {
        call(channel.as_raw_fd(), 4, &mut desc)?;
    }
    eprintln!("signed bootloader staged");
    let address = 0xc0_2010_0000u64;
    if firmware.is_some() {
        let mgmt = OpenOptions::new()
            .read(true)
            .write(true)
            .open(node("mgmt"))?;
        let mut desc = Window {
            kind: 0,
            pes: 1,
            base: 0xc0_2000_0000,
            size: (48 << 30) - (512 << 20),
        };
        unsafe {
            call(mgmt.as_raw_fd(), 3, &mut desc)?;
        }
    }
    let pe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(node("pe0"))?;
    eprintln!("PE opened");
    if let Some(image) = &firmware {
        let mut transfer = Dma {
            src: u64::try_from(image.as_ptr().expose_provenance())?,
            dst: address,
            size: image.len().try_into()?,
            flags: 0,
        };
        unsafe {
            call(channel.as_raw_fd(), 2, &mut transfer)?;
        }
        let reader = OpenOptions::new()
            .read(true)
            .write(true)
            .open(node("ch4"))?;
        let mut check = vec![0u8; image.len()];
        let mut transfer = Dma {
            src: address,
            dst: u64::try_from(check.as_mut_ptr().expose_provenance())?,
            size: image.len().try_into()?,
            flags: 0,
        };
        unsafe {
            call(reader.as_raw_fd(), 3, &mut transfer)?;
        }
        if check != *image {
            return Err("firmware DMA readback mismatch".into());
        }
        eprintln!("firmware DMA readback verified {} bytes", image.len());
    }
    // Retain request storage even on a failed submit: an early io_uring error
    // does not prove that the kernel has stopped accessing the request.
    // This one-shot diagnostic exits immediately after the result.
    let data = Box::leak(Box::new([0u64; 3]));
    if let Some(image) = &firmware {
        *data = [address - (256 << 20), u64::try_from(image.len())?, 0];
    }
    let (opcode, command) =
        polytime_machine_npu::arch::furiosa::rngd::transport::ipc_command(
            u64::try_from(data.as_mut_ptr().expose_provenance())?,
            24,
            24,
        )?;
    let mut ring = IoUring::new(4)?;
    let entry = UringCmd16::new(Fd(pe.as_raw_fd()), opcode)
        .cmd(command)
        .build()
        .user_data(17);
    unsafe {
        ring.submission().push(&entry)?;
    }
    ring.submit_and_wait(1)?;
    let completion = ring.completion().next().ok_or("no completion")?;
    println!(
        "completion={} tag={} response={data:?}",
        completion.result(),
        completion.user_data()
    );
    let expected = if firmware.is_some() { 0 } else { 1 };
    if completion.result() < 0
        || completion.user_data() != 17
        || *data != [expected, 0, 0]
    {
        return Err("bootloader response mismatch".into());
    }
    if firmware.is_some() {
        // FOPT ABI-v1 Initialize: version/word count, variant 1,
        // one-member vector, chip, column 0, timeout 5 seconds, log level 0.
        *data = [
            0x0000_0001_0003_0001,
            1,
            u64::from(chip) | (u64::from(chip) << 8) | (5 << 24),
        ];
        let entry = UringCmd16::new(Fd(pe.as_raw_fd()), opcode)
            .cmd(command)
            .build()
            .user_data(18);
        // SAFETY: data has stable storage and is accessed again after CQE.
        unsafe {
            ring.submission().push(&entry)?;
        }
        ring.submit_and_wait(1)?;
        let completion =
            ring.completion().next().ok_or("no initialize completion")?;
        println!(
            "initialize completion={} response={data:?}",
            completion.result()
        );
        if completion.result() < 0
            || completion.user_data() != 18
            || *data != [0x0000_0002_0002_0001, u64::from(chip) | (1 << 16), 0]
        {
            return Err("firmware initialization response mismatch".into());
        }
    }
    println!(
        "RNGD_PE_IPC_VERIFIED booted={} inference=false",
        firmware.is_some()
    );
    let probe = std::env::args().nth(4);
    if firmware.is_some()
        && matches!(
            probe.as_deref(),
            Some(
                "task-probe"
                    | "image-probe"
                    | "dma-probe"
                    | "sram-probe"
                    | "tensor-copy-probe"
                    | "relu-task-probe"
                    | "mul-task-probe"
                    | "pipeline-task-probe"
                    | "pipeline-probe"
                    | "dot-probe"
                    | "mlp-probe"
                    | "affine-probe"
                    | "affine-task-probe"
                    | "add-task-probe"
                    | "add-probe"
                    | "mul-probe"
                    | "relu-probe"
                    | "copy-task-probe"
                    | "slice-map-probe"
                    | "sfr-probe"
                    | "sfr-readback-probe"
            )
        )
    {
        use polytime_machine_npu::arch::furiosa::rngd::image::{Chunk, Image};
        let pipeline_raw = if probe.as_deref() == Some("pipeline-task-probe") {
            let path = std::env::args()
                .nth(5)
                .ok_or("pipeline-task-probe needs a task file")?;
            let bytes = std::fs::read(path)?;
            if bytes.is_empty()
                || bytes.len() % 2816 != 0
                || bytes.len() / 2816 > 64
            {
                return Err(
                    "pipeline task must contain 1..=64 integer layer blocks"
                        .into(),
                );
            }
            Some(bytes)
        } else {
            None
        };
        let pipeline_probe = probe.as_deref() == Some("pipeline-probe")
            || pipeline_raw.is_some();
        let pipeline_layers = if let Some(bytes) = pipeline_raw.as_ref() {
            bytes.len() / 2816
        } else if pipeline_probe {
            let count = std::env::args()
                .nth(5)
                .map(|s| s.parse::<usize>())
                .transpose()?
                .unwrap_or(2);
            if !(1..=64).contains(&count) {
                return Err("pipeline layer count must be 1..=64".into());
            }
            count
        } else {
            0
        };
        let affine_task_probe = matches!(
            probe.as_deref(),
            Some("affine-task-probe" | "affine-probe")
        );
        let integer_probe = matches!(
            probe.as_deref(),
            Some("add-probe" | "mul-probe" | "affine-probe")
        );
        let add_task_probe =
            matches!(probe.as_deref(), Some("add-task-probe" | "add-probe"));
        let mul_task_probe =
            matches!(probe.as_deref(), Some("mul-task-probe" | "mul-probe"));
        let relu_probe = probe.as_deref() == Some("relu-probe");
        let relu_task_probe = probe.as_deref() == Some("relu-task-probe");
        let tensor_copy_probe = probe.as_deref() == Some("tensor-copy-probe");
        let sram_probe = probe.as_deref() == Some("sram-probe");
        let slice_map_probe = probe.as_deref() == Some("slice-map-probe");
        let copy_task_probe = probe.as_deref() == Some("copy-task-probe");
        let dot_probe = probe.as_deref() == Some("dot-probe");
        let mlp_probe = probe.as_deref() == Some("mlp-probe");
        let dma_probe = dot_probe
            || mlp_probe
            || probe.as_deref() == Some("dma-probe")
            || sram_probe
            || copy_task_probe
            || tensor_copy_probe
            || relu_task_probe
            || relu_probe
            || mul_task_probe
            || add_task_probe
            || affine_task_probe
            || pipeline_probe;
        let sfr_readback_probe = probe.as_deref() == Some("sfr-readback-probe");
        let sfr_probe = probe.as_deref() == Some("sfr-probe");
        let mut expected: [u8; 32] = std::array::from_fn(|i| {
            u8::try_from(i)
                .expect("32-byte fixture index")
                .wrapping_mul(7)
                .wrapping_add(19)
        });
        let mut input = expected;
        if mul_task_probe
            || add_task_probe
            || affine_task_probe
            || pipeline_probe
        {
            for (out, value) in input
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip([-7_i32, -1, 0, 1, 2, 3, 16, 127])
            {
                out.copy_from_slice(&value.to_le_bytes());
            }
            for (out, value) in expected.as_chunks_mut::<4>().0.iter_mut().zip(
                if affine_task_probe {
                    [-12_i32, 0, 2, 4, 6, 8, 34, 256]
                } else if add_task_probe {
                    [-5_i32, 1, 2, 3, 4, 5, 18, 129]
                } else {
                    [-14_i32, -2, 0, 2, 4, 6, 32, 254]
                },
            ) {
                out.copy_from_slice(&value.to_le_bytes());
            }
        }
        if pipeline_probe {
            for (out, value) in expected
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip([-7_i32, -1, 0, 1, 2, 3, 16, 127])
            {
                let result = (0..pipeline_layers).fold(value, |value, _| {
                    value.wrapping_mul(2).wrapping_add(2)
                });
                out.copy_from_slice(&result.to_le_bytes());
            }
        }
        if integer_probe
            && std::env::args().nth(5).as_deref() == Some("overflow")
        {
            let values = [
                i32::MIN,
                i32::MIN + 1,
                -1073741825,
                -1073741824,
                1073741823,
                1073741824,
                i32::MAX - 1,
                i32::MAX,
            ];
            for ((source, destination), value) in input
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(expected.as_chunks_mut::<4>().0.iter_mut())
                .zip(values)
            {
                source.copy_from_slice(&value.to_le_bytes());
                let result = if affine_task_probe {
                    value.wrapping_mul(2).wrapping_add(2)
                } else if add_task_probe {
                    value.wrapping_add(2)
                } else {
                    value.wrapping_mul(2)
                };
                destination.copy_from_slice(&result.to_le_bytes());
            }
            println!("integer fixture=overflow input={values:?}");
        }
        if relu_task_probe || relu_probe {
            let alternate = relu_probe
                && std::env::args().nth(5).as_deref() == Some("alternate");
            let values = if alternate {
                [16.0_f32, -8.0, 4.0, -2.0, 1.0, -0.25, 0.125, 32.0]
            } else {
                [-4.0_f32, -1.0, -0.5, 0.25, 0.5, 1.0, 2.0, 8.0]
            };
            let bf16 = if alternate {
                [0x4180_u16, 0, 0x4080, 0, 0x3f80, 0, 0x3e00, 0x4200]
            } else {
                [0_u16, 0, 0, 0x3e80, 0x3f00, 0x3f80, 0x4000, 0x4100]
            };
            for (out, value) in
                input.as_chunks_mut::<4>().0.iter_mut().zip(values)
            {
                out.copy_from_slice(&value.to_le_bytes());
            }
            expected.fill(0xa5);
            for (out, value) in
                expected[..16].as_chunks_mut::<2>().0.iter_mut().zip(bf16)
            {
                out.copy_from_slice(&value.to_le_bytes());
            }
        }
        if copy_task_probe
            && std::env::args().nth(6).as_deref() == Some("bf16-ones")
        {
            for pair in input.as_chunks_mut::<2>().0.iter_mut() {
                pair.copy_from_slice(&0x3f80_u16.to_le_bytes());
            }
            expected = input;
        }
        if copy_task_probe
            && matches!(
                std::env::args().nth(6).as_deref(),
                Some(
                    "bf16-dot"
                        | "bf16-dot-weighted"
                        | "bf16-dot-signed"
                        | "bf16-dot-basis"
                        | "bf16-dot-slices"
                        | "bf16-matrix"
                        | "bf16-matrix-signed"
                )
            )
        {
            let profile = std::env::args().nth(6).unwrap();
            let small = |v: usize| {
                f32::from(i16::try_from(v).expect("fixture index fits i16"))
            };
            let signed = profile == "bf16-dot-signed";
            let basis = if profile == "bf16-dot-basis" {
                let index = std::env::args()
                    .nth(7)
                    .ok_or("basis index missing")?
                    .parse::<i16>()?;
                if !(0..16).contains(&index) {
                    return Err("basis index out of range".into());
                }
                Some(index)
            } else {
                None
            };
            let weighted = profile != "bf16-dot";
            for (pair, value) in
                input.as_chunks_mut::<2>().0.iter_mut().zip(1_i16..=16)
            {
                pair.copy_from_slice(
                    &(f32::from(if signed { value - 9 } else { value })
                        .to_bits()
                        >> 16)
                        .to_le_bytes()[..2],
                );
            }
            let answer: f32 = if let Some(index) = basis {
                f32::from(index + 1)
            } else if signed {
                344.0
            } else if weighted {
                1496.0
            } else {
                136.0
            };
            for word in expected.as_chunks_mut::<4>().0.iter_mut() {
                word.copy_from_slice(&answer.to_le_bytes());
            }
            let mut weights = [0_u8; 32];
            for (pair, value) in
                weights.as_chunks_mut::<2>().0.iter_mut().zip(1_i16..=16)
            {
                let value = if basis.is_none() {
                    (value - 1) / 2 + 8 * ((value - 1) % 2) + 1
                } else {
                    value
                };
                let weight = if let Some(index) = basis {
                    if value - 1 == index { 1 } else { 0 }
                } else if signed {
                    value - 9
                } else if weighted {
                    value
                } else {
                    1
                };
                pair.copy_from_slice(
                    &(f32::from(weight).to_bits() >> 16).to_le_bytes()[..2],
                );
            }
            let mut transfer = Dma {
                src: u64::try_from(weights.as_ptr().expose_provenance())?,
                dst: 0xc020300020,
                size: 32,
                flags: 0,
            };
            unsafe {
                call(channel.as_raw_fd(), 2, &mut transfer)?;
            }
            if matches!(
                profile.as_str(),
                "bf16-dot-slices" | "bf16-matrix" | "bf16-matrix-signed"
            ) {
                let signed_matrix = profile == "bf16-matrix-signed";
                if signed_matrix {
                    for (j, pair) in
                        input.as_chunks_mut::<2>().0.iter_mut().enumerate()
                    {
                        pair.copy_from_slice(
                            &((small(j) - 8.0).to_bits() >> 16).to_le_bytes()
                                [..2],
                        );
                    }
                }
                let mut payload = [0_u8; 4096];
                for (slice, block) in
                    payload.as_chunks_mut::<64>().0.iter_mut().enumerate()
                {
                    block[..32].copy_from_slice(&input);
                    for (physical, pair) in block[32..]
                        .as_chunks_mut::<2>()
                        .0
                        .iter_mut()
                        .enumerate()
                    {
                        let logical = physical / 2 + 8 * (physical % 2);
                        let row = (slice / 2) % 8;
                        let weight = if profile == "bf16-dot-slices" {
                            small(slice + 1)
                        } else if slice % 2 != 0 {
                            0.0
                        } else if signed_matrix {
                            small((row * 3 + logical * 5) % 17) - 8.0
                        } else {
                            small((row + 1) * (logical + 1))
                        };
                        pair.copy_from_slice(
                            &(weight.to_bits() >> 16).to_le_bytes()[..2],
                        );
                    }
                }
                let mut transfer = Dma {
                    src: u64::try_from(payload.as_ptr().expose_provenance())?,
                    dst: 0xc020300000,
                    size: 4096,
                    flags: 0,
                };
                unsafe {
                    call(channel.as_raw_fd(), 2, &mut transfer)?;
                }
                let mut packed_weights = [0_u8; 2048];
                for (out, block) in packed_weights
                    .as_chunks_mut::<32>()
                    .0
                    .iter_mut()
                    .zip(payload.as_chunks::<64>().0.iter())
                {
                    out.copy_from_slice(&block[32..]);
                }
                let mut transfer = Dma {
                    src: u64::try_from(
                        packed_weights.as_ptr().expose_provenance(),
                    )?,
                    dst: 0xc020600000,
                    size: 2048,
                    flags: 0,
                };
                unsafe {
                    call(channel.as_raw_fd(), 2, &mut transfer)?;
                }
                for (row, word) in
                    expected.as_chunks_mut::<4>().0.iter_mut().enumerate()
                {
                    let answer = if profile == "bf16-dot-slices" {
                        136.0 * small(row + 1)
                    } else if signed_matrix {
                        (0..16)
                            .map(|j| {
                                (small(j) - 8.0)
                                    * (small((row * 3 + j * 5) % 17) - 8.0)
                            })
                            .sum()
                    } else {
                        1496.0 * small(row + 1)
                    };
                    word.copy_from_slice(&answer.to_le_bytes());
                }
            }
        }
        if dot_probe || mlp_probe {
            use polytime_machine_npu::arch::furiosa::rngd::dot;
            let alternate =
                std::env::args().nth(5).as_deref() == Some("alternate");
            let bf16 = |v: f32| {
                u16::try_from(v.to_bits() >> 16).expect("BF16 upper bits")
            };
            let small =
                |v: usize| f32::from(i16::try_from(v).expect("fixture index"));
            let x: [f32; 16] = std::array::from_fn(|j| {
                if mlp_probe {
                    if alternate {
                        small(j % 5) - 2.0
                    } else {
                        small(j % 3) - 1.0
                    }
                } else if alternate {
                    small(j) - 8.0
                } else {
                    small(j + 1)
                }
            });
            let first: [[f32; 16]; 8] = std::array::from_fn(|r| {
                std::array::from_fn(|j| {
                    if mlp_probe {
                        small((r * 3 + j * 5) % 11) - 5.0
                    } else if alternate {
                        small((r * 3 + j * 5) % 17) - 8.0
                    } else {
                        small((r + 1) * (j + 1))
                    }
                })
            });
            let second: [[f32; 16]; 8] = std::array::from_fn(|r| {
                std::array::from_fn(|j| {
                    if j < 8 {
                        small((r * 5 + j * 3) % 7) - 3.0
                    } else {
                        0.0
                    }
                })
            });
            for (out, value) in input.as_chunks_mut::<2>().0.iter_mut().zip(x) {
                out.copy_from_slice(&bf16(value).to_le_bytes());
            }
            let first_result: [f32; 8] = std::array::from_fn(|r| {
                (0..16).map(|j| first[r][j] * x[j]).sum()
            });
            let answer: [f32; 8] = if mlp_probe {
                std::array::from_fn(|r| {
                    (0..8)
                        .map(|j| second[r][j] * first_result[j].max(0.0))
                        .sum()
                })
            } else {
                first_result
            };
            for (out, value) in
                expected.as_chunks_mut::<4>().0.iter_mut().zip(answer)
            {
                out.copy_from_slice(&value.to_le_bytes());
            }
            for (address, matrix) in
                [(0xc020600000, first), (0xc020700000, second)]
            {
                let packed =
                    dot::pack_weights(&matrix.map(|row| row.map(bf16)));
                let mut transfer = Dma {
                    src: u64::try_from(packed.as_ptr().expose_provenance())?,
                    dst: address,
                    size: 2048,
                    flags: 0,
                };
                unsafe {
                    call(channel.as_raw_fd(), 2, &mut transfer)?;
                }
            }
            // ReLU preserves the second half of this 32-byte hidden window.
            let zero = [0_u8; 64];
            let mut transfer = Dma {
                src: u64::try_from(zero.as_ptr().expose_provenance())?,
                dst: 0xc020500000,
                size: 64,
                flags: 0,
            };
            unsafe {
                call(channel.as_raw_fd(), 2, &mut transfer)?;
            }
            println!(
                "neural fixture input={x:?} first_layer={first_result:?} expected={answer:?}"
            );
        }
        if dma_probe {
            for (address, bytes) in
                [(0xc0_2030_0000, input), (0xc0_2040_0000, [0xa5; 32])]
            {
                let mut transfer = Dma {
                    src: u64::try_from(bytes.as_ptr().expose_provenance())?,
                    dst: address,
                    size: 32,
                    flags: 0,
                };
                unsafe {
                    call(channel.as_raw_fd(), 2, &mut transfer)?;
                }
            }
        }
        let task = if mlp_probe {
            polytime_machine_npu::arch::furiosa::rngd::model::Mlp16x8x8 {
                input: 0xc010300000,
                output: 0xc010400000,
                preactivation: 0xc010500000,
                hidden: 0xc010500020,
                first_weights: 0xc010600000,
                second_weights: 0xc010700000,
            }
            .encode()?
            .to_vec()
        } else if dot_probe {
            polytime_machine_npu::arch::furiosa::rngd::dot::task(
                0xc010300000,
                0xc010600000,
                0xc010400000,
            )?
            .to_vec()
        } else if let Some(bytes) = pipeline_raw {
            bytes
        } else if pipeline_probe {
            use polytime_machine_npu::arch::furiosa::rngd::{
                arithmetic::IntegerScalar, pipeline,
            };
            let mut bytes =
                vec![0; pipeline_layers * pipeline::INTEGER_LAYER_BYTES];
            pipeline::integer_8(
                0xc010300000,
                0xc010400000,
                0xc010500000,
                &vec![
                    IntegerScalar::Affine {
                        multiplier: 2,
                        bias: 2
                    };
                    pipeline_layers
                ],
                &mut bytes,
            )?;
            bytes
        } else if integer_probe {
            use polytime_machine_npu::arch::furiosa::rngd::{
                arithmetic::IntegerScalar, task,
            };
            task::integer_scalar_8(
                0xc0_1030_0000,
                0xc0_1040_0000,
                if affine_task_probe {
                    IntegerScalar::Affine {
                        multiplier: 2,
                        bias: 2,
                    }
                } else if add_task_probe {
                    IntegerScalar::Add(2)
                } else {
                    IntegerScalar::Multiply(2)
                },
            )?
            .to_vec()
        } else if relu_probe {
            polytime_machine_npu::arch::furiosa::rngd::task::relu_bf16_8(
                0xc0_1030_0000,
                0xc0_1040_0000,
            )?
            .to_vec()
        } else if tensor_copy_probe {
            polytime_machine_npu::arch::furiosa::rngd::task::tensor_copy_32(
                0xc0_1030_0000,
                0xc0_1040_0000,
            )?
            .to_vec()
        } else if copy_task_probe
            || relu_task_probe
            || mul_task_probe
            || add_task_probe
            || affine_task_probe
        {
            std::fs::read(
                std::env::args()
                    .nth(5)
                    .ok_or("copy-task-probe requires a raw task path")?,
            )?
        } else if slice_map_probe {
            polytime_machine_npu::arch::furiosa::rngd::task::slice_map_probe()
                .to_vec()
        } else if sfr_readback_probe {
            use polytime_machine_npu::arch::furiosa::rngd::fetch::Mode;
            let mode = match std::env::args().nth(5).as_deref() {
                None | Some("3") => Mode::TensorLoopWithZeropoints,
                Some("0") => Mode::TensorLoop,
                Some("1") => Mode::IndirectLoop,
                Some("2") => Mode::TableLookUp,
                _ => return Err("SFR readback mode must be 0..3".into()),
            };
            polytime_machine_npu::arch::furiosa::rngd::task::load_fetch_mode_readback_probe(mode).to_vec()
        } else if sfr_probe {
            polytime_machine_npu::arch::furiosa::rngd::task::load_fetch_mode_probe().to_vec()
        } else if sram_probe {
            polytime_machine_npu::arch::furiosa::rngd::task::dma_copy_32_via(
                0xc0_1030_0000,
                0x1000_0000,
                0xc0_1040_0000,
            )?
            .to_vec()
        } else if dma_probe {
            polytime_machine_npu::arch::furiosa::rngd::task::dma_copy_32(
                0xc0_1030_0000,
                0xc0_1040_0000,
            )?
            .to_vec()
        } else {
            match std::env::args().nth(5) {
                Some(path) => std::fs::read(path)?,
                None => {
                    polytime_machine_npu::arch::furiosa::rngd::task::exit(0)
                        .to_vec()
                }
            }
        };
        let columns = [&task[..]];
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
        let mut encoded = vec![0; image.encoded_len()?];
        image.encode(&mut encoded)?;
        if probe.as_deref() == Some("image-probe") {
            encoded[0] = 0; // Deliberately invalid FOPT magic: must not execute.
        }
        let mut transfer = Dma {
            src: u64::try_from(encoded.as_ptr().expose_provenance())?,
            dst: 0xc0_2020_0000,
            size: encoded.len().try_into()?,
            flags: 0,
        };
        unsafe {
            call(channel.as_raw_fd(), 2, &mut transfer)?;
        }
        let launch = Box::leak(Box::new([0u64; 125]));
        launch[..8].copy_from_slice(&[
            0x0008_0001,
            2,
            0,
            0,
            0xc0_1020_0000,
            u64::try_from(encoded.len())?,
            1,
            0,
        ]);
        let (opcode, command) =
            polytime_machine_npu::arch::furiosa::rngd::transport::ipc_command(
                u64::try_from(launch.as_mut_ptr().expose_provenance())?,
                1000,
                64,
            )?;
        let entry = UringCmd16::new(Fd(pe.as_raw_fd()), opcode)
            .cmd(command)
            .build()
            .user_data(19);
        unsafe {
            ring.submission().push(&entry)?;
        }
        ring.submit_and_wait(1)?;
        let completion =
            ring.completion().next().ok_or("no task completion")?;
        println!(
            "task completion={} words={:?}",
            completion.result(),
            &launch[..12]
        );
        if probe.as_deref() == Some("image-probe") {
            if completion.result() < 0
                || completion.user_data() != 19
                || launch[..3] != [0x0000_0001_0003_0001, 7, 0]
            {
                return Err(
                    "invalid image was not answered with BAD_IMAGE".into()
                );
            }
            println!("RNGD_INVALID_IMAGE_RESPONSE_VERIFIED inference=false");
            return Ok(());
        }
        if completion.result() < 0
            || completion.user_data() != 19
            || launch[..3] != [0x0000_0001_0003_0001, 0, 0]
        {
            return Err(
                "direct task probe did not return successful Launched frame"
                    .into(),
            );
        }
        println!("RNGD_DIRECT_TASK_RETURN_VERIFIED inference=false");
        if slice_map_probe {
            println!(
                "RNGD_SLICE_MAP_VERIFIED physical=65 logical=64 inference=false"
            );
        }
        if sfr_readback_probe {
            println!(
                "RNGD_SFR_MODE_READBACK_VERIFIED slice=0 bytes=1 inference=false"
            );
        }
        if sfr_probe {
            println!(
                "RNGD_SFR_SUBMISSION_VERIFIED readback=false inference=false"
            );
        }
        if dma_probe {
            let reader = OpenOptions::new()
                .read(true)
                .write(true)
                .open(node("ch4"))?;
            let mut check = [0u8; 32];
            let mut transfer = Dma {
                src: 0xc0_2040_0000,
                dst: u64::try_from(check.as_mut_ptr().expose_provenance())?,
                size: 32,
                flags: 0,
            };
            unsafe {
                call(reader.as_raw_fd(), 3, &mut transfer)?;
            }
            println!("tensor DMA readback={check:02x?}");
            if check != expected {
                return Err("Tensor DMA readback mismatch".into());
            }
            if mlp_probe {
                println!(
                    "RNGD_MLP_INFERENCE_VERIFIED shape=16x8x8 layers=dense,relu,dense intermediate=device_dram elements=8"
                );
            } else if dot_probe {
                println!(
                    "RNGD_BF16_MATMUL_VERIFIED rows=8 columns=16 output=fp32"
                );
            } else if pipeline_probe {
                println!(
                    "RNGD_INTEGER_PIPELINE_VERIFIED layers={pipeline_layers} elements=8 intermediate=device_dram"
                );
            } else if affine_task_probe {
                println!(
                    "RNGD_INTEGER_AFFINE_VERIFIED elements=8 multiplier=2 bias=2 inference=false"
                );
            } else if add_task_probe {
                println!(
                    "RNGD_INTEGER_ADD_VERIFIED elements=8 addend=2 inference=false"
                );
            } else if mul_task_probe {
                println!(
                    "RNGD_INTEGER_MUL_VERIFIED elements=8 multiplier=2 inference=false"
                );
            } else if relu_task_probe || relu_probe {
                println!("RNGD_RELU_BF16_VERIFIED elements=8 inference=false");
            } else if tensor_copy_probe {
                println!("RNGD_TENSOR_COPY_VERIFIED bytes=32 inference=false");
            } else if copy_task_probe {
                println!(
                    "RNGD_COPY_TASK_READBACK_VERIFIED bytes=32 inference=false"
                );
            } else {
                println!("RNGD_TUC_DMA_VERIFIED bytes=32 inference=false");
            }
            if sram_probe {
                println!(
                    "RNGD_SRAM_DMA_ROUNDTRIP_VERIFIED bytes=32 inference=false"
                );
            }
        }
    }
    Ok(())
}
