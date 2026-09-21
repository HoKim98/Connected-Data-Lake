//! Hardware transport probe for the RNGD 2026.3.1 driver on x86_64 Linux.
//! Usage: rngd-boot CHIP SIGNED_BOOTLOADER [FIRMWARE
//! [task-probe|image-probe|dma-probe]] Reserves PE0, stages firmware and
//! verifies boot IPC; does not run inference. `task-probe` emits a terminal
//! coroutine switch for the pinned firmware. An optional final file path
//! replaces the emitted task for ABI experiments.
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
            Some("task-probe" | "image-probe" | "dma-probe")
        )
    {
        use polytime_machine_npu::arch::furiosa::rngd::image::{Chunk, Image};
        let dma_probe = probe.as_deref() == Some("dma-probe");
        let expected: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(19));
        if dma_probe {
            for (address, bytes) in
                [(0xc0_2030_0000, expected), (0xc0_2040_0000, [0xa5; 32])]
            {
                let mut transfer = Dma {
                    src: bytes.as_ptr().expose_provenance() as u64,
                    dst: address,
                    size: 32,
                    flags: 0,
                };
                unsafe {
                    call(channel.as_raw_fd(), 2, &mut transfer)?;
                }
            }
        }
        let task = if dma_probe {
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
        if dma_probe {
            let reader = OpenOptions::new()
                .read(true)
                .write(true)
                .open(node("ch4"))?;
            let mut check = [0u8; 32];
            let mut transfer = Dma {
                src: 0xc0_2040_0000,
                dst: check.as_mut_ptr().expose_provenance() as u64,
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
            println!("RNGD_TUC_DMA_VERIFIED bytes=32 inference=false");
        }
    }
    Ok(())
}
