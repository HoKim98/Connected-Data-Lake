// SPDX-License-Identifier: GPL-2.0-or-later
//! Command-line admission and invocation of scalar sigBPF images.

use wasm_direct_core::primitive::{SignedPrimitive, SplitPrimitive};
use wasm_direct_service_device_smartssd::kernel::attach;

use std::{
    env, fs,
    io::{self, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::process::ExitStatusExt,
    },
    process::{Command, ExitCode},
};

struct Registration(OwnedFd);
impl Drop for Registration {
    fn drop(&mut self) {
        let _ = attach::detach(self.0.as_fd());
    }
}

fn argument(text: &str) -> Result<u64, std::num::ParseIntError> {
    if let Some(hex) =
        text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else if text.starts_with('0') && text.len() > 1 {
        u64::from_str_radix(&text[1..], 8)
    } else {
        text.parse()
    }
}

fn rejected(error: io::Error, log: &[u8]) -> ExitCode {
    let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
    println!(
        "admitted=0 errno={}\n{}",
        error.raw_os_error().unwrap_or(libc::EINVAL),
        String::from_utf8_lossy(&log[..end])
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let arguments: Vec<_> = env::args().collect();
    let mode = arguments.get(1).map(String::as_str).unwrap_or("");
    let start = if mode == "rules" { 4 } else { 3 };
    let execute = arguments.get(start).map(String::as_str) == Some("--");
    if !matches!(mode, "hold" | "paired" | "scalar" | "rules")
        || (!execute && arguments.len() != start + 5)
        || (execute && (arguments.len() < start + 2 || mode == "scalar"))
    {
        eprintln!(
            "usage: sigbpf-load <hold|paired|scalar> image state input auxiliary metadata lane\n       sigbpf-load rules image declarations state input auxiliary metadata lane\n       sigbpf-load <hold|paired> image -- command [arguments]\n       sigbpf-load rules image declarations -- command [arguments]"
        );
        return ExitCode::from(64);
    }
    let mut inputs = [0u64; 5];
    if !execute {
        for (input, text) in inputs.iter_mut().zip(&arguments[start..]) {
            let Ok(value) = argument(text) else {
                return ExitCode::from(64);
            };
            *input = value;
        }
    }
    let image = match fs::read(&arguments[2]) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("image: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut log = vec![0u8; 65536];
    if mode == "scalar" {
        let descriptor = match attach::load_scalar(&image, &mut log) {
            Ok(descriptor) => descriptor,
            Err(error) => return rejected(error, &log),
        };
        return match attach::invoke_scalar(descriptor.as_fd(), inputs) {
            Ok(output) => {
                println!("admitted=1 output={output}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("scalar execution: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let member = if mode == "rules" {
        2
    } else {
        u32::from(mode == "paired")
    };
    let registration = if mode == "rules" {
        let rules = fs::read(&arguments[3]).and_then(|bytes| {
            polytime_machine_sigbpf::decode_rules(&bytes)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))
        });
        match rules {
            Ok(rules) => attach::attach_rules(&image, 0, &rules, &mut log),
            Err(error) => Err(error),
        }
    } else {
        attach::attach(&image, member, 0, &mut log)
    };
    let descriptor = match registration {
        Ok(descriptor) => Registration(descriptor),
        Err(error) => return rejected(error, &log),
    };
    let result = if execute {
        println!("admitted=1 attached=1");
        if let Err(error) = io::stdout().flush() {
            eprintln!("stdout: {error}");
            return ExitCode::FAILURE;
        }
        match Command::new(&arguments[start + 1])
            .args(&arguments[start + 2..])
            .status()
        {
            Ok(status) => ExitCode::from(
                status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
                    .to_unsigned()
                    .low_half()
                    .low_half(),
            ),
            Err(error) => {
                eprintln!("signal command: {error}");
                ExitCode::from(127)
            }
        }
    } else {
        let run = || -> io::Result<u64> {
            let device =
                attach::Device::open(std::path::Path::new("/dev/sigbpf"))?;
            attach::invoke(&device, member, 0, inputs)
        };
        match run() {
            Ok(output) => {
                println!("admitted=1 output={output}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("signal execution: {error}");
                ExitCode::FAILURE
            }
        }
    };
    drop(descriptor);
    result
}
