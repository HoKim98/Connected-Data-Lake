// Copyright 2026 PolyASM contributors.
// SPDX-License-Identifier: Apache-2.0

//! Strict Linux verifier and JIT execution for kernel-scoped eBPF regions.

use polyasm_compiler::{emit::EbpfProgramKind, graph::Function};

use crate::Result;
#[cfg(not(all(feature = "std", target_os = "linux")))]
use crate::{Error, ErrorKind};

/// Emits a strict kernel object and returns its `BPF_PROG_TEST_RUN` result.
#[cfg(all(feature = "std", target_os = "linux"))]
pub(super) fn execute(
    kind: EbpfProgramKind,
    function: &Function,
    block: u32,
) -> Result<u64> {
    platform::execute(kind, function, block)
}

/// Fails closed when a Linux kernel loader is unavailable at compile time.
#[cfg(not(all(feature = "std", target_os = "linux")))]
pub(super) fn execute(
    _kind: EbpfProgramKind,
    _function: &Function,
    block: u32,
) -> Result<u64> {
    Err(Error::new(
        ErrorKind::UnsupportedInstruction,
        u32::MAX,
        block,
    ))
}

#[cfg(all(feature = "std", target_os = "linux"))]
mod platform {
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::{
        fs,
        path::PathBuf,
        process::{Command, Output},
        string::String,
    };

    use polyasm_compiler::{
        emit::{EbpfEmitter, EbpfProgramKind},
        graph::{Function, ValueType},
    };

    use crate::{Error, ErrorKind, Result};

    static ARTIFACT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    pub(super) fn execute(
        kind: EbpfProgramKind,
        function: &Function,
        block: u32,
    ) -> Result<u64> {
        if !matches!(
            function.signature.returns.as_slice(),
            [] | [ValueType::I32 | ValueType::U32]
        ) {
            return Err(failure(ErrorKind::UnsupportedInstruction, block));
        }
        let object = EbpfEmitter::new(kind)
            .emit_object(function)
            .map_err(|_| failure(ErrorKind::UnsupportedInstruction, block))?;
        let artifacts = Artifacts::new(kind);
        fs::write(&artifacts.object, object)
            .and_then(|()| fs::write(&artifacts.packet, [0_u8; 64]))
            .map_err(|_| failure(ErrorKind::UnsupportedInstruction, block))?;
        let load = invoke_bpftool(&[
            "prog",
            "load",
            artifacts.object.to_str().unwrap_or_default(),
            artifacts.pin.to_str().unwrap_or_default(),
            "type",
            program_type(kind),
        ])
        .ok_or_else(|| failure(ErrorKind::UnsupportedInstruction, block))?;
        if !load.status.success() {
            return Err(failure(ErrorKind::UnsupportedInstruction, block));
        }
        let run = invoke_bpftool(&[
            "prog",
            "run",
            "pinned",
            artifacts.pin.to_str().unwrap_or_default(),
            "data_in",
            artifacts.packet.to_str().unwrap_or_default(),
            "repeat",
            "1",
        ])
        .ok_or_else(|| failure(ErrorKind::UnsupportedInstruction, block))?;
        if !run.status.success() {
            return Err(failure(ErrorKind::Trap, block));
        }
        let output = String::from_utf8_lossy(&run.stdout);
        parse_return(&output).ok_or_else(|| failure(ErrorKind::Trap, block))
    }

    struct Artifacts {
        object: PathBuf,
        packet: PathBuf,
        pin: PathBuf,
    }

    impl Artifacts {
        fn new(kind: EbpfProgramKind) -> Self {
            let sequence = ARTIFACT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let id = std::process::id();
            let kind = program_type(kind);
            let stem = std::format!("polyasm-runtime-{kind}-{id}-{sequence}");
            Self {
                object: std::env::temp_dir().join(std::format!("{stem}.o")),
                packet: std::env::temp_dir()
                    .join(std::format!("{stem}.packet")),
                pin: PathBuf::from(std::format!("/sys/fs/bpf/{stem}")),
            }
        }
    }

    impl Drop for Artifacts {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.object);
            let _ = fs::remove_file(&self.packet);
            if fs::remove_file(&self.pin).is_err() {
                let _ = Command::new("sudo")
                    .args(["-n", "rm", "-f"])
                    .arg(&self.pin)
                    .status();
            }
        }
    }

    fn failure(kind: ErrorKind, block: u32) -> Error {
        Error::new(kind, u32::MAX, block)
    }

    fn invoke_bpftool(args: &[&str]) -> Option<Output> {
        let direct = Command::new("bpftool").args(args).output().ok();
        if direct
            .as_ref()
            .is_some_and(|output| output.status.success())
        {
            return direct;
        }
        Command::new("sudo")
            .args(["-n", "bpftool"])
            .args(args)
            .output()
            .ok()
    }

    fn parse_return(output: &str) -> Option<u64> {
        output.lines().find_map(|line| {
            let value = line.trim().strip_prefix("Return value:")?.trim();
            let value = value.split_once(',').map_or(value, |(value, _)| value);
            value
                .strip_prefix("0x")
                .map(|value| u64::from_str_radix(value, 16).ok())
                .unwrap_or_else(|| value.parse().ok())
        })
    }

    const fn program_type(kind: EbpfProgramKind) -> &'static str {
        match kind {
            EbpfProgramKind::Ebpf => "socket",
            EbpfProgramKind::Xdp => "xdp",
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{parse_return, program_type};
        use polyasm_compiler::emit::EbpfProgramKind;

        #[test]
        fn parses_kernel_test_run_results() {
            assert_eq!(parse_return("Return value: 42\n"), Some(42));
            assert_eq!(parse_return("Return value: 0x2a\n"), Some(42));
            assert_eq!(parse_return("no result\n"), None);
        }

        #[test]
        fn maps_both_tier1_kernel_program_kinds() {
            assert_eq!(program_type(EbpfProgramKind::Ebpf), "socket");
            assert_eq!(program_type(EbpfProgramKind::Xdp), "xdp");
        }
    }
}

#[cfg(all(test, not(all(feature = "std", target_os = "linux"))))]
mod tests {
    use alloc::vec;

    use polyasm_compiler::{
        emit::EbpfProgramKind,
        graph::{BasicBlock, Function, Signature, Terminator},
    };

    use super::execute;
    use crate::ErrorKind;

    #[test]
    fn unavailable_kernel_execution_fails_closed() {
        let mut function = Function::new("closed", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let error = execute(EbpfProgramKind::Ebpf, &function, 7).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnsupportedInstruction);
    }
}
