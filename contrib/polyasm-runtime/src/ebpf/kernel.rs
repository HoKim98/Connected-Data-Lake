//! Strict Linux verifier and JIT execution for kernel-scoped eBPF regions.
//! This child is owned by `ebpf.rs` through normal module resolution.

use polyasm_compiler::{
    ModuleDigest,
    emit::EbpfProgramKind,
    graph::{Function, ValueType},
};

use crate::Result;
#[cfg(not(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
use crate::{Error, ErrorKind};

/// Returns whether this build contains the actual Linux loader boundary.
pub(super) const fn loader_compiled() -> bool {
    cfg!(all(
        feature = "linux-kernel",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))
}

/// Returns whether the raw `bpf(2)` boundary can carry this exact signature.
///
/// A loaded program receives one context pointer and reports one 32-bit
/// value, so a region with a parameter or a wider result can never complete
/// in the kernel whatever the verifier would say about its instructions.
/// Availability answers with the same predicate, because a lane offered for
/// a region it cannot enter is selected as an exhaustive optimum that is then
/// rolled back at preparation.
pub(super) fn loadable_signature(function: &Function) -> bool {
    function.signature.params.is_empty()
        && matches!(
            function.signature.returns.as_slice(),
            [] | [ValueType::I32 | ValueType::U32]
        )
}

/// Returns whether the raw Linux `bpf(2)` loader can load a probe program.
#[cfg(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
#[inline]
pub(super) fn loader_available() -> bool {
    platform::loader_available()
}

#[cfg(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub(super) fn loader_identity() -> Option<(alloc::string::String, ModuleDigest)>
{
    platform::loader_identity()
}

#[cfg(not(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
#[inline]
pub(super) const fn loader_available() -> bool {
    false
}

#[cfg(not(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
pub(super) fn loader_identity() -> Option<(alloc::string::String, ModuleDigest)>
{
    None
}

#[cfg(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub(super) use platform::PreparedKernelProgram;

#[cfg(not(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
pub(super) struct PreparedKernelProgram;

#[cfg(not(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
impl PreparedKernelProgram {
    pub(super) fn execute(&self, block: u32) -> Result<u64> {
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            block,
        ))
    }
}

/// Loads one strict program through the actual running-kernel verifier.
#[cfg(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub(super) fn prepare_loaded(
    kind: EbpfProgramKind,
    function: &Function,
    block: u32,
) -> Result<PreparedKernelProgram> {
    platform::PreparedKernelProgram::load(kind, function, block)
}

#[cfg(not(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
pub(super) fn prepare_loaded(
    _kind: EbpfProgramKind,
    _function: &Function,
    block: u32,
) -> Result<PreparedKernelProgram> {
    Err(Error::new(
        ErrorKind::UnsupportedInstruction,
        u32::MAX,
        block,
    ))
}

#[cfg(test)]
pub(super) fn execute(
    kind: EbpfProgramKind,
    function: &Function,
    block: u32,
) -> Result<u64> {
    prepare_loaded(kind, function, block)?.execute(block)
}

#[cfg(test)]
mod build_contract_tests {
    use super::loader_compiled;

    #[test]
    fn compiled_loader_matches_the_exact_feature_platform_predicate() {
        assert_eq!(
            loader_compiled(),
            cfg!(all(
                feature = "linux-kernel",
                target_os = "linux",
                any(
                    target_arch = "aarch64",
                    target_arch = "riscv64",
                    target_arch = "x86_64"
                )
            )),
        );
    }
}

#[cfg(all(
    feature = "linux-kernel",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
mod platform {
    use alloc::{string::String, vec};
    use core::{
        hint::spin_loop,
        sync::atomic::{AtomicU8, Ordering},
    };

    use polyasm_compiler::{
        ModuleDigest,
        emit::{EbpfEmitter, EbpfProgramKind},
        graph::Function,
    };

    use crate::{
        Error, ErrorKind, Result,
        linux::syscall::{self, CLOSE},
    };

    const BPF_PROG_LOAD: usize = 5;
    const BPF_PROG_TEST_RUN: usize = 10;
    const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
    const BPF_PROG_TYPE_XDP: u32 = 6;
    const BPF_ATTRIBUTE_BYTES: usize = 160;
    const VERIFIER_LOG_BYTES: usize = 64 * 1024;
    const LOADER_ID: &[u8] = b"polyasm-raw-bpf-syscall-v1";
    const LICENSE: &[u8] = b"GPL\0";
    const PROBE_UNKNOWN: u8 = 0;
    const PROBE_RUNNING: u8 = 1;
    const PROBE_UNAVAILABLE: u8 = 2;
    const PROBE_AVAILABLE: u8 = 3;
    static LOADER_PROBE: AtomicU8 = AtomicU8::new(PROBE_UNKNOWN);

    pub(super) fn loader_available() -> bool {
        loop {
            match LOADER_PROBE.load(Ordering::Acquire) {
                PROBE_AVAILABLE => return true,
                PROBE_UNAVAILABLE => return false,
                PROBE_RUNNING => spin_loop(),
                PROBE_UNKNOWN => {
                    if LOADER_PROBE
                        .compare_exchange(
                            PROBE_UNKNOWN,
                            PROBE_RUNNING,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_err()
                    {
                        continue;
                    }
                    let code = [
                        0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ];
                    let available = load_program(EbpfProgramKind::Ebpf, &code)
                        .map(|descriptor| unsafe {
                            close_descriptor(descriptor)
                        })
                        .is_ok();
                    LOADER_PROBE.store(
                        if available {
                            PROBE_AVAILABLE
                        } else {
                            PROBE_UNAVAILABLE
                        },
                        Ordering::Release,
                    );
                    return available;
                }
                _ => return false,
            }
        }
    }

    pub(super) fn loader_identity() -> Option<(String, ModuleDigest)> {
        Some((
            String::from("linux:bpf-syscall"),
            ModuleDigest::from_bytes(LOADER_ID),
        ))
    }

    pub(in crate::ebpf) struct PreparedKernelProgram {
        descriptor: i32,
    }

    impl PreparedKernelProgram {
        pub(super) fn load(
            kind: EbpfProgramKind,
            function: &Function,
            block: u32,
        ) -> Result<Self> {
            if !super::loadable_signature(function) {
                return Err(failure(ErrorKind::KernelVerifierRejected, block));
            }
            let code = EbpfEmitter::new(kind).emit(function).map_err(|_| {
                failure(ErrorKind::KernelVerifierRejected, block)
            })?;
            let descriptor = load_program(kind, &code).map_err(|error| {
                failure(
                    if error.verifier_rejected {
                        ErrorKind::KernelVerifierRejected
                    } else {
                        ErrorKind::KernelLoaderInfrastructure
                    },
                    block,
                )
            })?;
            Ok(Self { descriptor })
        }

        pub(in crate::ebpf) fn execute(&self, block: u32) -> Result<u64> {
            test_run(self.descriptor)
                .map(u64::from)
                .map_err(|()| failure(ErrorKind::Trap, block))
        }
    }

    impl Drop for PreparedKernelProgram {
        #[inline]
        fn drop(&mut self) {
            unsafe { close_descriptor(self.descriptor) };
        }
    }

    #[inline]
    fn failure(kind: ErrorKind, block: u32) -> Error {
        Error::new(kind, u32::MAX, block)
    }

    struct LoadFailure {
        verifier_rejected: bool,
    }

    fn load_program(
        kind: EbpfProgramKind,
        code: &[u8],
    ) -> core::result::Result<i32, LoadFailure> {
        if code.is_empty() || !code.len().is_multiple_of(8) {
            return Err(LoadFailure {
                verifier_rejected: true,
            });
        }
        let mut attribute = [0_u8; BPF_ATTRIBUTE_BYTES];
        let mut log = vec![0_u8; VERIFIER_LOG_BYTES];
        write_u32(&mut attribute, 0, program_type(kind));
        write_u32(&mut attribute, 4, (code.len() / 8) as u32);
        write_u64(&mut attribute, 8, code.as_ptr() as usize as u64);
        write_u64(&mut attribute, 16, LICENSE.as_ptr() as usize as u64);
        write_u32(&mut attribute, 24, 1);
        write_u32(&mut attribute, 28, log.len() as u32);
        write_u64(&mut attribute, 32, log.as_mut_ptr() as usize as u64);
        let descriptor = unsafe {
            syscall3(
                SYS_BPF,
                BPF_PROG_LOAD,
                attribute.as_ptr() as usize,
                attribute.len(),
            )
        };
        if descriptor >= 0 {
            Ok(descriptor as i32)
        } else {
            Err(LoadFailure {
                verifier_rejected: descriptor == -22
                    || log.iter().any(|byte| *byte != 0),
            })
        }
    }

    fn test_run(descriptor: i32) -> core::result::Result<u32, ()> {
        let input = [0_u8; 64];
        let mut output = [0_u8; 64];
        let mut attribute = [0_u8; BPF_ATTRIBUTE_BYTES];
        write_u32(&mut attribute, 0, descriptor as u32);
        write_u32(&mut attribute, 8, input.len() as u32);
        write_u32(&mut attribute, 12, output.len() as u32);
        write_u64(&mut attribute, 16, input.as_ptr() as usize as u64);
        write_u64(&mut attribute, 24, output.as_mut_ptr() as usize as u64);
        write_u32(&mut attribute, 32, 1);
        let result = unsafe {
            syscall3(
                SYS_BPF,
                BPF_PROG_TEST_RUN,
                attribute.as_ptr() as usize,
                attribute.len(),
            )
        };
        (result == 0).then(|| read_u32(&attribute, 4)).ok_or(())
    }

    const fn program_type(kind: EbpfProgramKind) -> u32 {
        match kind {
            EbpfProgramKind::Ebpf => BPF_PROG_TYPE_SOCKET_FILTER,
            EbpfProgramKind::Xdp => BPF_PROG_TYPE_XDP,
        }
    }

    #[inline]
    fn write_u32(buffer: &mut [u8], offset: usize, value: u32) {
        buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[inline]
    fn write_u64(buffer: &mut [u8], offset: usize, value: u64) {
        buffer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[inline]
    fn read_u32(buffer: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap())
    }

    #[inline]
    unsafe fn close_descriptor(descriptor: i32) {
        let _ = unsafe { syscall3(CLOSE, descriptor as usize, 0, 0) };
    }

    #[cfg(target_arch = "x86_64")]
    const SYS_BPF: usize = 321;
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    const SYS_BPF: usize = 280;
    unsafe fn syscall3(
        number: usize,
        arg0: usize,
        arg1: usize,
        arg2: usize,
    ) -> isize {
        // SAFETY: the caller supplies the complete Linux `bpf` or `close`
        // contract; unused syscall argument registers are zeroed explicitly.
        unsafe { syscall::call(number, [arg0, arg1, arg2, 0, 0, 0]) }
    }

    #[cfg(test)]
    mod tests {
        use super::{LOADER_ID, program_type};
        use polyasm_compiler::emit::EbpfProgramKind;

        #[test]
        fn raw_loader_generation_is_explicit() {
            assert_eq!(LOADER_ID, b"polyasm-raw-bpf-syscall-v1");
        }

        #[test]
        fn maps_both_tier1_kernel_program_kinds() {
            assert_eq!(program_type(EbpfProgramKind::Ebpf), 1);
            assert_eq!(program_type(EbpfProgramKind::Xdp), 6);
        }
    }
}

#[cfg(all(
    test,
    not(all(
        feature = "linux-kernel",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))
))]
mod tests {
    use alloc::vec;

    use polyasm_compiler::{
        emit::EbpfProgramKind,
        graph::{BasicBlock, Function, Signature, Terminator},
    };

    use super::prepare_loaded;
    use crate::ErrorKind;

    #[test]
    fn unavailable_kernel_execution_fails_closed() {
        let mut function = Function::new("closed", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let Err(error) = prepare_loaded(EbpfProgramKind::Ebpf, &function, 7)
        else {
            panic!("unavailable kernel loader accepted a program");
        };
        assert_eq!(error.kind(), ErrorKind::UnsupportedInstruction);
    }
}
