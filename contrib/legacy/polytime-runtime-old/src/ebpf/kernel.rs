//! Strict Linux verifier and JIT execution for kernel-scoped eBPF regions.
//! This child is owned by `ebpf.rs` through normal module resolution.

use polytime_compiler::{
    ModuleId,
    emit::EbpfProgramKind,
    graph::{Function, ValueType},
};

use crate::Result;
::polyasm_format::polyasm_supported_host! { not(feature = "host-linux")
    use crate::{Error, ErrorKind};
}

/// Returns whether this build contains the actual Linux loader boundary.
pub(super) const fn loader_compiled() -> bool {
    ::polyasm_format::polyasm_supported_host!(cfg(feature = "host-linux"))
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

::polyasm_format::polyasm_supported_host! { all(feature = "host-linux")
    /// Returns whether the raw Linux `bpf(2)` loader can load a probe program.
    #[inline]
    pub(super) fn loader_available() -> bool {
        platform::loader_available()
    }
}

::polyasm_format::polyasm_supported_host! { all(feature = "host-linux")
    pub(super) fn loader_identity()
    -> Option<(::alloc::string::String, ModuleId)> {
        platform::loader_identity()
    }
}

::polyasm_format::polyasm_supported_host! { not(feature = "host-linux")
    #[inline]
    pub(super) const fn loader_available() -> bool {
        false
    }
}

::polyasm_format::polyasm_supported_host! { not(feature = "host-linux")
    pub(super) fn loader_identity()
    -> Option<(::alloc::string::String, ModuleId)> {
        None
    }
}

::polyasm_format::polyasm_supported_host! { all(feature = "host-linux")
    pub(super) use platform::PreparedKernelProgram;
}

::polyasm_format::polyasm_supported_host! { not(feature = "host-linux")
    pub(super) struct PreparedKernelProgram;
}

::polyasm_format::polyasm_supported_host! { not(feature = "host-linux")
    impl PreparedKernelProgram {
        #[inline]
        pub(super) fn execute(&self, block: u32) -> Result<u64> {
            Err(Error::new(
                ErrorKind::UnsupportedInstruction,
                u32::MAX,
                block,
            ))
        }
    }
}

::polyasm_format::polyasm_supported_host! { all(feature = "host-linux")
    /// Loads one strict program through the actual running-kernel verifier.
    pub(super) fn prepare_loaded(
        kind: EbpfProgramKind,
        function: &Function,
        block: u32,
    ) -> Result<PreparedKernelProgram> {
        platform::PreparedKernelProgram::load(kind, function, block)
    }
}

::polyasm_format::polyasm_supported_host! { not(feature = "host-linux")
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
    use crate::ebpf::kernel::loader_compiled;

    #[test]
    fn compiled_loader_matches_the_exact_feature_platform_predicate() {
        assert_eq!(
            loader_compiled(),
            ::polyasm_format::polyasm_supported_host!(cfg(
                feature = "host-linux"
            )),
        );
    }
}

::polyasm_format::polyasm_supported_host! { all(feature = "host-linux")
    mod platform {
        use alloc::{string::String, vec};
        use core::{
            hint::spin_loop,
            sync::atomic::{AtomicU8, Ordering},
        };

        use polytime_compiler::{
            ModuleId,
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
        const LOADER_ID: &str = "polyasm-raw-bpf-syscall-v1";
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
                            0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        ];
                        let available =
                            load_program(EbpfProgramKind::Ebpf, &code)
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

        pub(super) fn loader_identity() -> Option<(String, ModuleId)> {
            Some((String::from("linux:bpf-syscall"), ModuleId::new(LOADER_ID)?))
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
                    return Err(failure(
                        ErrorKind::KernelVerifierRejected,
                        block,
                    ));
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

            #[inline]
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
        ) -> ::core::result::Result<i32, LoadFailure> {
            if code.is_empty() || !code.len().is_multiple_of(8) {
                return Err(LoadFailure {
                    verifier_rejected: true,
                });
            }
            let mut attribute = [0_u8; BPF_ATTRIBUTE_BYTES];
            let mut log = vec![0_u8; VERIFIER_LOG_BYTES];
            if fill_load_attribute(&mut attribute, kind, code, &mut log)
                .is_none()
            {
                return Err(LoadFailure {
                    verifier_rejected: false,
                });
            }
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

        fn test_run(descriptor: i32) -> ::core::result::Result<u32, ()> {
            let input = [0_u8; 64];
            let mut output = [0_u8; 64];
            let mut attribute = [0_u8; BPF_ATTRIBUTE_BYTES];
            fill_run_attribute(
                &mut attribute,
                descriptor,
                &input,
                &mut output,
            )
            .ok_or(())?;
            let result = unsafe {
                syscall3(
                    SYS_BPF,
                    BPF_PROG_TEST_RUN,
                    attribute.as_ptr() as usize,
                    attribute.len(),
                )
            };
            (result == 0)
                .then(|| read_u32(&attribute, 4))
                .flatten()
                .ok_or(())
        }

        /// Fills the load attribute block the `BPF_PROG_LOAD` call reads.
        ///
        /// Answers `None` where the block is narrower than the fields the
        /// loader names, or where a length outruns the `u32` the kernel
        /// reads it as. Both are refusals of this loader rather than of the
        /// program, which is why the caller reports them as infrastructure
        /// and not as a verifier rejection.
        fn fill_load_attribute(
            attribute: &mut [u8],
            kind: EbpfProgramKind,
            code: &[u8],
            log: &mut [u8],
        ) -> Option<()> {
            write_u32(attribute, 0, program_type(kind))?;
            write_u32(attribute, 4, u32::try_from(code.len() / 8).ok()?)?;
            write_u64(attribute, 8, code.as_ptr() as usize as u64)?;
            write_u64(attribute, 16, LICENSE.as_ptr() as usize as u64)?;
            write_u32(attribute, 24, 1)?;
            write_u32(attribute, 28, u32::try_from(log.len()).ok()?)?;
            write_u64(attribute, 32, log.as_mut_ptr() as usize as u64)?;
            Some(())
        }

        /// Fills the run attribute block the `BPF_PROG_TEST_RUN` call reads.
        ///
        /// Answers `None` on the same terms as [`fill_load_attribute`].
        fn fill_run_attribute(
            attribute: &mut [u8],
            descriptor: i32,
            input: &[u8],
            output: &mut [u8],
        ) -> Option<()> {
            write_u32(attribute, 0, descriptor as u32)?;
            write_u32(attribute, 8, u32::try_from(input.len()).ok()?)?;
            write_u32(attribute, 12, u32::try_from(output.len()).ok()?)?;
            write_u64(attribute, 16, input.as_ptr() as usize as u64)?;
            write_u64(attribute, 24, output.as_mut_ptr() as usize as u64)?;
            write_u32(attribute, 32, 1)?;
            Some(())
        }

        const fn program_type(kind: EbpfProgramKind) -> u32 {
            match kind {
                EbpfProgramKind::Ebpf => BPF_PROG_TYPE_SOCKET_FILTER,
                EbpfProgramKind::Xdp => BPF_PROG_TYPE_XDP,
            }
        }

        /// Writes one little-endian `u32` field of an attribute block.
        ///
        /// Answers `None` where the block does not reach the field, so a
        /// block sized for an older kernel's structure is refused rather than
        /// partly filled.
        #[inline]
        fn write_u32(
            buffer: &mut [u8],
            offset: usize,
            value: u32,
        ) -> Option<()> {
            let end = offset.checked_add(4)?;
            buffer
                .get_mut(offset..end)?
                .copy_from_slice(&value.to_le_bytes());
            Some(())
        }

        /// Writes one little-endian `u64` field of an attribute block.
        ///
        /// Answers `None` on the same terms as [`write_u32`].
        #[inline]
        fn write_u64(
            buffer: &mut [u8],
            offset: usize,
            value: u64,
        ) -> Option<()> {
            let end = offset.checked_add(8)?;
            buffer
                .get_mut(offset..end)?
                .copy_from_slice(&value.to_le_bytes());
            Some(())
        }

        /// Reads one little-endian `u32` field back out of an attribute block.
        ///
        /// Answers `None` on the same terms as [`write_u32`].
        #[inline]
        fn read_u32(buffer: &[u8], offset: usize) -> Option<u32> {
            let end = offset.checked_add(4)?;
            let field: [u8; 4] =
                buffer.get(offset..end).and_then(|f| f.try_into().ok())?;
            Some(u32::from_le_bytes(field))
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
            // contract; unused syscall argument registers are zeroed
            // explicitly.
            unsafe { syscall::call(number, [arg0, arg1, arg2, 0, 0, 0]) }
        }

        #[cfg(test)]
        mod tests {
            use polytime_compiler::emit::EbpfProgramKind;

            use crate::ebpf::kernel::platform::{LOADER_ID, program_type};

            #[test]
            fn raw_loader_generation_is_explicit() {
                assert_eq!(LOADER_ID, "polyasm-raw-bpf-syscall-v1");
            }

            #[test]
            fn maps_both_tier1_kernel_program_kinds() {
                assert_eq!(program_type(EbpfProgramKind::Ebpf), 1);
                assert_eq!(program_type(EbpfProgramKind::Xdp), 6);
            }
        }
    }
}

::polyasm_format::polyasm_supported_host! {
    all(test) not(feature = "host-linux")
    mod tests {
        use alloc::vec;

        use polytime_compiler::{
            emit::EbpfProgramKind,
            graph::{BasicBlock, Function, Signature, Terminator},
        };

        use crate::ErrorKind;

        use crate::ebpf::kernel::prepare_loaded;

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
}
