pub mod accelerator;
mod canonical;
pub mod ebpf;
pub mod llvm;
pub mod rust;
pub mod verilog;
pub mod wasm;

pub use self::{
    accelerator::{CudaEmitter, DpaEmitter, P4Emitter, PtxEmitter},
    canonical::CanonicalAotFunction,
    ebpf::{EbpfEmitter, EbpfProgramKind, UserEbpfEmitter},
    llvm::LlvmBridgeEmitter,
    rust::{RustEmitMode, RustEmitter},
    verilog::{
        AtomicImplementation, FPGA_TARGET_NAMES, FpgaBoard, VerilogEmitter,
    },
    wasm::{WasmEmission, WasmEmitter},
};

pub(crate) fn canonicalize_aot(
    function: &crate::graph::Function,
    memory_pages: u32,
) -> crate::Result<CanonicalAotFunction> {
    let clif = crate::CraneliftBridge.legalize_aot(function, memory_pages)?;
    CanonicalAotFunction::from_clif(function, &clif, memory_pages)
}

mod binary {
    extern crate alloc;

    use alloc::vec::Vec;

    macro_rules! signed_leb {
        ($name:ident, $integer:ty) => {
            pub fn $name(mut value: $integer, output: &mut Vec<u8>) {
                loop {
                    let byte = value as u8 & 0x7f;
                    value >>= 7;
                    let done = (value == 0 && byte & 0x40 == 0)
                        || (value == -1 && byte & 0x40 != 0);
                    output.push(if done { byte } else { byte | 0x80 });
                    if done {
                        break;
                    }
                }
            }
        };
    }

    signed_leb!(push_i32_leb, i32);
    signed_leb!(push_i64_leb, i64);

    pub fn push_u32_leb(mut value: u32, output: &mut Vec<u8>) {
        loop {
            let byte = value as u8 & 0x7f;
            value >>= 7;
            output.push(if value == 0 { byte } else { byte | 0x80 });
            if value == 0 {
                break;
            }
        }
    }
}
