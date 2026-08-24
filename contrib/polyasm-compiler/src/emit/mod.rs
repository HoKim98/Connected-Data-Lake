macro_rules! define_canonical_module {
    (
        visibility = private;
        debug = $debug_policy:ident;
    ) => {
        define_canonical_module!(@define [] $debug_policy);
    };
    (
        visibility = pub(super);
        debug = $debug_policy:ident;
    ) => {
        define_canonical_module!(@define [pub(super)] $debug_policy);
    };
    (@define [$($visibility:tt)*] $debug_policy:ident) => {
        $($visibility)* struct CanonicalModule {
            module: $crate::graph::Module,
        }

        impl CanonicalModule {
            $($visibility)* fn new(
                source: &$crate::graph::Module,
            ) -> $crate::Result<Self> {
                let mut functions =
                    ::alloc::vec::Vec::with_capacity(source.functions.len());
                for (function_index, function) in
                    source.functions.iter().enumerate()
                {
                    let canonical = super::canonicalize_aot(
                        function,
                        source.memory_pages,
                    )
                    .map_err(|error| {
                        error.at_function(function_index as u32)
                    })?;
                    functions.push(canonical.function().clone());
                }
                Ok(Self {
                    module: $crate::graph::Module {
                        functions,
                        entry: source.entry,
                        memory_pages: source.memory_pages,
                        debug: define_canonical_module!(
                            @debug $debug_policy, source
                        ),
                    },
                })
            }

            #[inline]
            $($visibility)* const fn module(&self) -> &$crate::graph::Module {
                &self.module
            }
        }
    };
    (@debug preserve, $source:ident) => {
        $source.debug.clone()
    };
    (@debug remove, $source:ident) => {
        None
    };
}

pub mod accelerator;
mod canonical;
pub mod ebpf;
mod ebpf_abi;
mod ebpf_elf;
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

const FLOAT_TYPE_NAMES: [(crate::graph::ValueType, &str); 2] = [
    (crate::graph::ValueType::F32, "float"),
    (crate::graph::ValueType::F64, "double"),
];

fn float_type_name(ty: crate::graph::ValueType) -> Option<&'static str> {
    FLOAT_TYPE_NAMES
        .iter()
        .find_map(|&(candidate, name)| (candidate == ty).then_some(name))
}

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
