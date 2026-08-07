extern crate alloc;

use alloc::string::String;

macro_rules! native_architectures {
    ($($variant:ident = $name:literal),+ $(,)?) => {
        /// A native Cranelift architecture.
        #[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub enum NativeArchitecture {
            $($variant),+
        }

        impl NativeArchitecture {
            /// Returns the Cranelift ISA name.
            #[inline]
            pub const fn cranelift_name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name),+
                }
            }

            /// Returns the current supported host architecture.
            #[allow(unreachable_code)]
            #[inline]
            pub const fn current() -> Option<Self> {
                $(
                    #[cfg(target_arch = $name)]
                    return Some(Self::$variant);
                )+
                None
            }
        }
    };
}

native_architectures! {
    Aarch64 = "aarch64",
    Riscv64 = "riscv64",
    X86_64 = "x86_64",
}

/// A compiler placement or emission target.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Target {
    Wasm,
    Rust,
    Ebpf,
    Xdp,
    Verilog(String),
    Cxl,
    Cuda,
    Dpa,
    Ptx,
    P4,
    LlvmBridge,
    Native(NativeArchitecture),
}

impl Target {
    /// Returns a stable preference rank used to break equal-cost plans.
    #[inline]
    pub const fn preference(&self) -> u8 {
        match self {
            Self::Xdp => 0,
            Self::Ebpf => 1,
            Self::Verilog(_) => 2,
            Self::Dpa => 3,
            Self::Cuda => 4,
            Self::Cxl => 5,
            Self::Ptx => 6,
            Self::P4 => 7,
            Self::Native(_) => 8,
            Self::Rust => 9,
            Self::Wasm => 10,
            Self::LlvmBridge => 11,
        }
    }
}
