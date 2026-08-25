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

macro_rules! compiler_targets {
    ($($variant:ident $(($value:ty))? = $preference:literal),+ $(,)?) => {
        /// A compiler placement or emission target.
        #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub enum Target {
            $($variant $(($value))?),+
        }

        impl Target {
            /// Returns a stable preference rank used to break equal-cost plans.
            #[inline]
            pub const fn preference(&self) -> u8 {
                match self {
                    $(compiler_targets!(@pattern $variant $(($value))?) => $preference,)+
                }
            }
        }
    };
    (@pattern $variant:ident) => { Self::$variant };
    (@pattern $variant:ident ($value:ty)) => { Self::$variant(..) };
}

compiler_targets! {
    Wasm = 10,
    Rust = 9,
    Ebpf = 1,
    Xdp = 0,
    Verilog(String) = 2,
    Cxl = 5,
    Cuda = 4,
    Dpa = 3,
    Ptx = 6,
    P4 = 7,
    LlvmBridge = 11,
    Native(NativeArchitecture) = 8,
}
