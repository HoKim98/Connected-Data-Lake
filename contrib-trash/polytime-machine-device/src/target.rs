//! Stable names at device compiler and execution boundaries.

use ::alloc::{string::String, vec::Vec};

/// A Verilog language revision selected explicitly for an elaborator.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum VerilogStandard {
    Verilog2005,
    SystemVerilog2005,
    #[default]
    SystemVerilog2012,
}

impl VerilogStandard {
    /// Icarus Verilog's exact argument for this revision.
    #[inline]
    pub const fn icarus_argument(self) -> &'static str {
        match self {
            Self::Verilog2005 => "-g2005",
            Self::SystemVerilog2005 => "-g2005-sv",
            Self::SystemVerilog2012 => "-g2012",
        }
    }
}

/// A registered PolyASM FPGA board target.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FpgaBoard {
    XilinxZynq7000At100Mhz,
    XilinxAlveoU250At250Mhz,
    IntelAgilexAt300Mhz,
}

impl FpgaBoard {
    /// The target name shared with `polyasm-format`.
    #[inline]
    pub const fn target(self) -> &'static str {
        match self {
            Self::XilinxZynq7000At100Mhz => "xilinx-zynq-7000-100mhz",
            Self::XilinxAlveoU250At250Mhz => "xilinx-alveo-u250-250mhz",
            Self::IntelAgilexAt300Mhz => "intel-agilex-300mhz",
        }
    }

    /// The Yosys synthesis pass where Yosys has an exact family model.
    #[inline]
    pub const fn yosys_pass(self) -> Option<&'static str> {
        match self {
            Self::XilinxZynq7000At100Mhz => Some("synth_xilinx -family xc7"),
            Self::XilinxAlveoU250At250Mhz => Some("synth_xilinx -family xcu"),
            Self::IntelAgilexAt300Mhz => None,
        }
    }
}

/// An NVIDIA PTX compute target.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ComputeCapability {
    major: u8,
    minor: u8,
}

impl ComputeCapability {
    /// Accepts the major/minor form PTX `sm_MM` and `sm_MMM` targets name:
    /// a major of one or two digits and a one-digit minor, as Blackwell's
    /// `12.0` and `sm_120` spell it.
    #[inline]
    pub const fn checked(major: u8, minor: u8) -> Option<Self> {
        if major == 0 || major > 99 || minor > 9 {
            return None;
        }
        Some(Self { major, minor })
    }

    /// The architecture generation.
    #[inline]
    pub const fn major(self) -> u8 {
        self.major
    }

    /// The architecture revision within its generation.
    #[inline]
    pub const fn minor(self) -> u8 {
        self.minor
    }

    /// Writes the `sm_MM` or `sm_MMM` target without relying on host
    /// formatting.
    pub fn ptx_target(self) -> String {
        let mut target = String::from("sm_");
        if self.major > 9 {
            target.push(char::from(b'0' + self.major / 10));
        }
        target.push(char::from(b'0' + self.major % 10));
        target.push(char::from(b'0' + self.minor));
        target
    }
}

/// PTX assembler optimization selected at the artifact boundary.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum PtxOptimization {
    O0,
    O1,
    O2,
    #[default]
    O3,
}

impl PtxOptimization {
    /// `ptxas` argument for this level.
    #[inline]
    pub const fn argument(self) -> &'static str {
        match self {
            Self::O0 => "-O0",
            Self::O1 => "-O1",
            Self::O2 => "-O2",
            Self::O3 => "-O3",
        }
    }
}

/// A DPA/DPU AArch64 instruction set revision.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum DpuArchitecture {
    Armv8A,
    #[default]
    Armv8_1AWithLse,
    Armv8_2AWithLse,
}

impl DpuArchitecture {
    /// GNU assembler argument for this exact revision.
    #[inline]
    pub const fn assembler_argument(self) -> &'static str {
        match self {
            Self::Armv8A => "-march=armv8-a",
            Self::Armv8_1AWithLse => "-march=armv8.1-a+lse",
            Self::Armv8_2AWithLse => "-march=armv8.2-a+lse",
        }
    }
}

/// A P4 control-plane/data-plane architecture.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum P4Architecture {
    Bmv2V1Model,
    Bmv2Psa,
    DpdkPna,
}

impl P4Architecture {
    /// Arguments used by the portable `p4c` driver.
    #[inline]
    pub const fn compiler_arguments(self) -> [&'static str; 4] {
        match self {
            Self::Bmv2V1Model => ["--target", "bmv2", "--arch", "v1model"],
            Self::Bmv2Psa => ["--target", "bmv2", "--arch", "psa"],
            Self::DpdkPna => ["--target", "dpdk", "--arch", "pna"],
        }
    }
}

/// Where an external runner says the artifact executes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExecutionPlace {
    VirtualMachine,
    BareMetal,
}

/// The child status a run expects; nonzero succeeds only when named explicitly.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ExpectedExit {
    #[default]
    Success,
    Code(i32),
}

impl ExpectedExit {
    /// Answers whether an observed normal exit is the requested one.
    #[inline]
    pub const fn accepts(self, code: Option<i32>) -> bool {
        match self {
            Self::Success => matches!(code, Some(0)),
            Self::Code(expected) => {
                matches!(code, Some(actual) if actual == expected)
            }
        }
    }
}

/// One identifier safe to embed in a compiler's own command language.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identifier(String);

impl Identifier {
    /// Checks the conservative identifier common to Verilog, PTX and P4.
    pub fn checked(text: &str) -> Option<Self> {
        let mut bytes = text.bytes();
        let first = bytes.next()?;
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return None;
        }
        if !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
            return None;
        }
        Some(Self(String::from(text)))
    }

    /// The checked spelling.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Which physical CUDA device a launcher must enter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CudaDevice {
    pub(crate) ordinal: u32,
    pub(crate) name: String,
    pub(crate) capability: ComputeCapability,
    pub(crate) memory_mib: u64,
}

impl CudaDevice {
    /// NVIDIA's stable device ordinal from the driver inventory.
    #[inline]
    pub const fn ordinal(&self) -> u32 {
        self.ordinal
    }

    /// Driver-reported device name.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Driver-reported compute capability.
    #[inline]
    pub const fn capability(&self) -> ComputeCapability {
        self.capability
    }

    /// Driver-reported global memory in MiB.
    #[inline]
    pub const fn memory_mib(&self) -> u64 {
        self.memory_mib
    }
}

/// One BMv2 switch port binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P4Interface {
    pub port: u16,
    pub name: String,
}

impl P4Interface {
    /// Answers `PORT@NAME` only for a nonempty, delimiter-free device name.
    pub fn argument(&self) -> Option<String> {
        if self.name.is_empty()
            || self.name.bytes().any(|byte| byte == b'@' || byte == 0)
        {
            return None;
        }
        let mut digits = Vec::new();
        let mut value = self.port;
        loop {
            digits.push(b'0' + u8::try_from(value % 10).ok()?);
            value /= 10;
            if value == 0 {
                break;
            }
        }
        let mut answer =
            String::with_capacity(digits.len() + 1 + self.name.len());
        for digit in digits.into_iter().rev() {
            answer.push(char::from(digit));
        }
        answer.push('@');
        answer.push_str(&self.name);
        Some(answer)
    }
}
