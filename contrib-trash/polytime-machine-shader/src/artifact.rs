//! Portable artifacts and the register ABI of one shader invocation.

use ::alloc::string::String;
use ::core::ops::{Index, IndexMut};
pub use ::polyasm_format::register::Register;

/// Which function a compute entry launches, and its static workgroup width.
#[derive(Copy, Clone, Debug)]
pub struct Compute {
    pub record: u32,
    pub workgroup_size: ::core::num::NonZeroU32,
}

/// Which function the fragment stage enters.
#[derive(Copy, Clone, Debug)]
pub struct Fragment {
    pub color: FragmentColor,
    pub record: u32,
}

/// The returned values that supply a fragment's color.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FragmentColor {
    /// A scalar f32 return in floating R0 supplies RGB; alpha is one.
    Luminance,
    /// A Rust `#[repr(C)]` structure of four little-endian f32 fields.
    Rgba(RgbaReturn),
}

/// The actual structure-return ABI of a fragment function.
///
/// `address` receives `offset` in the private linear memory. The function
/// writes red, green, blue and alpha at byte offsets 0, 4, 8 and 12 from it.
/// The floating argument registers are explicit because LLVM and Cranelift
/// assign them differently when a hidden structure pointer is present.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RgbaReturn {
    pub address: Register,
    pub horizontal: Register,
    pub offset: u32,
    pub vertical: Register,
}

/// One invocation's fixed private linear memory, initialized before entry.
///
/// Addresses are byte offsets, the extent is exact, and initial bytes occupy
/// the prefix. The remaining bytes start at zero. Memory is private to an
/// invocation, apart from network packets and shared GPU storage allocations.
#[derive(Copy, Clone, Debug)]
pub struct LinearMemory<'a> {
    pub bytes: u32,
    pub initial: &'a [u8],
}

/// The observable result of executing one compute invocation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum ExecutionStatus {
    #[default]
    Returned = 0,
    MemoryOutOfBounds = 1,
    /// Restore had no reaching spill in this record invocation.
    UndefinedPrivateSlot = 2,
}

impl From<ExecutionStatus> for u32 {
    /// Answers the status word an invocation's `status` field carries.
    #[inline]
    fn from(status: ExecutionStatus) -> Self {
        match status {
            ExecutionStatus::Returned => 0,
            ExecutionStatus::MemoryOutOfBounds => 1,
            ExecutionStatus::UndefinedPrivateSlot => 2,
        }
    }
}

/// AOT WGSL accepted unchanged by native and browser wgpu.
///
/// Binding 0 is a read/write storage array of [`Invocation`]. Every invocation
/// reads only its own element. The array length bounds partial workgroups.
/// Record arguments and returned values keep their existing register names.
#[derive(Clone, Debug)]
pub struct ComputeShader {
    pub wgsl: String,
    pub workgroup_size: ::core::num::NonZeroU32,
}

/// A fragment program with a full-screen triangle vertex entry.
///
/// `polyasm_vertex` needs no vertex buffers. `polyasm_fragment` initializes
/// integer R0/R1 from pixel x/y and floating R0/R1 from normalized x/y.
/// [`FragmentColor`] selects a scalar luminance return or a RGBA structure;
/// the scalar ABI reads its color from the return register alone. The
/// engine supplies the render target's format; no surface or operating
/// system is embedded in the artifact.
#[derive(Clone, Debug)]
pub struct FragmentShader {
    pub wgsl: String,
}

/// One invocation's register file, also its transport representation.
///
/// The WGSL layout is 388 bytes with four-byte alignment. Each integer is
/// a named `{ lower: u32, upper: u32 }` pair; host transfer encodes its
/// complete value in little-endian order. Portable WGSL needs no optional
/// 64-bit type. Arithmetic widths are selected by the opcode, independently of
/// storage.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Invocation {
    pub integer: RegisterFile<u64>,
    pub floating: RegisterFile<f32>,
    pub status: ExecutionStatus,
}

/// A shader register file addressed exclusively by the register enum.
#[derive(Clone, Debug, PartialEq)]
pub struct RegisterFile<Value> {
    values: [Value; Register::EVERY.len()],
}

impl<Value: Copy + Default> Default for RegisterFile<Value> {
    #[inline]
    fn default() -> Self {
        Self {
            values: [Value::default(); Register::EVERY.len()],
        }
    }
}

impl<Value> Index<Register> for RegisterFile<Value> {
    type Output = Value;

    #[inline]
    fn index(&self, register: Register) -> &Self::Output {
        &self.values[usize::from(register.number())]
    }
}

impl<Value> IndexMut<Register> for RegisterFile<Value> {
    #[inline]
    fn index_mut(&mut self, register: Register) -> &mut Self::Output {
        &mut self.values[usize::from(register.number())]
    }
}

impl Invocation {
    pub const BYTES: usize = 388;
}

/// The already-emitted text of one instruction, for `Machine::region`.
#[derive(Copy, Clone, Debug)]
pub struct Selected {
    pub(crate) bytes: [u8; 2048],
    pub(crate) length: usize,
}

impl Default for Selected {
    fn default() -> Self {
        Self {
            bytes: [0; 2048],
            length: 0,
        }
    }
}
