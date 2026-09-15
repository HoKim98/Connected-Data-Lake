//! CUDA validation ABI constants.
use core::ffi::CStr;

pub const ENTRY: &CStr = c"polytime_entry";
pub const ONE: u32 = 1;
pub const ZERO: u32 = 0;

#[derive(Clone, Copy, Debug)]
pub enum Stage {
    Initialize,
    Device,
    PreviousContext,
    RetainContext,
    SelectContext,
    Module,
    Function,
    AllocateMemory,
    UploadMemory,
    AllocateOutput,
    InitializeOutput,
    Launch,
    Synchronize,
    Download,
}
