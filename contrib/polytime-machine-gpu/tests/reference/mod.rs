//! Frozen pre-retirement lowering, used only as a differential test oracle.
#![allow(dead_code, unused_imports)]
pub mod consts;
pub mod emit;
pub mod float;
pub mod select;
pub mod sink;
pub mod options {
    pub use polytime_machine_gpu::GpuMachineOptions;
}
pub mod machine {
    pub use polytime_machine_gpu::Emitted;
}
