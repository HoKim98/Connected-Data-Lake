//! NPU/TPU targets are grouped by vendor; each branch owns its instruction
//! encoding, image layout, memory model and transport. A future TPU branch
//! need not expose PCI or the Linux sysfs conventions used by Furiosa.
pub mod furiosa;
pub use furiosa::{Architecture as FuriosaArchitecture, WarboyConfig};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Architecture {
    Furiosa(FuriosaArchitecture),
}
impl Architecture {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Furiosa(arch) => arch.name(),
        }
    }
}
