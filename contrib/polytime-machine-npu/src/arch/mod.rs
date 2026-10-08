//! Device architectures grouped by vendor; each vendor branch owns its
//! instruction encoding, image layout, memory model and transport.

pub mod furiosa;

pub use self::furiosa::{Architecture as FuriosaArchitecture, WarboyConfig};

/// A device architecture by vendor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Architecture {
    /// A Furiosa architecture.
    Furiosa(FuriosaArchitecture),
}

impl Architecture {
    /// The architecture's name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Furiosa(arch) => arch.name(),
        }
    }
}
