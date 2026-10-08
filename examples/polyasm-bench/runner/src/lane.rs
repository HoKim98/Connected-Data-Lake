//! The engines one guest is measured on.

use clap::ValueEnum;
use serde::Serialize;

use crate::consts::{ID_SEPARATOR, NATIVE_FEATURES};

/// Which engine one lane of a measurement is taken on.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Lane {
    /// hand the shared object to the native engine
    Native,
    /// hand the wasm module to Wasmtime
    Wasmtime,
    /// emit the PolyASM container into a shared object and enter the image
    PolytimeAot,
    /// enter the PolyASM container in the benchmarker's own process
    PolytimeJit,
}

/// Which artifact a lane reads, and how that artifact is built.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Artifact {
    /// a shared object for this machine
    Native,
    /// a WebAssembly module
    Wasm,
    /// a PolyASM container
    Poly,
}

impl Lane {
    /// Answers what this lane is called in a run's records.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Wasmtime => "wasmtime",
            Self::PolytimeAot => "polytime_aot",
            Self::PolytimeJit => "polytime_jit",
        }
    }

    /// Answers the artifact this lane reads.
    pub(crate) const fn artifact(self) -> Artifact {
        match self {
            Self::Native => Artifact::Native,
            Self::Wasmtime => Artifact::Wasm,
            Self::PolytimeAot | Self::PolytimeJit => Artifact::Poly,
        }
    }

    /// Answers the PolyASM lane the benchmarker enters, where this lane is
    /// one.
    pub(crate) const fn mode(self) -> Option<&'static str> {
        match self {
            Self::Native | Self::Wasmtime => None,
            Self::PolytimeAot => Some("aot"),
            Self::PolytimeJit => Some("jit"),
        }
    }

    /// Answers the lane a benchmark identity names, among `lanes`.
    ///
    /// The benchmarker names one row `FILE::NAMESPACE::NAME::PROFILE` and adds
    /// `::MODE` on a PolyASM lane, so the file and the mode together name the
    /// lane.
    pub(crate) fn of(id: &str, stem: &str, lanes: &[Self]) -> Option<Self> {
        let mut parts = id.split(ID_SEPARATOR);
        let file = parts.next()?;
        let mode = parts.nth(3);
        lanes.iter().copied().find(|lane| {
            lane.artifact().file(stem) == file && lane.mode() == mode
        })
    }
}

impl Artifact {
    /// Answers the directory this artifact is built into and read from.
    pub(crate) const fn directory(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Wasm => "wasm",
            Self::Poly => "poly",
        }
    }

    /// Answers the file this artifact is, given the guest's file stem.
    ///
    /// The shared object carries the `lib` prefix cargo gives it.
    pub(crate) fn file(self, stem: &str) -> String {
        match self {
            Self::Native => format!("lib{stem}.so"),
            Self::Wasm => format!("{stem}.wasm"),
            Self::Poly => format!("{stem}.poly"),
        }
    }

    /// Answers the guest features this artifact is built with.
    pub(crate) const fn features(self) -> Option<&'static str> {
        match self {
            Self::Native => Some(NATIVE_FEATURES),
            Self::Wasm | Self::Poly => None,
        }
    }
}
