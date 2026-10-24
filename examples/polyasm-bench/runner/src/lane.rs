//! The engines one guest is measured on, and the artifact each one reads.

use clap::ValueEnum;
use serde::Serialize;

use crate::consts::{ID_SEPARATOR, NATIVE_FEATURES};

/// Which engine one lane of a measurement runs on.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Lane {
    /// The shared object on the native engine
    Native,
    /// The wasm module on Wasmtime
    Wasmtime,
    /// The PolyASM container emitted into a shared object
    PolytimeAot,
    /// The PolyASM container carried through the Cranelift frontend into a
    /// shared object
    PolytimeAotCranelift,
    /// The PolyASM container entered in the benchmarker's own process
    PolytimeJit,
}

/// Which artifact a lane reads, and how that artifact builds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Artifact {
    /// A shared object for this machine.
    Native,
    /// A WebAssembly module.
    Wasm,
    /// A PolyASM container.
    Poly,
}

impl Lane {
    /// Answers what this lane is called in a run's records.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Wasmtime => "wasmtime",
            Self::PolytimeAot => "polytime_aot",
            Self::PolytimeAotCranelift => "polytime_aot_cranelift",
            Self::PolytimeJit => "polytime_jit",
        }
    }

    /// Answers the artifact this lane reads.
    pub(crate) const fn artifact(self) -> Artifact {
        match self {
            Self::Native => Artifact::Native,
            Self::Wasmtime => Artifact::Wasm,
            Self::PolytimeAot
            | Self::PolytimeAotCranelift
            | Self::PolytimeJit => Artifact::Poly,
        }
    }

    /// Answers the PolyASM lane the benchmarker enters, for a PolyASM lane.
    pub(crate) const fn mode(self) -> Option<&'static str> {
        match self {
            Self::Native | Self::Wasmtime => None,
            Self::PolytimeAot | Self::PolytimeAotCranelift => Some("aot"),
            Self::PolytimeJit => Some("jit"),
        }
    }

    /// Answers the frontend setting the benchmarker reads, for a lane that
    /// carries the container through a frontend apart from the default one.
    pub(crate) const fn frontend(self) -> Option<[&'static str; 2]> {
        match self {
            Self::PolytimeAotCranelift => {
                Some(["--polytime-cranelift-target", "true"])
            }
            Self::Native
            | Self::Wasmtime
            | Self::PolytimeAot
            | Self::PolytimeJit => None,
        }
    }

    /// Answers the lane part a benchmark identity carries, for a PolyASM
    /// lane: the mode, with the frontend beside it where the lane names one.
    pub(crate) const fn row(self) -> Option<&'static str> {
        match self {
            Self::Native | Self::Wasmtime => None,
            Self::PolytimeAot => Some("aot"),
            Self::PolytimeAotCranelift => Some("aot-cranelift"),
            Self::PolytimeJit => Some("jit"),
        }
    }

    /// Answers the lane a benchmark identity names, among `lanes`.
    ///
    /// The benchmarker names one row `FILE::NAMESPACE::NAME::PROFILE` and adds
    /// `::LANE` on a PolyASM lane, so the file and the lane part together name
    /// the lane.
    pub(crate) fn of(id: &str, stem: &str, lanes: &[Self]) -> Option<Self> {
        let mut parts = id.split(ID_SEPARATOR);
        let file = parts.next()?;
        let mode = parts.nth(3);
        lanes.iter().copied().find(|lane| {
            lane.artifact().file(stem) == file && lane.row() == mode
        })
    }
}

impl Artifact {
    /// Answers the directory this artifact builds into and is read from.
    pub(crate) const fn directory(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Wasm => "wasm",
            Self::Poly => "poly",
        }
    }

    /// Answers the file this artifact is, given the guest's file stem; the
    /// shared object carries the `lib` prefix Cargo gives it.
    pub(crate) fn file(self, stem: &str) -> String {
        match self {
            Self::Native => format!("lib{stem}.so"),
            Self::Wasm => format!("{stem}.wasm"),
            Self::Poly => format!("{stem}.poly"),
        }
    }

    /// Answers the guest features this artifact builds with.
    pub(crate) const fn features(self) -> Option<&'static str> {
        match self {
            Self::Native => Some(NATIVE_FEATURES),
            Self::Wasm | Self::Poly => None,
        }
    }
}
