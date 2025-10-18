use std::fmt;

#[allow(clippy::enum_variant_names)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Feature {
    WasiCli,
    WasiFilesystem,
    WasiHttp,
    WasiSockets,
}

impl fmt::Display for Feature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WasiCli => "WASI Cli".fmt(f),
            Self::WasiFilesystem => "WASI filesystem".fmt(f),
            Self::WasiHttp => "WASI HTTP".fmt(f),
            Self::WasiSockets => "WASI sockets".fmt(f),
        }
    }
}
