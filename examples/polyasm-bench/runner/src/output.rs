//! Where a command's results go: the file its `--output` names.

use std::{
    fmt::Display,
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::Path,
};

/// Opens the handle a command writes its results through.
pub(crate) fn open(path: &Path) -> io::Result<BufWriter<File>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(BufWriter::new(File::create(path)?))
}

/// One `key<TAB>value` line per fact, flushed as each fact stands.
pub(crate) struct Facts {
    /// The handle every fact is written through.
    sink: BufWriter<File>,
    /// Whether every fact also reaches the log as one info event.
    logged: bool,
}

impl Facts {
    /// Opens the facts of one command.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            sink: open(path)?,
            logged: false,
        })
    }

    /// Opens the facts of one command, each fact also logged.
    pub(crate) fn logged(path: &Path) -> io::Result<Self> {
        Ok(Self {
            sink: open(path)?,
            logged: true,
        })
    }

    /// Writes one fact.
    pub(crate) fn say(
        &mut self,
        key: impl Display,
        value: impl Display,
    ) -> io::Result<()> {
        if self.logged {
            ::wasm_direct_core::tracing::info!(%key, %value, "one fact");
        }
        writeln!(self.sink, "{key}\t{value}")?;
        self.sink.flush()
    }
}
