use std::{fs::DirBuilder, io, path::Path};

pub fn mkdir(path: &Path, recursive: bool) -> io::Result<()> {
    DirBuilder::new().recursive(recursive).create(path)
}
