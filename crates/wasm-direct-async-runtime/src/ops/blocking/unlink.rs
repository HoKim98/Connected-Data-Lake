use std::{io, path::Path};

use crate::fs;

pub fn unlink(path: &Path, options: fs::UnlinkOptions) -> io::Result<()> {
    match match options {
        fs::UnlinkOptions::All => {
            let metadata = ::std::fs::metadata(path)?;
            if metadata.is_dir() {
                ::std::fs::remove_dir_all(path)
            } else {
                ::std::fs::remove_file(path)
            }
        }
        fs::UnlinkOptions::Directory => ::std::fs::remove_dir(path),
        fs::UnlinkOptions::File => ::std::fs::remove_file(path),
    } {
        Ok(()) => Ok(()),
        Err(error) => match error.kind() {
            io::ErrorKind::NotFound => Ok(()),
            _ => Err(error),
        },
    }
}
