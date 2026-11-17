//! The controller side of the file command set over WebSocket.

/// The names a directory lists for itself and for its parent, which a listing
/// leaves out.
pub(super) const DOTS: [&str; 2] = [".", ".."];

/// The name of the record a stat answers: the record of the path itself.
pub(super) const NAME: &str = "";

/// Whether a create or a directory command makes the parents of its path: the
/// mount names each directory it makes, so a command makes its own entry
/// alone.
pub(super) const PARENTS: bool = false;

/// The value of each completion: the data after the entry carries every
/// answer of a command.
pub(super) const VALUE: u32 = 0;

cfg_select! {
    windows => {
        /// The information class of SetFileInformationByHandle that sets the
        /// end of a file (`FileEndOfFileInfo` of minwinbase.h).
        pub(super) const END_OF_FILE: i32 = 6;

        /// The bytes of a `FILE_END_OF_FILE_INFO`: its one `LARGE_INTEGER`.
        pub(super) const END_OF_FILE_BYTES: u32 = 8;
    }
    _ => {}
}
