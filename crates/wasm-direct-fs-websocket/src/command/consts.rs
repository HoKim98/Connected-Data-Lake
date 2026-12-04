//! One command of the file command set over WebSocket.
#![allow(
    clippy::unusual_byte_groupings,
    reason = "the literals in this module mirror the NVMe command \
layout, whose bit fields group on the boundaries the specification \
draws, and clippy reads those groups against a four-digit habit"
)]

/// The opcode of the command that creates an empty file, in the custom range
/// of wasm-direct-core from `CustomCommandBase` on, its path carried from the
/// host to the controller.
pub(super) const CREATE: u8 = 0b110001_01;

/// The opcode of the command that creates a directory, in the custom range of
/// wasm-direct-core from `CustomCommandBase` on, its path carried from the
/// host to the controller.
pub(super) const DIRECTORY: u8 = 0b110010_01;

/// The opcode of the command that gives a file a second name, in the custom
/// range of wasm-direct-core from `CustomCommandBase` on, its two paths carried
/// from the host to the controller.
pub(super) const LINK: u8 = 0b110110_01;

/// The opcode of the command that sets the rights of a file or a directory,
/// in the custom range of wasm-direct-core from `CustomCommandBase` on, its
/// path carried from the host to the controller.
pub(super) const MODE: u8 = 0b111010_01;

/// The opcode of the command that makes a special file, a FIFO or a socket,
/// in the custom range of wasm-direct-core from `CustomCommandBase` on, its
/// path carried from the host to the controller.
pub(super) const NODE: u8 = 0b111001_01;

/// The opcode of the command that gives a file or a directory its owner, in
/// the custom range of wasm-direct-core from `CustomCommandBase` on, its path
/// carried from the host to the controller.
pub(super) const OWNER: u8 = 0b111011_01;

/// The opcode of the command that answers the target of a symbolic link, in
/// the custom range of wasm-direct-core from `CustomCommandBase` on, its path
/// carried from the host to the controller.
pub(super) const READLINK: u8 = 0b111000_01;

/// The opcode of the command that renames a file or a directory, in the custom
/// range of wasm-direct-core from `CustomCommandBase` on, its two paths carried
/// from the host to the controller.
pub(super) const RENAME: u8 = 0b110011_01;

/// The opcode of the command that sets the size of a file, in the custom range
/// of wasm-direct-core from `CustomCommandBase` on, its path carried from the
/// host to the controller.
pub(super) const RESIZE: u8 = 0b110100_01;

/// The opcode that reads space and inode counts for the filesystem of a path.
pub(super) const STATFS: u8 = 0b111100_00;

/// The opcode of the command that makes a symbolic link, in the custom range
/// of wasm-direct-core from `CustomCommandBase` on, its path and its target
/// carried from the host to the controller.
pub(super) const SYMLINK: u8 = 0b110111_01;

/// The opcode of the command that sets the modification time of a file or a
/// directory, in the custom range of wasm-direct-core from
/// `CustomCommandBase` on, its path carried from the host to the controller.
pub(super) const TIMES: u8 = 0b110101_01;
