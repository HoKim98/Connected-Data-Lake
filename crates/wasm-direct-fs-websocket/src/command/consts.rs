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

/// The opcode of the command that renames a file or a directory, in the custom
/// range of wasm-direct-core from `CustomCommandBase` on, its two paths carried
/// from the host to the controller.
pub(super) const RENAME: u8 = 0b110011_01;

/// The opcode of the command that sets the size of a file, in the custom range
/// of wasm-direct-core from `CustomCommandBase` on, its path carried from the
/// host to the controller.
pub(super) const RESIZE: u8 = 0b110100_01;
