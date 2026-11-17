//! The completion of one command of the file command set over WebSocket.

/// The place of the Status Code in the Status Field, bits 08:01 above the
/// Phase Tag (NVM Express Base Specification, Completion Queue Entry).
pub(super) const CODE: u16 = 1;

/// The Status Field of a command that completed successfully.
pub(super) const SUCCESS: u16 = 0;

/// The place of the Status Code Type in the Status Field, bits 11:09 (NVM
/// Express Base Specification, Completion Queue Entry).
pub(super) const TYPE: u16 = 9;

/// The Status Code Type 7h, Vendor Specific, under which the Status Code
/// holds the byte of the `ErrorKind` of wasm-direct-core.
pub(super) const VENDOR: u16 = 0b111;
