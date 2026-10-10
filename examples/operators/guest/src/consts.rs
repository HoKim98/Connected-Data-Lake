//! Every constant this crate defines.

/// The bytes of the elapsed-nanoseconds word ahead of every answer.
pub const ELAPSED_BYTES: usize = 8;
/// The bytes of one input or output element.
pub const ELEMENT_BYTES: usize = 4;
/// The bytes of the frame header: count, operation, repeats and scale.
pub const HEADER_BYTES: usize = 32;
/// The input tensors of one row.
pub const INPUTS: usize = 3;
/// The bytes one read of standard input asks for at most.
pub const READ_BYTES: usize = 65_536;
/// The bytes of one header word.
pub const WORD_BYTES: usize = 8;
/// The work the guest publishes.
pub const WORK_NAME: &str = "run";
/// The namespace the guest publishes its work under.
pub const WORK_NAMESPACE: &str = "operators";
