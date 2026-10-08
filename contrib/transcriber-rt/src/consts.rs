//! Every constant this crate defines.

pub(crate) mod asr {
    /// The device name that picks the CPU.
    pub(crate) const PREFIX_CPU: &str = "cpu";
    /// The prefix of a device name that picks a GPU by its index.
    pub(crate) const PREFIX_GPU: &str = "gpu:";
}
