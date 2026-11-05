//! The program this frontend answers.
//!
//! [`::polytime_core::ir::Image`] is the container read back as the program
//! it spells, and it is `polytime-core`'s. It reads the `polyasm-format`
//! container through the loader's own link and decode, so every frontend that
//! ends with a container, the Cranelift and the PolyASM ones among them,
//! answers the same type, and the container format has one reading.
//! [`crate::LlvmFrontend`]'s `translate` answers it.
