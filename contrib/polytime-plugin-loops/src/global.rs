//! Every `static` this crate defines.
//!
//! There are none. A verdict belongs to the program that was read, so it is
//! held by the check that read it and never beside the process: two
//! compilations in one process must not be able to see each other's answers.
