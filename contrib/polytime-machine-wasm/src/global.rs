//! Every `static` this crate defines.
//!
//! There are none, and that is the point of the file existing: a machine
//! writes bytes into what it was lent and holds every other thing it needs in
//! the value the caller made, so nothing here outlives a call or is shared
//! between two of them. A reader who wants to know whether emitting
//! WebAssembly touches process-wide state reads this file and is finished,
//! rather than searching the crate to find nothing.
