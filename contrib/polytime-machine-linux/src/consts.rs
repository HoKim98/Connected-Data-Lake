//! Every constant of this crate.

use ::core::ffi::c_long;

/// The commands of the `bpf` system call: the creation of a map, the read
/// and the write of one element, the load of a program and the kernel
/// program-run boundary.
pub(crate) const MAP_CREATE: c_long = 0;
pub(crate) const MAP_LOOKUP: c_long = 1;
pub(crate) const MAP_UPDATE: c_long = 2;
pub(crate) const PROG_LOAD: c_long = 5;
pub(crate) const PROG_RUN: c_long = 10;

/// The array map type, whose one element holds a guest allocation.
pub(crate) const ARRAY: u32 = 2;

/// The socket filter program type, which the kernel program-run boundary
/// steps over a packet.
pub(crate) const SOCKET_FILTER: u32 = 1;

/// The license every loaded program declares.
pub(crate) const LICENSE: &[u8] = b"GPL\0";

/// The bytes of `bpf_attr` every command is handed.
pub(crate) const ATTRIBUTE: usize = 160;

/// The bytes the kernel program-run boundary holds for its packet.
pub(crate) const PACKET: usize = 16;
