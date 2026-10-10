//! Lifting of any PolyASM image into the Region IR.
//!
//! A record body becomes structured statements over one interned value
//! graph: blocks become predicated straight-line code, natural loops become
//! [`ir::Loop`] statements with carried values, memory traffic becomes
//! [`ir::Stmt::Load`] and [`ir::Stmt::Store`] with byte addresses, and calls
//! stay calls. [`eval`] runs the lifted form over guest memory with the
//! machine's own meaning of every row, so a lifted record answers the bytes
//! its CPU body answers. [`raise`] reads the lifted loops as affine
//! domains, reductions, scans and indirect accesses.
//!
//! Every step reads the image alone: opcode rows, operand schemas, access
//! tables and the call graph. Names of records play no part.

pub(crate) mod access;
pub(crate) mod calls;
pub(crate) mod eval;
pub(crate) mod format;
pub(crate) mod ir;
pub(crate) mod loops;
pub(crate) mod observe;
pub(crate) mod raise;
pub(crate) mod ssa;
