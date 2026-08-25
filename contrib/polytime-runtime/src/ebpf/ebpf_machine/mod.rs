//! Fixed-memory eBPF machine, call frames, and helper dispatch.

extern crate alloc;

mod api;
mod arithmetic;
mod control;
mod execution;
mod guest;
mod host;
mod memory;
mod model;
mod state;
#[cfg(test)]
mod tests;
mod validation;

#[cfg(test)]
use polytime_compiler::emit::ebpf::{
    USER_EBPF_LOAD_BIG_HELPER, USER_EBPF_LOAD_HELPER,
    USER_EBPF_STORE_BIG_HELPER, USER_EBPF_STORE_HELPER,
};

#[cfg(test)]
use crate::ebpf::isa::{BPF_CALL, BPF_JMP, Instruction};

pub(super) use self::{model::Machine, validation::validate_code};
