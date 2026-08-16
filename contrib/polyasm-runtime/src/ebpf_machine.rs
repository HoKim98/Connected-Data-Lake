// Copyright 2026 PolyASM contributors.
// SPDX-License-Identifier: Apache-2.0

//! Fixed-memory eBPF machine, call frames, and helper dispatch.

extern crate alloc;

#[path = "ebpf_machine/api.rs"]
mod api;
#[path = "ebpf_machine/arithmetic.rs"]
mod arithmetic;
#[path = "ebpf_machine/control.rs"]
mod control;
#[path = "ebpf_machine/execution.rs"]
mod execution;
#[path = "ebpf_machine/guest.rs"]
mod guest;
#[path = "ebpf_machine/host.rs"]
mod host;
#[path = "ebpf_machine/memory.rs"]
mod memory;
#[path = "ebpf_machine/model.rs"]
mod model;
#[path = "ebpf_machine/state.rs"]
mod state;
#[cfg(test)]
#[path = "ebpf_machine/tests.rs"]
mod tests;
#[path = "ebpf_machine/validation.rs"]
mod validation;

#[cfg(test)]
use polyasm_compiler::emit::ebpf::{
    USER_EBPF_LOAD_BIG_HELPER, USER_EBPF_LOAD_HELPER,
    USER_EBPF_STORE_BIG_HELPER, USER_EBPF_STORE_HELPER,
};

#[cfg(test)]
use super::isa::{BPF_CALL, BPF_JMP, Instruction};

pub(super) use self::{model::Machine, validation::validate_code};
