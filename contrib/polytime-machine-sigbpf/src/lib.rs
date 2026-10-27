//! Scalar callback emission and circuit execution.
#![no_std]

extern crate alloc;
extern crate std;


use alloc::{string::String, vec::Vec};
use wasm_direct_core::clap;

mod queue;
mod consts;
pub mod linux;
mod specialize;
mod types;
mod generate;
mod machine;
use types::{CIRCUIT_INPUT_WIRES, Gate, Options};
pub use types::{MEMORY_IOCTL, MEMORY_ROW_BYTES, MemoryRequest, memory_span};

/// The scalar callback target and its circuit representations.
#[derive(clap::Parser)]
#[command(next_help_heading = "sigBPF target")]
pub struct SigBpfMachine {
    #[arg(long = "sigbpf-format", value_enum, default_value = "bpf")]
    format: machine::Format,
    #[arg(long = "sigbpf-nodes", default_value_t = 262144)]
    nodes: u32,
    #[arg(long = "sigbpf-paths", default_value_t = 128)]
    paths: u32,
    #[arg(long = "sigbpf-steps", default_value_t = 1000000)]
    steps: u32,
    #[arg(long = "sigbpf-scalar-units")]
    scalar: bool,
    #[arg(long = "sigbpf-member-bytes", value_delimiter = ',')]
    members: Vec<usize>,
    #[arg(long = "sigbpf-state-mask")]
    state_mask: Option<u64>,
    #[arg(
        long = "sigbpf-state-value",
        default_value_t = 0,
        requires = "state_mask"
    )]
    state_value: u64,
    #[arg(long = "sigbpf-state-initial", default_value_t = 0)]
    state_initial: u64,
    #[arg(skip)]
    running: machine::Running,
    #[arg(skip)]
    inner: core::cell::RefCell<
        alloc::boxed::Box<polytime_machine_ebpf::BpfMachine<9, 4096>>,
    >,
    #[arg(skip)]
    scratch: machine::Scratch,
}

impl Default for SigBpfMachine {
    fn default() -> Self {
        Self {
            format: machine::Format::Bpf,
            nodes: 262144,
            paths: 128,
            steps: 1000000,
            scalar: false,
            members: Vec::new(),
            state_mask: None,
            state_value: 0,
            state_initial: 0,
            running: Default::default(),
            inner: Default::default(),
            scratch: Default::default(),
        }
    }
}


