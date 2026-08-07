#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub extern crate polyasm;
pub extern crate polyasm_compiler;
pub extern crate wasm_direct_core;

mod direct;
mod ebpf;
mod error;
mod feedback;
mod fixed;
mod hello;
mod hybrid;
mod interpreter;
mod limits;
mod loopback;
mod memory;
mod syscall;
mod wasm;

#[cfg(feature = "jit")]
mod jit;
#[cfg(feature = "jit")]
mod native_region;

pub use self::{
    direct::{
        DirectHost, DirectTransfer, TransferDescriptor, TransferDirection,
    },
    ebpf::{EbpfFixedMemoryExecutor, EbpfUserSpaceExecutor},
    error::{Error, ErrorKind, Result},
    feedback::{AdaptiveError, AdaptiveUpdate, RuntimeOptimizer},
    fixed::{FixedMemory, GuestMemory, MemoryLayout},
    hello::{HELLO_MESSAGE, edma_epipe_hello},
    hybrid::{
        ExecutionScope, ExecutionStats, HybridExecutor, RegionContext,
        RegionExecutor, UnsupportedRegionExecutor,
    },
    interpreter::Interpreter,
    limits::Limits,
    loopback::LoopbackHost,
    memory::{DefaultMemory, LINEAR_MEMORY_BASE, LinearMemory, PAGE_SIZE},
    syscall::{Host, SyscallBuffer, SyscallRequest, UnsupportedHost},
    value::Value,
    wasm::WasmArtifact,
};

#[cfg(all(feature = "pinned-memory", unix))]
pub use self::memory::PinnedMemory;

#[cfg(feature = "jit")]
pub use self::jit::JitFunction;
#[cfg(feature = "jit")]
pub use self::native_region::NativeRegionExecutor;

mod value;
