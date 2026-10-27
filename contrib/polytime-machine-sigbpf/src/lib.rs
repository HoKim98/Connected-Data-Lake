//! Static signal relations over the exact eBPF image handed to Linux.
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "std")]
pub mod rtl;

use alloc::{
    alloc::{Layout, alloc, dealloc},
    vec::Vec,
};
use core::ptr::NonNull;

pub mod circuit;
mod queue;
mod consts;
pub mod linux;
pub mod signal;
mod specialize;
mod types;
pub use specialize::{ClosedState, ClosedStateImage};
pub use circuit::CircuitImage;
pub use types::{
    CIRCUIT_INPUT_WIRES, CIRCUIT_IOCTL, CIRCUIT_REQUEST_BYTES, Gate,
    MAX_CIRCUIT_GATES,
};
pub use types::{Condition, MAX_RULES, Options, Outcome, Projection, Rule};
pub use types::{MEMORY_IOCTL, MEMORY_ROW_BYTES, MemoryRequest, memory_span};

struct Heap;

// SAFETY: The global allocator supplies exclusive, aligned storage. The same
// allocator receives the original pointer and layout on release.
unsafe impl signal::Memory for Heap {
    fn allocate(&self, layout: Layout) -> Option<NonNull<u8>> {
        // SAFETY: The engine requests a nonempty layout.
        NonNull::new(unsafe { alloc(layout) })
    }

    unsafe fn release(&self, allocation: NonNull<u8>, layout: Layout) {
        // SAFETY: The Memory caller returns this live allocation with its
        // layout.
        unsafe {
            dealloc(allocation.as_ptr(), layout);
        }
    }
}

/// Classifies the full image over every combination of its scalar inputs.
pub fn admit(image: &[u8], rules: &[Rule], options: Options) -> Outcome {
    signal::admit_with(image, rules, options, &Heap)
}

/// Decode a bounded sequence of portable signal declarations.
pub fn decode_rules(bytes: &[u8]) -> Option<Vec<Rule>> {
    if bytes.is_empty()
        || !bytes.len().is_multiple_of(Rule::ENCODED_BYTES)
        || bytes.len() / Rule::ENCODED_BYTES > MAX_RULES
    {
        return None;
    }
    bytes
        .chunks_exact(Rule::ENCODED_BYTES)
        .map(Rule::from_le_bytes)
        .collect()
}

/// An immutable image and the signal relations established for those bytes.
pub struct SigBpfImage {
    bytes: Vec<u8>,
    rules: Vec<Rule>,
    outcome: Outcome,
}

impl SigBpfImage {
    /// Adapts a linked Polytime scalar body to the Linux callback ABI.
    pub fn from_scalar_body(
        body: &[u8],
        rules: Vec<Rule>,
        options: Options,
    ) -> Result<Self, Outcome> {
        if body.is_empty() || !body.len().is_multiple_of(8) {
            return Err(Outcome {
                status: 4,
                ..Outcome::default()
            });
        }
        let mut bytes = Vec::with_capacity(body.len() + 48);
        bytes.extend_from_slice(&[0xbf, 0x10, 0, 0, 0, 0, 0, 0]);
        for (destination, offset) in [(1, 0), (2, 8), (3, 16), (4, 24), (5, 32)]
        {
            bytes.extend_from_slice(&[
                0x79,
                destination,
                offset,
                0,
                0,
                0,
                0,
                0,
            ]);
        }
        bytes.extend_from_slice(body);
        Self::new(bytes, rules, options)
    }

    pub fn new(
        bytes: Vec<u8>,
        rules: Vec<Rule>,
        options: Options,
    ) -> Result<Self, Outcome> {
        let outcome = admit(&bytes, &rules, options);
        if outcome.status == 0 {
            Ok(Self {
                bytes,
                rules,
                outcome,
            })
        } else {
            Err(outcome)
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    pub fn verilog(&self, options: Options) -> Result<Vec<u8>, Outcome> {
        self.circuit(options)?.verilog()
    }

    pub fn circuit(&self, options: Options) -> Result<CircuitImage, Outcome> {
        CircuitImage::from_bpf(&self.bytes, &self.rules, options)
    }

    /// Links a Polytime body and adapts its five scalar arguments to the
    /// Linux struct_ops context. All branch displacements remain internal.
    #[cfg(feature = "polytime")]
    pub fn from_machine<const WIDTH: usize, const STEPS: usize>(
        machine: &polytime_machine_ebpf::BpfMachine<WIDTH, STEPS>,
        entry: u32,
        rules: Vec<Rule>,
        options: Options,
    ) -> Result<Self, Outcome> {
        let mut body = alloc::vec![0; machine.instructions().len() * 8];
        let Ok(length) = machine.link(entry, &mut body) else {
            return Err(Outcome {
                status: 2,
                ..Outcome::default()
            });
        };
        body.truncate(length);
        Self::from_scalar_body(&body, rules, options)
    }
}
