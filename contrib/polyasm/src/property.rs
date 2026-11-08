//! The runtime heterogeneous offload hints of a guest.
//!
//! A hint names a property and an architecture over a function item, a method
//! or a closure: `offload::<P, A, _>(body)` answers a callable whose every call
//! carries the hint, and polytime placement picks the machine of that call at
//! run time from the hint and the capabilities each machine declares. A hint
//! adds zero instructions to the body.

use ::core::marker::{PhantomData, Tuple};
use ::polytime_core::ir::Attributes;

use crate::{Always, Property};

/// One architecture a hint names.
pub trait Architecture {
    /// The ordinal of the architecture in the declaration order of
    /// `Architecture` of PolyASM IR.
    const ORDINAL: u8;
}

/// The architectures a hint names, each by its name alone.
pub mod arch {
    use super::Architecture;

    macro_rules! architectures {
        ($($(#[$meta:meta])* $name:ident = $ordinal:literal,)+) => {$(
            $(#[$meta])*
            pub struct $name;

            impl Architecture for $name {
                const ORDINAL: u8 = $ordinal;
            }
        )+};
    }

    architectures! {
        /// The architecture of the machine the instance enters on.
        Current = 0,
        /// PolyASM bytecode.
        Polyasm = 1,
        /// The native code of the host.
        Host = 2,
        /// WebAssembly.
        Wasm = 3,
        /// A graphics processing unit.
        Gpu = 4,
        /// A neural processing unit.
        Npu = 5,
        /// A data processing unit.
        Dpu = 6,
        /// A field-programmable gate array.
        Fpga = 7,
        /// An eBPF virtual machine.
        Ebpf = 8,
    }
}

/// The native code of a machine: a hint of it asks the machine to run the body
/// as its own code, and it names zero attributes.
pub struct Native;

impl Property for Native {
    const ATTRIBUTES: Attributes = Attributes::empty();
}

/// The callable [`offload`] answers, whose call carries the hint of `P` on `A`.
pub struct Offload<P, A, F>(F, PhantomData<(P, A)>);

/// Hints that each call of `function` runs on a machine of `A` and holds `P`,
/// and answers the callable whose call carries the hint.
pub const fn offload<P: Property, A: Architecture, F: Always<P>>(
    function: F,
) -> Offload<P, A, F> {
    Offload(function, PhantomData)
}

/// Calls the body with the hint on the call, which the call of the hint
/// declaration right ahead of it spells.
impl<P, A, F, Args> FnOnce<Args> for Offload<P, A, F>
where
    P: Property,
    A: Architecture,
    F: FnOnce<Args>,
    Args: Tuple,
{
    type Output = F::Output;

    #[inline(always)]
    extern "rust-call" fn call_once(self, args: Args) -> F::Output {
        #[cfg(target_abi = "polyasm")]
        self::hint(P::ATTRIBUTES.bits(), A::ORDINAL);
        self::enter(self.0, args)
    }
}

#[cfg(target_abi = "polyasm")]
unsafe extern "C" {
    /// Spells one hint of the call that follows it: the bits of its
    /// attributes and the ordinal of its architecture.
    #[link_name = "polyasm.hint"]
    safe fn hint(attributes: u8, architecture: u8);
}

/// Enters `function` on `args`, the one call a hint names.
#[cfg_attr(target_abi = "polyasm", inline(never))]
fn enter<F: FnOnce<Args>, Args: Tuple>(function: F, args: Args) -> F::Output {
    function.call_once(args)
}
