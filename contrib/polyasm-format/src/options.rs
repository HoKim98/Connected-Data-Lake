//! Build-stage options every PolyASM image is compiled and linked under.
//!
//! These are decisions the build makes, not ones a guest may make for itself:
//! a guest that named its own heap would fix a runtime geometry its compiler
//! is the one answerable for. One struct carries them so the AOT linker and
//! the JIT read the same declaration rather than each reading an environment
//! of its own.

extern crate alloc;

use alloc::{string::String, vec::Vec};

pub use crate::consts::{
    Boundary, HEAP_BASE_SYMBOL, HEAP_END_SYMBOL, HeapExtent, boundary,
    heap_bytes, heap_grain,
};

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", command(next_help_heading = "PolyASM build"))]
pub struct BuildOptions {
    /// Whether the Cranelift verifier runs over every lowered body.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polyasm-verify",
            env = "POLYASM_VERIFY",
            default_value_t = false,
            action = ::clap::ArgAction::Set,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            value_parser = ::clap::builder::BoolishValueParser::new(),
        )
    )]
    pub verify: bool,

    /// Arguments a JIT-executed image is entered with.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polyasm-jit-arg",
            env = "POLYASM_JIT_ARGS",
            value_delimiter = ' '
        )
    )]
    pub jit_args: Vec<String>,
}

impl Default for BuildOptions {
    #[inline]
    fn default() -> Self {
        Self {
            verify: false,
            jit_args: Vec::new(),
        }
    }
}

#[cfg(feature = "clap")]
impl BuildOptions {
    #[inline]
    pub fn from_env() -> Self {
        <Self as ::clap::Parser>::parse_from([env!("CARGO_PKG_NAME")])
    }
}

#[cfg(test)]
mod tests {
    use super::{HeapExtent, heap_bytes, heap_grain};
    use crate::{access::access, executable::Opcode};

    /// The grain is wide enough for every access the registry can name.
    ///
    /// The claim [`heap_grain`] makes, held against the registry rather than
    /// restated: a heap placed on this grain has a first byte that every
    /// memory row of the instruction set can land a whole access on. The walk
    /// is the whole tag space and the count is what carries it — a judge that
    /// found no row at all would pass on an empty set, which is the way this
    /// kind of test lies.
    #[test]
    fn the_grain_admits_every_access_the_registry_names() {
        let grain = heap_grain().bytes();
        let mut judged = 0_usize;
        for tag in 0..=u16::MAX {
            let Some(opcode) = Opcode::from_tag(tag) else {
                continue;
            };
            let Some(access) = access(opcode) else {
                continue;
            };
            assert!(
                access.width.bytes() <= grain,
                "{opcode:?} names {} bytes and the heap grain is {grain}",
                access.width.bytes(),
            );
            judged += 1;
        }
        assert!(judged > 0, "no row of the registry names an access");
    }

    /// The grain is a modulus, so a placement can be rounded up to it.
    #[test]
    fn the_grain_is_a_modulus() {
        assert!(heap_grain().bytes().is_power_of_two());
    }

    /// A heap nothing placed has no length, and says so.
    ///
    /// Both symbols of an image no PolyASM linker placed resolve to the same
    /// address, and the two ends the other way round are an extent read
    /// backwards. Neither is a heap of zero bytes and neither may answer one.
    #[test]
    fn a_heap_nothing_placed_has_no_length() {
        assert_eq!(heap_bytes(HeapExtent { base: 0, end: 0 }), None);
        assert_eq!(
            heap_bytes(HeapExtent {
                base: 0x0009_7e64,
                end: 0x0009_7e64,
            }),
            None,
        );
        assert_eq!(
            heap_bytes(HeapExtent {
                base: 0xff7f_f000,
                end: 0x0009_7e64,
            }),
            None,
        );
    }

    /// A placed heap is the bytes between the two ends the linker fixed.
    #[test]
    fn a_placed_heap_is_the_bytes_between_its_ends() {
        let bytes = heap_bytes(HeapExtent {
            base: 0x0009_7e64,
            end: 0xff7f_f000,
        });
        assert_eq!(
            bytes.map(::core::num::NonZeroUsize::get),
            Some(0xff76_719c),
        );
    }
}
