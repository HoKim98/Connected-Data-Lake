//! What a relocatable record was in the source, and the ABI it promises.

use alloc::{string::String, vec::Vec};
use polyasm_format::executable::AbiParam;

/// Compiler-preserved source callable identity.
///
/// The compiler reads it off the monomorphized item a record came from, so a
/// final link tells a closure from a function from the record alone.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CallableKind {
    /// A declaration whose definition lies outside this object.
    Unknown = 0,
    /// A function, an associated function or a constructor.
    Function = 1,
    /// A closure or a synthetic coroutine body.
    Closure = 2,
}

impl CallableKind {
    /// Answers the kind two declarations of one symbol share, and an empty
    /// answer where they name two different kinds.
    pub const fn merge(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Unknown, kind) | (kind, Self::Unknown) => Some(kind),
            (Self::Function, Self::Function) => Some(Self::Function),
            (Self::Closure, Self::Closure) => Some(Self::Closure),
            (Self::Function, Self::Closure)
            | (Self::Closure, Self::Function) => None,
        }
    }
}

/// The ABI and source identity one linked record promises its callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionSignature {
    /// What the record was in the source.
    pub callable_kind: CallableKind,
    /// The symbol the record is linked under.
    pub name: String,
    /// The parameters the record is called with.
    pub params: Vec<AbiParam>,
    /// The values the record answers.
    pub returns: Vec<AbiParam>,
}
