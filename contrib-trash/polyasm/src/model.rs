//! The in-memory PolyASM module: functions, sources, debug records and
//! sections.

use alloc::{string::String, vec::Vec};

use polyasm_format::stable_enum;

use crate::{Instruction, Register, Section, ValueType};

stable_enum! {
    /// A source language preserved by PolyASM debug information.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum SourceLanguage: u8 { C = 0, Cpp = 1, Rust = 2 }
    from_byte(u8), "Decodes a stable source-language tag.",
    to_byte() -> u8, "Encodes this source language as its stable tag."

    /// A MIR scope receiving a compiler-issued `Always` certificate.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AlwaysScopeKind: u8 {
        Closure = 0,
        Function = 1,
        Statement = 2,
        StatementRange = 3
    }
    from_byte(u8), "Decodes a stable compiler-scope tag.",
    to_byte() -> u8, "Encodes this compiler scope as its stable tag."

    /// The optimization layer consuming a hint.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum HintKind: u8 { Machine = 0, Compiler = 1, Runtime = 2 }
    from_byte(u8), "Decodes a stable hint-kind tag.",
    to_byte() -> u8, "Encodes this hint kind as its stable tag."
}

/// Original source bytes used for exact debug-profile recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// The exact source bytes.
    pub contents: Vec<u8>,

    /// The language the bytes are written in.
    pub language: SourceLanguage,

    /// The path the bytes were read from.
    pub path: String,
}

/// One instruction-to-source mapping.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugLocation {
    pub column: u32,
    pub line: u32,
    pub pc: u32,
    pub source: u32,
}

/// One half-open program-counter range in which a debug variable is live.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugRange {
    pub end: u32,
    pub start: u32,
}

/// One compiler-authored lexical source scope.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugScope {
    /// The enclosing scope, or [`None`] for the function root.
    pub parent: Option<u32>,
}

/// One typed projection from a MIR local to a debug-visible place.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DebugProjection {
    /// Dereferences the current place.
    Deref,
    /// Selects a field by compiler field index.
    Field(u32),
    /// Indexes with the value of a MIR local.
    Index(u32),
    /// Selects one statically indexed element.
    ConstantIndex {
        from_end: bool,
        min_length: u32,
        offset: u32,
    },
    /// Selects a statically described subslice.
    Subslice { from: u32, from_end: bool, to: u32 },
    /// Selects an enum variant by compiler variant index.
    Downcast(u32),
    /// Applies a compiler-authored opaque type cast.
    OpaqueCast,
    /// Removes an unsafe-binder layer.
    UnwrapUnsafeBinder,
}

/// A named compiler-authored variable binding and its exact live ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugVariable {
    /// The compiler MIR local index at the root of the place.
    pub local: u32,

    /// The lexical variable name.
    pub name: String,

    /// The typed place projections in application order.
    pub projections: Vec<DebugProjection>,

    /// The nonempty, sorted half-open live ranges.
    pub ranges: Vec<DebugRange>,

    /// The scalar virtual register, when the place has one.
    ///
    /// The same [`Register`] an instruction operand names, because it is the
    /// same register table.
    pub register: Option<Register>,

    /// The lexical source-scope index.
    pub scope: u32,
}

/// Preserved property report for one function, closure, or statement.
///
/// Serialized reports are untrusted audit and debugging metadata. A target
/// admission decision or a typed [`crate::property::CompilerCertificate`]
/// reanalyzes the decoded control-flow graph and reads these capability bits
/// as a report alone.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlwaysScope {
    /// The normalized graph block this scope sits in, absent for a root.
    ///
    /// An `Option`, because a root scope covers the whole callable while
    /// block zero is a real block every function has. The wire form spells
    /// the absent case as [`polyasm_format::record::NO_SCOPE_SITE`], and that
    /// spelling stops at the decoder.
    pub block: Option<u32>,

    /// The capability bits reported when the artifact is produced.
    ///
    /// For an untrusted decoded artifact this value stays a report, and the
    /// reader reanalyzes the body for authority.
    pub capabilities: u32,

    /// The instruction within [`AlwaysScope::block`], absent for a root, and
    /// the exclusive end of the range for a statement range.
    pub instruction: Option<u32>,

    /// The normalized MIR scope kind.
    pub kind: AlwaysScopeKind,
}

impl AlwaysScope {
    /// Returns the exact nonempty half-open PC range recorded for a statement.
    #[inline]
    pub const fn range(&self) -> Option<::core::ops::Range<u32>> {
        match (self.kind, self.block, self.instruction) {
            (AlwaysScopeKind::StatementRange, Some(start), Some(end)) => {
                Some(start..end)
            }
            _ => None,
        }
    }
}

/// A clock-wise, branch, or telemetry optimization hint.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hint {
    pub end: u32,
    pub kind: HintKind,
    pub start: u32,
    pub value: u64,
}

/// A typed PolyASM function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    always_scopes: Vec<AlwaysScope>,
    code: Vec<Instruction>,
    debug_scopes: Vec<DebugScope>,
    debug_variables: Vec<DebugVariable>,
    hints: Vec<Hint>,
    locations: Vec<DebugLocation>,
    name: String,
    params: Vec<ValueType>,
    registers: Vec<ValueType>,
    result: Option<ValueType>,
    source: Option<u32>,
}

/// What one typed function is defined out of.
///
/// Five named fields: `params` and `registers` are both `Vec<ValueType>`, and
/// the names hold every caller to which is which.
///
/// A definition holds what a producer always has. The debug columns, the
/// hints and the scopes start empty and arrive through the mutators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Definition {
    /// The instruction stream the body runs.
    pub code: Vec<Instruction>,

    /// What the function is called.
    pub name: String,

    /// The types of the values the function is called with.
    pub params: Vec<ValueType>,

    /// The types of the virtual registers the body holds.
    pub registers: Vec<ValueType>,

    /// The type the function answers, and an empty value where it answers zero
    /// values.
    pub result: Option<ValueType>,
}

impl Function {
    /// A typed function with a body and an empty record of its source.
    #[inline]
    pub fn defined(definition: Definition) -> Self {
        let Definition {
            code,
            name,
            params,
            registers,
            result,
        } = definition;
        Self {
            always_scopes: Vec::new(),
            code,
            debug_scopes: Vec::new(),
            debug_variables: Vec::new(),
            hints: Vec::new(),
            locations: Vec::new(),
            name,
            params,
            registers,
            result,
            source: None,
        }
    }

    /// Returns preserved property reports for normalized compiler scopes.
    ///
    /// These reports are audit metadata; target admission reanalyzes the
    /// body.
    #[inline]
    pub fn always_scopes(&self) -> &[AlwaysScope] {
        &self.always_scopes
    }

    /// Returns mutable compiler-issued scope metadata.
    #[inline]
    pub fn always_scopes_mut(&mut self) -> &mut Vec<AlwaysScope> {
        &mut self.always_scopes
    }

    /// Returns the instruction stream.
    #[inline]
    pub fn code(&self) -> &[Instruction] {
        &self.code
    }

    /// Returns a mutable instruction stream.
    #[inline]
    pub fn code_mut(&mut self) -> &mut Vec<Instruction> {
        &mut self.code
    }

    /// Returns compiler-authored lexical source scopes.
    #[inline]
    pub fn debug_scopes(&self) -> &[DebugScope] {
        &self.debug_scopes
    }

    /// Returns compiler-authored lexical variable bindings.
    #[inline]
    pub fn debug_variables(&self) -> &[DebugVariable] {
        &self.debug_variables
    }

    /// Returns the optimization hints.
    #[inline]
    pub fn hints(&self) -> &[Hint] {
        &self.hints
    }

    /// Returns the debug locations.
    #[inline]
    pub fn locations(&self) -> &[DebugLocation] {
        &self.locations
    }

    /// Returns the function name.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the parameter types.
    #[inline]
    pub fn params(&self) -> &[ValueType] {
        &self.params
    }

    /// Preserves the whole [`crate::always_scopes`] partition at once, with
    /// `root` reported for the callable and every stable bit per statement.
    ///
    /// Returns `false` and leaves the body as it stands when this body holds
    /// zero partitions.
    pub fn push_always_partition(&mut self, root: u32) -> bool {
        let Some(scopes) = crate::always_scopes(
            self,
            AlwaysScopeKind::Function,
            crate::ALWAYS_CAPABILITY_MASK,
        ) else {
            return false;
        };
        self.always_scopes.push(AlwaysScope {
            block: None,
            capabilities: root,
            instruction: None,
            kind: AlwaysScopeKind::Function,
        });
        self.always_scopes.extend(scopes.into_iter().skip(1));
        true
    }

    /// Preserves one compiler-issued function, closure, or statement marker.
    #[inline]
    pub fn push_always_scope(&mut self, scope: AlwaysScope) {
        self.always_scopes.push(scope)
    }

    /// Appends a compiler-authored lexical source scope.
    #[inline]
    pub fn push_debug_scope(&mut self, scope: DebugScope) {
        self.debug_scopes.push(scope)
    }

    /// Appends a compiler-authored lexical variable binding.
    #[inline]
    pub fn push_debug_variable(&mut self, variable: DebugVariable) {
        self.debug_variables.push(variable)
    }

    /// Appends an optimization hint.
    #[inline]
    pub fn push_hint(&mut self, hint: Hint) {
        self.hints.push(hint)
    }

    /// Appends a debug location.
    #[inline]
    pub fn push_location(&mut self, location: DebugLocation) {
        self.locations.push(location)
    }

    /// Returns all virtual-register types.
    #[inline]
    pub fn registers(&self) -> &[ValueType] {
        &self.registers
    }

    /// Returns the result type.
    #[inline]
    pub const fn result(&self) -> Option<ValueType> {
        self.result
    }

    /// Sets the original source index.
    #[inline]
    pub fn set_source(&mut self, source: Option<u32>) {
        self.source = source
    }

    /// Returns the original source index.
    #[inline]
    pub const fn source(&self) -> Option<u32> {
        self.source
    }
}

/// A self-contained executable PolyASM bytecode module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    /// The function a run begins at, absent where this module names zero
    /// entries and is a library.
    ///
    /// An [`Option`], because every reader of this indexes
    /// [`Module::functions`] by what it answers.
    ///
    /// A caller states it, so every module carries exactly the entry its
    /// caller chose.
    pub entry: Option<u32>,

    /// Every function this module defines, in the order they are encoded and
    /// indexed by.
    pub functions: Vec<Function>,

    /// How many bytes of linear memory the module runs with.
    pub memory_bytes: u64,

    /// Every container section, in encoded order.
    pub sections: Vec<Section>,

    /// Every source debug record, indexed by the functions that name one.
    pub sources: Vec<Source>,
}

impl Module {
    /// Appends a function and returns its stable index.
    ///
    /// Answers `None` where the module holds as many functions as an
    /// index names, so every index stays unique: every call and every source
    /// reference is spelled by index.
    #[inline]
    pub fn push_function(&mut self, function: Function) -> Option<u32> {
        push(&mut self.functions, function)
    }

    /// Appends an executable or metadata section.
    ///
    /// Answers `None` for the same reason [`Module::push_function`] does.
    #[inline]
    pub fn push_section(&mut self, section: Section) -> Option<u32> {
        push(&mut self.sections, section)
    }

    /// Appends source debug information and returns its stable index.
    ///
    /// Answers `None` for the same reason [`Module::push_function`] does.
    #[inline]
    pub fn push_source(&mut self, source: Source) -> Option<u32> {
        push(&mut self.sources, source)
    }
}

/// Appends one item to a module table and answers its index, or `None` where
/// the table holds as many items as a `u32` index names.
fn push<T>(table: &mut Vec<T>, item: T) -> Option<u32> {
    let index = u32::try_from(table.len()).ok()?;
    table.push(item);
    Some(index)
}
