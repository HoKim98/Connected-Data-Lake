extern crate alloc;

use alloc::{string::String, vec::Vec};

use polyasm_format::stable_enum;

use crate::{Instruction, Section, ValueType};

stable_enum! {
    /// A source language preserved by PolyASM debug information.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum SourceLanguage: u8 { C = 0, Cpp = 1, Rust = 2 }
    from_byte(u8), "Decodes a stable source-language tag.",
    to_byte() -> u8, "Encodes this source language as its stable tag."

    /// A MIR scope receiving compiler-issued `Always` evidence.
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
    contents: Vec<u8>,
    language: SourceLanguage,
    path: String,
}

impl Source {
    /// Creates source debug information.
    #[inline]
    pub fn new(
        language: SourceLanguage,
        path: impl Into<String>,
        contents: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            contents: contents.into(),
            language,
            path: path.into(),
        }
    }

    /// Returns the exact source bytes.
    #[inline]
    pub fn contents(&self) -> &[u8] {
        &self.contents
    }

    /// Returns the source language.
    #[inline]
    pub const fn language(&self) -> SourceLanguage {
        self.language
    }

    /// Returns the source path.
    #[inline]
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// One instruction-to-source mapping.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugLocation {
    pub column: u32,
    pub line: u32,
    pub pc: u32,
    pub source: u32,
}

impl DebugLocation {
    /// Creates an instruction-to-source mapping.
    #[inline]
    pub const fn new(pc: u32, source: u32, line: u32, column: u32) -> Self {
        Self {
            column,
            line,
            pc,
            source,
        }
    }
}

/// One half-open program-counter range in which a debug variable is live.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugRange {
    pub end: u32,
    pub start: u32,
}

impl DebugRange {
    /// Creates a half-open live range.
    #[inline]
    pub const fn new(start: u32, end: u32) -> Self {
        Self { end, start }
    }
}

/// One compiler-authored lexical source scope.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugScope {
    parent: Option<u32>,
}

impl DebugScope {
    /// Creates a lexical scope whose parent is an earlier scope.
    #[inline]
    pub const fn new(parent: Option<u32>) -> Self {
        Self { parent }
    }

    /// Returns the parent scope, or `None` for the function root.
    #[inline]
    pub const fn parent(&self) -> Option<u32> {
        self.parent
    }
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
    local: u32,
    name: String,
    projections: Vec<DebugProjection>,
    ranges: Vec<DebugRange>,
    register: Option<u16>,
    scope: u32,
}

impl DebugVariable {
    /// Creates one lexical variable binding.
    #[inline]
    pub fn new(
        name: impl Into<String>,
        scope: u32,
        local: u32,
        register: Option<u16>,
        projections: Vec<DebugProjection>,
        ranges: Vec<DebugRange>,
    ) -> Self {
        Self {
            local,
            name: name.into(),
            projections,
            ranges,
            register,
            scope,
        }
    }

    /// Returns the compiler MIR local index at the root of the place.
    #[inline]
    pub const fn local(&self) -> u32 {
        self.local
    }

    /// Returns the lexical variable name.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the typed place projections in application order.
    #[inline]
    pub fn projections(&self) -> &[DebugProjection] {
        &self.projections
    }

    /// Returns the nonempty, sorted half-open live ranges.
    #[inline]
    pub fn ranges(&self) -> &[DebugRange] {
        &self.ranges
    }

    /// Returns the scalar virtual register, when the place has one.
    #[inline]
    pub const fn register(&self) -> Option<u16> {
        self.register
    }

    /// Returns the lexical source-scope index.
    #[inline]
    pub const fn scope(&self) -> u32 {
        self.scope
    }
}

/// Preserved property report for one function, closure, or statement.
///
/// Serialized reports are untrusted audit and debugging metadata. A target
/// admission decision or typed [`crate::property::Proof`] must reanalyze the
/// decoded control-flow graph instead of trusting these capability bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlwaysScope {
    /// The normalized graph block this scope sits in, absent for a root.
    ///
    /// An `Option` and not a reserved number: a root scope covers the whole
    /// callable and there is no block it sits in, while block zero is a real
    /// block every function has. The wire form does spell the absent case as
    /// [`polyasm_format::record::NO_SCOPE_SITE`], because a fixed-width
    /// field has to
    /// carry something, and that spelling stops at the decoder.
    block: Option<u32>,
    capabilities: u32,
    /// The instruction within [`AlwaysScope::block`], absent for a root, and
    /// the exclusive end of the range for a statement range.
    instruction: Option<u32>,
    kind: AlwaysScopeKind,
}

impl AlwaysScope {
    /// Creates one preserved scope report for a site inside the body.
    #[inline]
    pub const fn new(
        kind: AlwaysScopeKind,
        block: u32,
        instruction: u32,
        capabilities: u32,
    ) -> Self {
        Self {
            block: Some(block),
            capabilities,
            instruction: Some(instruction),
            kind,
        }
    }

    /// Creates the report covering a whole callable.
    ///
    /// A root names no block and no instruction, so it is built by its own
    /// constructor rather than by handing [`AlwaysScope::new`] a number that
    /// means "nowhere". The kind is still the caller's, because a root is
    /// either a function or a closure and the verifier checks which.
    #[inline]
    pub const fn root(kind: AlwaysScopeKind, capabilities: u32) -> Self {
        Self {
            block: None,
            capabilities,
            instruction: None,
            kind,
        }
    }

    /// Creates one report from the two fields as the wire form carries them.
    ///
    /// The decoder is the only caller: it has already turned each field's
    /// reserved spelling into `None`, and this is where those two `Option`s
    /// enter the model. Nothing above the decoder builds a scope this way.
    #[inline]
    pub const fn decoded(
        kind: AlwaysScopeKind,
        block: Option<u32>,
        instruction: Option<u32>,
        capabilities: u32,
    ) -> Self {
        Self {
            block,
            capabilities,
            instruction,
            kind,
        }
    }

    /// Records the compiler's requested property for the exact nonempty
    /// half-open instruction range `start..end`.
    ///
    /// Like every [`AlwaysScope`], this is audit metadata after serialization;
    /// decoded capability bits never grant target admission.
    #[inline]
    pub const fn statement_range(
        start: u32,
        end: u32,
        capabilities: u32,
    ) -> Self {
        Self {
            block: Some(start),
            capabilities,
            instruction: Some(end),
            kind: AlwaysScopeKind::StatementRange,
        }
    }

    /// Returns the normalized graph block, absent for a root scope.
    #[inline]
    pub const fn block(&self) -> Option<u32> {
        self.block
    }

    /// Returns the capability bits reported when the artifact is produced.
    ///
    /// This value is not proof authority for an untrusted decoded artifact.
    #[inline]
    pub const fn capabilities(&self) -> u32 {
        self.capabilities
    }

    /// Returns the instruction within `block`, absent for a root scope.
    #[inline]
    pub const fn instruction(&self) -> Option<u32> {
        self.instruction
    }

    /// Returns the normalized MIR scope kind.
    #[inline]
    pub const fn kind(&self) -> AlwaysScopeKind {
        self.kind
    }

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

impl Hint {
    /// Creates a hint covering `start..end` instructions.
    #[inline]
    pub const fn new(kind: HintKind, start: u32, end: u32, value: u64) -> Self {
        Self {
            end,
            kind,
            start,
            value,
        }
    }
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

impl Function {
    /// Creates a typed function.
    pub fn new(
        name: impl Into<String>,
        params: Vec<ValueType>,
        result: Option<ValueType>,
        registers: Vec<ValueType>,
        code: Vec<Instruction>,
    ) -> Self {
        Self {
            always_scopes: Vec::new(),
            code,
            debug_scopes: Vec::new(),
            debug_variables: Vec::new(),
            hints: Vec::new(),
            locations: Vec::new(),
            name: name.into(),
            params,
            registers,
            result,
            source: None,
        }
    }

    /// Returns preserved property reports for normalized compiler scopes.
    ///
    /// These reports are audit metadata, not target-admission authority.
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
    /// Returns `false` and preserves nothing when this body has no partition.
    pub fn push_always_partition(&mut self, root: u32) -> bool {
        let Some(scopes) = crate::always_scopes(
            self,
            AlwaysScopeKind::Function,
            crate::ALWAYS_CAPABILITY_MASK,
        ) else {
            return false;
        };
        self.always_scopes
            .push(AlwaysScope::root(AlwaysScopeKind::Function, root));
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
    entry: Option<u32>,
    functions: Vec<Function>,
    memory_bytes: u64,
    sections: Vec<Section>,
    sources: Vec<Source>,
}

impl Module {
    /// Creates an empty module with fixed linear memory.
    #[inline]
    pub const fn new(memory_bytes: u64) -> Self {
        Self {
            entry: Some(0),
            functions: Vec::new(),
            memory_bytes,
            sections: Vec::new(),
            sources: Vec::new(),
        }
    }

    /// Answers the function a run begins at, absent where this module names
    /// no entry and is a library.
    ///
    /// An `Option` rather than the container's reserved ordinal: every reader
    /// of this indexes [`Module::functions`] by what it answers, and a
    /// reserved ordinal handed to one of them is a lookup past the end of
    /// that table. A new module names function zero, which is what it named
    /// before this is an `Option`.
    #[inline]
    pub const fn entry(&self) -> Option<u32> {
        self.entry
    }

    /// Returns all functions.
    #[inline]
    pub fn functions(&self) -> &[Function] {
        &self.functions
    }

    /// Returns all mutable functions.
    #[inline]
    pub fn functions_mut(&mut self) -> &mut Vec<Function> {
        &mut self.functions
    }

    /// Returns the whole of this module's linear memory, in bytes.
    ///
    /// Fixed at link time and never grown, so this is both the size of the
    /// memory and the one bound every access is checked against.
    #[inline]
    pub const fn memory_bytes(&self) -> u64 {
        self.memory_bytes
    }

    /// Appends a function and returns its stable index.
    ///
    /// Answers `None` where the module already holds as many functions as an
    /// index can name. An index that wrapped would name a function already
    /// there, and every call and every source reference is spelled by index.
    #[inline]
    pub fn push_function(&mut self, function: Function) -> Option<u32> {
        let Ok(index) = u32::try_from(self.functions.len()) else {
            return None;
        };
        self.functions.push(function);
        Some(index)
    }

    /// Appends an executable or metadata section.
    ///
    /// Answers `None` for the same reason [`Module::push_function`] does.
    #[inline]
    pub fn push_section(&mut self, section: Section) -> Option<u32> {
        let Ok(index) = u32::try_from(self.sections.len()) else {
            return None;
        };
        self.sections.push(section);
        Some(index)
    }

    /// Appends source debug information and returns its stable index.
    ///
    /// Answers `None` for the same reason [`Module::push_function`] does.
    #[inline]
    pub fn push_source(&mut self, source: Source) -> Option<u32> {
        let Ok(index) = u32::try_from(self.sources.len()) else {
            return None;
        };
        self.sources.push(source);
        Some(index)
    }

    /// Returns all container sections in encoded order.
    #[inline]
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Names the function a run begins at, or none to make this a library.
    #[inline]
    pub fn set_entry(&mut self, entry: Option<u32>) {
        self.entry = entry
    }

    /// Returns all source debug records.
    #[inline]
    pub fn sources(&self) -> &[Source] {
        &self.sources
    }
}
