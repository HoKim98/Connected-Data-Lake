extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{Instruction, ValueType};

stable_enum! {
    /// A source language preserved by PolyASM debug information.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum SourceLanguage: u8 { C = 0, Cpp = 1, Rust = 2 }
    from_byte(u8), "Decodes a stable source-language tag."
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

stable_enum! {
    /// The optimization layer consuming a hint.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum HintKind: u8 { Machine = 0, Compiler = 1, Runtime = 2 }
    from_byte(u8), "Decodes a stable hint-kind tag."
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
    code: Vec<Instruction>,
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
            code,
            hints: Vec::new(),
            locations: Vec::new(),
            name: name.into(),
            params,
            registers,
            result,
            source: None,
        }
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
    entry: u32,
    functions: Vec<Function>,
    memory_pages: u32,
    sources: Vec<Source>,
}

impl Module {
    /// Creates an empty module with fixed linear memory.
    #[inline]
    pub const fn new(memory_pages: u32) -> Self {
        Self {
            entry: 0,
            functions: Vec::new(),
            memory_pages,
            sources: Vec::new(),
        }
    }

    /// Returns the entry function index.
    #[inline]
    pub const fn entry(&self) -> u32 {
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

    /// Returns the fixed virtual-page count.
    #[inline]
    pub const fn memory_pages(&self) -> u32 {
        self.memory_pages
    }

    /// Appends a function and returns its stable index.
    pub fn push_function(&mut self, function: Function) -> u32 {
        let index = self.functions.len() as u32;
        self.functions.push(function);
        index
    }

    /// Appends source debug information and returns its stable index.
    pub fn push_source(&mut self, source: Source) -> u32 {
        let index = self.sources.len() as u32;
        self.sources.push(source);
        index
    }

    /// Sets the entry function index.
    #[inline]
    pub fn set_entry(&mut self, entry: u32) {
        self.entry = entry
    }

    /// Returns all source debug records.
    #[inline]
    pub fn sources(&self) -> &[Source] {
        &self.sources
    }
}
