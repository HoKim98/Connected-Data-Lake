//! Every choice one C or C++ translation is made under, named once.
//!
//! Nothing in the lowering spells a path, a register number, a width or a
//! limit as a literal, and nothing here spells one either: every default is
//! a `crate::consts` name, because a tuning value is a constant and a
//! constant lives in one file. What this struct adds is the long flag and
//! the environment variable that let one be overridden without a rebuild.

use ::alloc::{string::String, vec::Vec};
use ::clap::Parser;
use ::polyasm_format::register::Register;

use crate::consts::{
    ADDRESS_REGISTER, CONSTANTS_BASE, CXX_STANDARD, ENTRY_NAME, ENTRY_RECORD,
    FIRST_TEMPORARY, FRAME_ALIGNMENT, INLINE_COPY_BYTES, JUMP_TABLE_LIMIT,
    LIBCLANG_SEARCH, REGISTER_LOCALS, REGISTER_OBJECT_BYTES, RESULT_REGISTER,
    STANDARD, TEMPORARY_REGISTERS, TRIPLE, UNIT_NAME,
};

fn parse_register(value: &str) -> Result<Register, String> {
    value
        .parse::<u8>()
        .ok()
        .and_then(Register::named)
        .ok_or_else(|| String::from("the register is outside the PolyASM file"))
}

/// The choices one translation is made under.
#[derive(Clone, Debug, Parser)]
#[command(name = "polytime-frontend-c")]
pub struct Options {
    /// The shared objects the clang index API is looked for in, in order.
    #[arg(
        long = "c-libclang",
        env = "POLYTIME_C_LIBCLANG",
        default_value = LIBCLANG_SEARCH
    )]
    pub libclang: String,

    /// The C standard a `.c` unit is read under.
    #[arg(
        long = "c-standard",
        env = "POLYTIME_C_STANDARD",
        default_value = STANDARD
    )]
    pub standard: String,

    /// The C++ standard a `.cpp` unit is read under.
    #[arg(
        long = "c-cxx-standard",
        env = "POLYTIME_C_CXX_STANDARD",
        default_value = CXX_STANDARD
    )]
    pub cxx_standard: String,

    /// The target triple clang lays types out for.
    #[arg(
        long = "c-triple",
        env = "POLYTIME_C_TRIPLE",
        default_value = TRIPLE
    )]
    pub triple: String,

    /// One further argument handed to clang, repeatable.
    ///
    /// This is where an include path or a macro definition goes, so a unit
    /// that needs one does not need a change here.
    #[arg(long = "c-argument", env = "POLYTIME_C_ARGUMENT")]
    pub arguments: Vec<String>,

    /// The name the parser gives a unit that arrived as bytes.
    #[arg(
        long = "c-unit-name",
        env = "POLYTIME_C_UNIT_NAME",
        default_value = UNIT_NAME
    )]
    pub unit_name: String,

    /// The record a run of the built program is entered at.
    #[arg(
        long = "c-entry-record",
        env = "POLYTIME_C_ENTRY_RECORD",
        default_value_t = ENTRY_RECORD
    )]
    pub entry_record: u32,

    /// The name of the function a run is entered at, where the unit defines
    /// one.
    ///
    /// Looked up by name after the whole unit is lowered, so the entry does
    /// not depend on the order the definitions are written in.
    #[arg(
        long = "c-entry-name",
        env = "POLYTIME_C_ENTRY_NAME",
        default_value = ENTRY_NAME
    )]
    pub entry_name: String,

    /// The guest address the program's read-only data is placed at.
    #[arg(
        long = "c-constants-base",
        env = "POLYTIME_C_CONSTANTS_BASE",
        default_value_t = CONSTANTS_BASE
    )]
    pub constants_base: u64,

    /// The register a record answers its result in.
    #[arg(
        long = "c-result-register",
        env = "POLYTIME_C_RESULT_REGISTER",
        value_parser = parse_register,
        default_value = RESULT_REGISTER
    )]
    pub result_register: Register,

    /// The lowest register a temporary can be taken from.
    #[arg(
        long = "c-first-temporary",
        env = "POLYTIME_C_FIRST_TEMPORARY",
        value_parser = parse_register,
        default_value = FIRST_TEMPORARY
    )]
    pub first_temporary: Register,

    /// How many registers above [`Options::first_temporary`] temporaries may
    /// use.
    #[arg(
        long = "c-temporary-registers",
        env = "POLYTIME_C_TEMPORARY_REGISTERS",
        default_value_t = TEMPORARY_REGISTERS
    )]
    pub temporary_registers: u8,

    /// The register an address is computed in when a spelling needs one.
    #[arg(
        long = "c-address-register",
        env = "POLYTIME_C_ADDRESS_REGISTER",
        value_parser = parse_register,
        default_value = ADDRESS_REGISTER
    )]
    pub address_register: Register,

    /// How many locals a record may keep in registers.
    #[arg(
        long = "c-register-locals",
        env = "POLYTIME_C_REGISTER_LOCALS",
        default_value_t = REGISTER_LOCALS
    )]
    pub register_locals: u8,

    /// The largest object still placed in a register when it is eligible.
    #[arg(
        long = "c-register-object-bytes",
        env = "POLYTIME_C_REGISTER_OBJECT_BYTES",
        default_value_t = REGISTER_OBJECT_BYTES
    )]
    pub register_object_bytes: u32,

    /// The alignment a record's frame is rounded up to.
    #[arg(
        long = "c-frame-alignment",
        env = "POLYTIME_C_FRAME_ALIGNMENT",
        default_value_t = FRAME_ALIGNMENT
    )]
    pub frame_alignment: u32,

    /// The most arms one `switch` may lower into a jump table.
    ///
    /// Above this the arms are lowered as a chain of comparisons instead, so
    /// a sparse `switch` over a wide range never builds a table the size of
    /// that range.
    #[arg(
        long = "c-jump-table-limit",
        env = "POLYTIME_C_JUMP_TABLE_LIMIT",
        default_value_t = JUMP_TABLE_LIMIT
    )]
    pub jump_table_limit: u32,

    /// The largest aggregate copied inline by one store per word.
    #[arg(
        long = "c-inline-copy-bytes",
        env = "POLYTIME_C_INLINE_COPY_BYTES",
        default_value_t = INLINE_COPY_BYTES
    )]
    pub inline_copy_bytes: u32,
}

impl Default for Options {
    /// Parses an empty command line, so the defaults are the parser's own.
    ///
    /// That is what keeps a default stated exactly once: written here as well,
    /// the two spellings could drift and a caller that constructed
    /// `Options` directly would get different behaviour from one that
    /// parsed no arguments.
    #[inline]
    fn default() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}

impl Options {
    /// Answers the clang command line one unit of `language` is read under.
    #[must_use]
    pub fn clang_arguments(&self, language: crate::Language) -> Vec<String> {
        let mut arguments = Vec::with_capacity(self.arguments.len() + 6);
        arguments.push(String::from("-x"));
        arguments.push(String::from(language.clang_name()));
        arguments.push(::alloc::format!(
            "-std={}",
            match language {
                crate::Language::C => self.standard.as_str(),
                crate::Language::Cxx => self.cxx_standard.as_str(),
            }
        ));
        arguments.push(String::from("-target"));
        arguments.push(self.triple.clone());
        arguments.push(String::from("-ffreestanding"));
        arguments.extend(self.arguments.iter().cloned());
        arguments
    }
}
