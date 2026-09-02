//! One translation unit, read as clang saw it and written as [`CIr`].
//!
//! The walk is two passes and they are separated for one reason: C and C++
//! both let a body name something declared after it, so nothing can be
//! lowered until every record ordinal and every global's address is settled.
//! [`Lowering::declare`] settles them and [`Lowering::define`] lowers.
//!
//! What becomes what:
//!
//! * A defined function -- and a defined non-virtual C++ member function --
//!   becomes one record, named by its **mangled** name. C++ overloading,
//!   namespacing and template instantiation are then not this frontend's
//!   problems at all: clang has already given each of them a distinct linker
//!   name, and a distinct linker name is a distinct record.
//! * A declared but undefined function whose linker name is a registered
//!   PolyASM host operation becomes one host call. C spells that with an
//!   `asm` label, which is the only portable way to give a C identifier a
//!   name containing `::`, and it is read here through the same mangling
//!   that names a record.
//! * A file-scope object becomes bytes in
//!   [`::polyasm_format::ir::Program::constants`] at a fixed offset, and
//!   every use of it materialises [`crate::Options::constants_base`] plus
//!   that offset.
//! * Everything else -- a type, a `typedef`, an uninstantiated template, a
//!   `using` -- contributes nothing, because clang has already applied it to
//!   the things that do.

pub mod body;
pub mod expr;
pub mod oper;
pub mod regs;
pub mod stmt;

use ::alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use ::polyasm_format::{ir::Program, syscall};
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    CIr, Language, Options,
    clang::{Cursor, CursorKind, Unit},
    layout::{Scalar, Shape, shape_of},
};

pub use crate::consts::NO_RECORD;

/// What a call site resolves to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Callee {
    /// A record of this program, reached directly.
    Record(u32),

    /// A registered host operation, reached by its identifier.
    Host(u8),
}

/// One file-scope object.
#[derive(Copy, Clone, Debug)]
pub struct Global {
    /// Where the object's bytes start in the program's constants.
    pub offset: u32,

    /// What the object is.
    pub shape: Shape,
}

/// One function this unit defines.
#[derive(Clone, Debug)]
pub struct Defined {
    /// The record ordinal this function was given.
    pub ordinal: u32,

    /// The linker name the record answers to.
    pub name: String,

    /// The cursor the body hangs from.
    pub cursor: Cursor,

    /// Whether the function is a C++ member function taking `this`.
    pub member: bool,
}

/// The state one unit is lowered through.
pub struct Lowering<'a> {
    /// The parsed unit every cursor comes from.
    pub unit: &'a Unit,

    /// The choices this translation is made under.
    pub options: &'a Options,

    /// The caller's own source bytes.
    ///
    /// Kept because clang answers a byte offset for every cursor but will
    /// not say which clause of a `for` header a child came from, and the
    /// only thing that does say is where the header's semicolons are.
    pub source: &'a [u8],

    /// The program being built.
    pub ir: CIr,

    /// Every function this unit defines, in record order.
    pub defined: Vec<Defined>,

    /// What each linker name a call may reach resolves to.
    ///
    /// Keyed by the linker name rather than by a cursor, because a call site
    /// names whichever declaration was in scope and a definition further
    /// down the file is a different cursor carrying the same name.
    pub callees: BTreeMap<String, Callee>,

    /// Where each file-scope object landed, by linker name.
    pub globals: BTreeMap<String, Global>,
}

impl<'a> Lowering<'a> {
    /// Opens a lowering over one parsed unit.
    #[must_use]
    pub fn new(
        unit: &'a Unit,
        options: &'a Options,
        source: &'a [u8],
    ) -> Self {
        Self {
            unit,
            options,
            source,
            ir: CIr::new(options.entry_record),
            defined: Vec::new(),
            callees: BTreeMap::new(),
            globals: BTreeMap::new(),
        }
    }

    /// Reads the whole unit and answers the program it became.
    ///
    /// # Errors
    ///
    /// Answers `Err` at the first construct this frontend has no PolyASM
    /// spelling for, naming the construct and where it was written.
    pub fn run(mut self, language: Language) -> Result<CIr> {
        let root = self.unit.root();
        self.declare(root, language)?;
        let defined = ::core::mem::take(&mut self.defined);
        for function in &defined {
            self.ir.open(function.name.clone());
            body::Body::lower(&mut self, function)?;
        }
        self.defined = defined;
        if self.ir.commit().is_err() {
            bail!(Other, "the staged prologues could not be committed")
        }
        if self.ir.compact().is_err() {
            bail!(Other, "the program's dead steps could not be dropped")
        }
        if let Some(entry) = self.ir.ordinal(&self.options.entry_name) {
            self.ir.set_entry(entry);
        }
        Ok(self.ir)
    }

    /// Settles every record ordinal, every host call and every global.
    ///
    /// A record declaration is descended into only for C++, because that is
    /// the only language in which one carries a definition; a C `struct`
    /// carries members and nothing to lower.
    fn declare(&mut self, cursor: Cursor, language: Language) -> Result<()> {
        for child in self.unit.children(cursor) {
            if !self.unit.site(child).main {
                continue;
            }
            match self.unit.kind(child) {
                CursorKind::Namespace | CursorKind::LinkageSpec => {
                    self.declare(child, language)?;
                }
                CursorKind::ClassDecl
                | CursorKind::StructDecl
                | CursorKind::UnionDecl
                    if language == Language::Cxx =>
                {
                    self.declare(child, language)?;
                }
                CursorKind::FunctionDecl | CursorKind::CxxMethod => {
                    self.declare_function(child)?;
                }
                CursorKind::VarDecl => self.declare_global(child)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn declare_function(&mut self, cursor: Cursor) -> Result<()> {
        let name = self.name_of(cursor);
        if self.unit.is_definition(cursor) {
            if self.unit.kind(cursor) == CursorKind::CxxMethod
                && self.unit.is_virtual_method(cursor)
            {
                let site = self.unit.site(cursor);
                bail!(
                    Unsupported,
                    "`{name}` is virtual, and a virtual dispatch has no \
                     PolyASM spelling (line {})",
                    site.line,
                )
            }
            let member = self.unit.kind(cursor) == CursorKind::CxxMethod
                && !self.unit.is_static_method(cursor);
            if self.callees.contains_key(&name)
                && self.defined.iter().any(|held| held.name == name)
            {
                return Ok(());
            }
            let ordinal = self.defined.len() as u32;
            self.callees.insert(name.clone(), Callee::Record(ordinal));
            self.defined.push(Defined {
                ordinal,
                name,
                cursor,
                member,
            });
            return Ok(());
        }
        if let Some(descriptor) = syscall::compiler_by_name(&name) {
            self.callees
                .insert(name, Callee::Host(descriptor.id() as u8));
        }
        Ok(())
    }

    fn declare_global(&mut self, cursor: Cursor) -> Result<()> {
        let ty = self.unit.ty(cursor);
        let shape = shape_of(self.unit, ty)?;
        let bytes = self.initial_bytes(cursor, shape)?;
        let offset = self.ir.intern(&bytes, shape.align());
        self.globals
            .insert(self.name_of(cursor), Global { offset, shape });
        Ok(())
    }

    /// Answers the bytes one file-scope object begins life holding.
    ///
    /// Clang folds the initialiser, so a `const` table, an enumerator
    /// arithmetic expression and a `sizeof` all arrive here as values rather
    /// than as trees to evaluate. An initialiser this frontend cannot read
    /// leaves the object zeroed, which is what C promises of one written
    /// with no initialiser at all.
    pub(crate) fn initial_bytes(
        &self,
        cursor: Cursor,
        shape: Shape,
    ) -> Result<Vec<u8>> {
        let mut bytes = ::alloc::vec![0_u8; shape.bytes() as usize];
        let Some(initialiser) = self.unit.initialiser(cursor) else {
            return Ok(bytes);
        };
        self.write_initial(initialiser, shape, 0, &mut bytes);
        Ok(bytes)
    }

    fn write_initial(
        &self,
        cursor: Cursor,
        shape: Shape,
        at: usize,
        bytes: &mut [u8],
    ) {
        match shape {
            Shape::Void => {}
            Shape::Scalar(scalar) => {
                self.write_scalar(cursor, scalar, at, bytes);
            }
            Shape::Aggregate { .. } => {
                self.write_aggregate(cursor, at, bytes);
            }
        }
    }

    fn write_scalar(
        &self,
        cursor: Cursor,
        scalar: Scalar,
        at: usize,
        bytes: &mut [u8],
    ) {
        let width = scalar.bytes() as usize;
        if at + width > bytes.len() {
            return;
        }
        match scalar {
            Scalar::Single => {
                if let Some(value) = self.unit.constant_double(cursor) {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "a `float` initialiser is a `float`"
                    )]
                    let narrowed = value as f32;
                    bytes[at..at + width]
                        .copy_from_slice(&narrowed.to_le_bytes());
                }
            }
            Scalar::Double => {
                if let Some(value) = self.unit.constant_double(cursor) {
                    bytes[at..at + width]
                        .copy_from_slice(&value.to_le_bytes());
                }
            }
            Scalar::Integer { .. } | Scalar::Pointer => {
                if let Some(value) = self.unit.constant(cursor) {
                    let carried = value.to_le_bytes();
                    bytes[at..at + width]
                        .copy_from_slice(&carried[..width]);
                }
            }
        }
    }

    fn write_aggregate(&self, cursor: Cursor, at: usize, bytes: &mut [u8]) {
        if let Some(literal) = self.unit.literal_bytes(cursor) {
            let end = (at + literal.len()).min(bytes.len());
            if at < end {
                bytes[at..end].copy_from_slice(&literal[..end - at]);
            }
            return;
        }
        if self.unit.kind(cursor) != CursorKind::InitListExpr {
            return;
        }
        let ty = self.unit.ty(cursor);
        let elements = self.unit.parts(cursor);
        if crate::layout::is_array(self.unit, ty) {
            let element = self.unit.element(ty);
            let Ok(shape) = shape_of(self.unit, element) else {
                return;
            };
            let stride = shape.bytes() as usize;
            for (index, part) in elements.iter().enumerate() {
                self.write_initial(*part, shape, at + index * stride, bytes);
            }
            return;
        }
        let Some(declaration) = self.unit.declaration(ty) else {
            return;
        };
        let fields: Vec<Cursor> = self
            .unit
            .children(declaration)
            .into_iter()
            .filter(|child| self.unit.kind(*child) == CursorKind::FieldDecl)
            .collect();
        for (field, part) in fields.iter().zip(elements.iter()) {
            let offset = self.unit.field_offset_bits(*field);
            if offset < 0 {
                continue;
            }
            let Ok(shape) = shape_of(self.unit, self.unit.ty(*field)) else {
                continue;
            };
            self.write_initial(
                *part,
                shape,
                at + (offset / 8) as usize,
                bytes,
            );
        }
    }

    /// Answers the linker name one declaration carries.
    ///
    /// The mangled name whenever clang gives one, because that is what tells
    /// two C++ overloads apart and what carries an `asm` label; the written
    /// spelling only where clang gives no mangling at all.
    #[must_use]
    pub fn name_of(&self, cursor: Cursor) -> String {
        let mangled = self.unit.mangling(cursor);
        if mangled.is_empty() {
            self.unit.spelling(cursor)
        } else {
            mangled.trim_start_matches('\u{1}').to_string()
        }
    }

}
