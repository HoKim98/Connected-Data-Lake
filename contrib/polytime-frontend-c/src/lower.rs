//! One translation unit, read as clang saw it and written as [`CIr`].
//!
//! The walk is two passes and they are separated for one reason: C and C++
//! both let a body name something declared after it, so nothing can be
//! lowered until every record ordinal and every global's address is settled.
//! [`Lowering::declare`] settles them and [`Lowering::define`] lowers.
//!
//! What becomes what:
//!
//! * A defined function (and a defined non-virtual C++ member function) becomes
//!   one record, named by its **mangled** name. C++ overloading, namespacing
//!   and template instantiation are then not this frontend's problems at all:
//!   clang gives each of them a distinct linker name, and a distinct linker
//!   name is a distinct record.
//! * A declared but undefined function whose linker name is a registered
//!   PolyASM host operation becomes one host call. C spells that with an `asm`
//!   label, which is the only portable way to give a C identifier a name
//!   containing `::`, and it is read here through the same mangling that names
//!   a record.
//! * A file-scope object becomes bytes in
//!   [`::polyasm_format::ir::Program::constants`] at a fixed offset, and every
//!   use of it materialises [`crate::Options::constants_base`] plus that
//!   offset.
//! * Everything else (a type, a `typedef`, an uninstantiated template, a
//!   `using`) contributes nothing, because clang applies it to the things that
//!   do.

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
use ::wasm_direct_core::{
    error::bail,
    primitive::{FloatPrimitive, Primitive, ShortPrimitive},
    result::Result,
};

use crate::{
    CIr, Language, Options,
    clang::{Cursor, CursorKind, Unit},
    consts::{BITS_PER_BYTE, UNINITIALISED_BYTE},
    layout::{Scalar, Shape, shape_of},
};

/// What a call site resolves to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Callee {
    /// A record of this program, reached directly.
    Record(u32),

    /// A registered host operation, reached by its identifier.
    Host(u8),

    /// A host-owned ePipe command, selected as its own instruction.
    EpipeRunHost,

    /// A read of the current runtime work identifier.
    RuntimeWorkRead,

    /// An abort of one runtime work identifier.
    RuntimeWorkAbort,

    /// A wake of one named runtime work identifier.
    RuntimeWorkWake,

    /// A wake of the current runtime work.
    RuntimeWorkWakeCurrent,
}

/// Answers the dedicated instruction one linker name selects.
///
/// Every name here is an official eDMA builtin of the sanctuary crates, and
/// `run-host-raw` is the official eDMA builtin
/// `wasm-direct::interface::e-pipe::run-host-raw`, which `wasm-direct-core`
/// declares in `src/builtins/epipe.rs`, serves through
/// `EPipeModule::__run_host_raw`, and starts with `EDMABuilder::boot`. The
/// sanctuary crates `wasm-direct-core` and `wasm-direct-http` stay exactly as
/// written and are the sole authority for every host operation: a dedicated
/// instruction lives exactly as long as its operation stands there, and an
/// operation the sanctuary lacks was removed on purpose together with every
/// instruction, lowering and symbol built on it.
#[inline]
fn dedicated_callee(name: &str) -> Option<Callee> {
    match name {
        "wasm-direct::interface::e-pipe::run-host-raw" => {
            Some(Callee::EpipeRunHost)
        }
        "wasm-direct::runtime::current::id" => Some(Callee::RuntimeWorkRead),
        "wasm-direct::runtime::abort" => Some(Callee::RuntimeWorkAbort),
        "wasm-direct::runtime::wake" => Some(Callee::RuntimeWorkWake),
        "wasm-direct::runtime::current::wake" => {
            Some(Callee::RuntimeWorkWakeCurrent)
        }
        _ => None,
    }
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
    /// The record ordinal this function is given.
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
    /// names whichever declaration is in scope and a definition further
    /// down the file is a different cursor carrying the same name.
    pub callees: BTreeMap<String, Callee>,

    /// Where each file-scope object landed, by linker name.
    pub globals: BTreeMap<String, Global>,
}

impl<'a> Lowering<'a> {
    /// Opens a lowering over one parsed unit.
    #[must_use]
    pub fn new(unit: &'a Unit, options: &'a Options, source: &'a [u8]) -> Self {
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

    /// Reads the whole unit and answers the program it becomes.
    ///
    /// # Errors
    ///
    /// Answers `Err` at the first construct this frontend has no PolyASM
    /// spelling for, naming the construct and where it is written.
    pub fn run(mut self, language: Language) -> Result<CIr> {
        let root = self.unit.root();
        self.declare(root, language)?;
        let defined = ::core::mem::take(&mut self.defined);
        for function in &defined {
            if self.ir.open(function.name.clone()).is_err() {
                bail!(Other, "more records than the record numbering can name")
            }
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

    /// Records one function, distinguishing a definition from a declaration.
    ///
    /// A declaration becomes an import, because there is
    /// no body to lower and the symbol is resolved outside the unit.
    /// Virtual methods are refused rather than lowered: dispatch through a
    /// vtable is an indirect call this frontend has no spelling for, and
    /// emitting a direct call would silently pick one override.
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
            let Some(ordinal) = u32::try_from_usize(self.defined.len()) else {
                bail!(Other, "more records than the record numbering can name")
            };
            self.callees.insert(name.clone(), Callee::Record(ordinal));
            self.defined.push(Defined {
                ordinal,
                name,
                cursor,
                member,
            });
            return Ok(());
        }
        if let Some(callee) = dedicated_callee(&name) {
            self.callees.insert(name, callee);
        } else if name == "wasm-direct::interface::e-pipe::spawn-raw" {
            // This operation has no PolyASM instruction.  In particular it
            // must not fall through if a raw host-call table happens to grow
            // an entry with the old linker name again.
            return Ok(());
        } else if let Some(descriptor) = syscall::compiler_by_name(&name) {
            self.callees
                .insert(name, Callee::Host(descriptor.id().to_byte()));
        }
        Ok(())
    }

    /// Interns one global's initial bytes and records where they landed.
    ///
    /// The initialiser is materialised at translation time rather than emitted
    /// as start-up code, so a global costs nothing to enter the program
    /// with. The alignment travels with the bytes, because the interner
    /// packs constants together and a later one must not be placed where it
    /// straddles this one's alignment.
    fn declare_global(&mut self, cursor: Cursor) -> Result<()> {
        let ty = self.unit.ty(cursor);
        let shape = shape_of(self.unit, ty)?;
        let bytes = self.initial_bytes(cursor, shape)?;
        let Ok(offset) = self.ir.intern(&bytes, shape.align()) else {
            bail!(Other, "more constant bytes than the pool can name")
        };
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
        let mut bytes =
            ::alloc::vec![UNINITIALISED_BYTE; shape.bytes().to_usize()];
        let Some(initialiser) = self.unit.initialiser(cursor) else {
            return Ok(bytes);
        };
        self.write_initial(initialiser, shape, 0, &mut bytes);
        Ok(bytes)
    }

    /// Writes one initialiser into the constant image at `at`.
    ///
    /// Dispatches on the shape rather than on the cursor's type, so a scalar
    /// and an aggregate are laid out by the same rules the rest of the frontend
    /// uses, reading the type again here is how the two would come to disagree.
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

    /// Writes one scalar initialiser, and writes nothing if it would not fit.
    ///
    /// Returning quietly rather than refusing is deliberate: the buffer is
    /// sized from the same shape that produced this write, so a scalar that
    /// does not fit means the two disagree, and the bounds test is what stops
    /// that becoming a write past the image while it is being investigated.
    fn write_scalar(
        &self,
        cursor: Cursor,
        scalar: Scalar,
        at: usize,
        bytes: &mut [u8],
    ) {
        let width = scalar.bytes().to_usize();
        let Some(end) = at.checked_add(width).filter(|end| *end <= bytes.len())
        else {
            return;
        };
        let Some(slot) = bytes.get_mut(at..end) else {
            return;
        };
        match scalar {
            Scalar::Single => {
                if let Some(value) = self.unit.constant_double(cursor) {
                    let narrowed = narrowed_to_single(value);
                    slot.copy_from_slice(&narrowed.to_le_bytes());
                }
            }
            Scalar::Double => {
                if let Some(value) = self.unit.constant_double(cursor) {
                    slot.copy_from_slice(&value.to_le_bytes());
                }
            }
            Scalar::Integer { .. } | Scalar::Pointer => {
                if let Some(value) = self.unit.constant(cursor) {
                    let carried = value.to_le_bytes();
                    let Some(read) = carried.get(..width) else {
                        return;
                    };
                    slot.copy_from_slice(read);
                }
            }
        }
    }

    /// Writes an aggregate initialiser, string literals included.
    ///
    /// A literal is copied clipped to the space left rather than refused,
    /// because C admits a character array initialised by a string exactly as
    /// long as itself, the array holds no terminator, and clipping is what
    /// produces that layout instead of overrunning by one byte.
    fn write_aggregate(&self, cursor: Cursor, at: usize, bytes: &mut [u8]) {
        if let Some(literal) = self.unit.literal_bytes(cursor) {
            let end = at.saturating_add(literal.len()).min(bytes.len());
            if let (Some(slot), Some(read)) = (
                bytes.get_mut(at..end),
                literal.get(..end.saturating_sub(at)),
            ) {
                slot.copy_from_slice(read);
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
            let stride = shape.bytes().to_usize();
            for (index, part) in elements.iter().enumerate() {
                let Some(place) = index
                    .checked_mul(stride)
                    .and_then(|step| at.checked_add(step))
                else {
                    return;
                };
                self.write_initial(*part, shape, place, bytes);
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
            let Some(place) = usize::try_from(offset / BITS_PER_BYTE)
                .ok()
                .and_then(|bytes| at.checked_add(bytes))
            else {
                continue;
            };
            self.write_initial(*part, shape, place, bytes);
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

/// Answers the guest address one interned constant sits at.
///
/// The interner answers an offset into the constant pool and the guest sees
/// the pool at [`crate::options::COptions::constants_base`], so every load of
/// a string or an aggregate initialiser goes through this one sum. It refuses
/// rather than wrapping: an address that wrapped past the signed immediate
/// would still assemble and would read whatever sits at the wrapped address.
///
/// # Errors
///
/// Answers `Err` where the sum leaves the range a PolyASM immediate names.
pub(crate) fn constant_address(base: u64, offset: u32) -> Result<i64> {
    let Some(address) = base
        .checked_add(u64::from(offset))
        .and_then(|address| i64::try_from(address).ok())
    else {
        bail!(
            Unsupported,
            "an interned constant sits past the addressable pool"
        )
    };
    Ok(address)
}

/// Answers one `double` initialiser as the `float` a `float` object holds.
///
/// C says a `float` object initialised from a wider constant holds the value
/// rounded to `float`, so the narrowing is the language's and not this
/// frontend's. It is isolated in one named function so that the one place
/// this tree rounds a floating value reads as rounding, with no
/// conversion nobody chose.
#[inline]
pub(crate) fn narrowed_to_single(value: f64) -> f32 {
    value.to_f32_rounded()
}

/// Answers the displacement one frame slot is loaded and stored at.
///
/// A slot's offset is counted from the frame pointer as an unsigned number
/// and a load carries a signed displacement, so the two meet here. It refuses
/// rather than wrapping: a frame deeper than the displacement can name would
/// otherwise address memory below the frame and still assemble.
///
/// # Errors
///
/// Answers `Err` where the offset leaves the range a displacement names.
pub(crate) fn frame_displacement(offset: u32) -> Result<i32> {
    let Ok(displacement) = i32::try_from(offset) else {
        bail!(
            Unsupported,
            "a frame slot sits past the displacement a load can carry"
        )
    };
    Ok(displacement)
}
