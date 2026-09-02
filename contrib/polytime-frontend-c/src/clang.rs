//! A safe reading of one C or C++ translation unit.
//!
//! [`sys`] declares clang's C ABI and this module is the only thing that calls
//! it. What it answers is plain Rust: a [`Cursor`] is three opaque words copied
//! out of the AST, a [`Type`] is two, and every string clang owns is copied
//! into an [`::alloc::string::String`] and released before it is answered.
//! Nothing below this module ever holds a clang pointer, which is what lets the
//! lowering be written without `unsafe`. [`sys::Library`] is a safe facade over
//! the C ABI (see its own documentation for why the calls through it are safe),
//! so the only `unsafe` left in this module is the visitor callback and the two
//! places a clang-owned C string is copied, each with its reasoning written
//! beside it.
//!
//! The AST is clang's, not this crate's, and it is deliberately not copied into
//! a tree of the frontend's own: a C++ translation unit's AST is where overload
//! resolution, template instantiation, implicit conversion and record layout
//! have already happened, and re-modelling it would be re-deciding them. What
//! the frontend builds for itself is one step further down ([`crate::CIr`]),
//! and this module is the reading that feeds it.

pub mod sys;

use ::alloc::{ffi::CString, string::String, vec::Vec};
use ::core::ffi::{c_uint, c_void};
use ::wasm_direct_core::{error::bail, result::Result};

use self::sys::{
    CXCursor, CXFile, CXSourceLocation, CXString, CXType, CXUnsavedFile,
    Library,
};
pub use crate::consts::{
    DIAGNOSTIC_ERROR, EVALUATION_FLOAT, EVALUATION_INT, EVALUATION_STR_LIT,
    PARSE_OPTIONS, VISIT_CONTINUE, VISIT_RECURSE,
};

use crate::consts::{
    ASCII_BACKSPACE, ASCII_BELL, ASCII_DIGIT_ZERO, ASCII_FORM_FEED,
    ASCII_LOWER_A, ASCII_NUL, ASCII_UPPER_A, ASCII_VERTICAL_TAB,
    DECIMAL_DIGIT_COUNT, HEXADECIMAL_RADIX,
};

/// What one object of a record is keyed by while it is lowered.
///
/// A variant, because the implicit
/// `this` of a member function is not a declaration clang ever named and has
/// no hash or offset to give. Spelling it as a pair of `u32::MAX` works
/// only for as long as no real declaration hashes to that pair, which is
/// a promise nothing in clang makes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Identity {
    /// A declaration clang named.
    ///
    /// The hash is clang's own hash of the entity, so two overloads, two
    /// locals of the same name in two scopes and two instantiations of one
    /// template are told apart. It is paired with the declaration's byte
    /// offset because a hash alone is a hash.
    Declared {
        /// Clang's hash of the entity.
        hash: u32,
        /// The byte the declaration begins at.
        offset: u32,
    },

    /// The implicit `this` of a non-static member function.
    ///
    /// One per record and never written in the source, so it is named here
    /// rather than derived from a cursor there is none of.
    This,
}

/// One node of a clang AST, copied out by value.
///
/// `Copy`, because that is what the C API answers and because the lowering
/// walks the same node from several places, a `for` header is read once to
/// classify its clauses and again to lower each of them.
#[derive(Copy, Clone)]
pub struct Cursor {
    raw: CXCursor,
}

/// One C or C++ type, copied out by value.
#[derive(Copy, Clone)]
pub struct Type {
    raw: CXType,
}

impl ::core::fmt::Debug for Cursor {
    /// Says the cursor's kind tag and nothing else.
    ///
    /// The rest of a cursor is three opaque words belonging to clang, and a
    /// reading of them here would be a reading of clang's private state.
    #[inline]
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        write!(f, "Cursor({:?})", CursorKind::from_tag(self.raw.kind()))
    }
}

impl ::core::fmt::Debug for Type {
    /// Says the type's kind tag and nothing else, for the same reason a
    /// [`Cursor`] says only its own.
    #[inline]
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        write!(f, "Type({:?})", TypeKind::from_tag(self.raw.kind()))
    }
}

/// Where one cursor is written.
///
/// Answered in bytes as well as line and column, because the lowering
/// classifies a `for` header's clauses by comparing byte offsets against the
/// semicolons in the caller's own source buffer.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Site {
    /// The one-based line the cursor begins on.
    pub line: u32,

    /// The one-based column the cursor begins at.
    pub column: u32,

    /// The zero-based byte the cursor begins at.
    pub offset: u32,

    /// Whether the cursor is written in the unit being translated rather
    /// than in something it included.
    pub main: bool,
}

/// One parsed translation unit and the library that parsed it.
///
/// The library outlives the unit and the unit outlives every [`Cursor`] taken
/// from it, which is why both are owned here and why a cursor is only ever
/// reachable through a borrow of this.
pub struct Unit {
    library: Library,
    index: *mut c_void,
    unit: *mut c_void,
    name: String,
}

/// The clang cursor kinds this frontend reads.
///
/// A closed enum rather than the open tag, so a lowering matches on names and
/// a kind nothing here understands arrives as [`CursorKind::Other`] carrying
/// its tag, which is what a refusal names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CursorKind {
    /// A `struct` declaration.
    StructDecl,
    /// A `union` declaration.
    UnionDecl,
    /// A C++ `class` declaration.
    ClassDecl,
    /// An `enum` declaration.
    EnumDecl,
    /// One member of a record.
    FieldDecl,
    /// One `enum` constant.
    EnumConstantDecl,
    /// A function, declared or defined.
    FunctionDecl,
    /// A variable, at any scope.
    VarDecl,
    /// One function parameter.
    ParmDecl,
    /// A `typedef`.
    TypedefDecl,
    /// A C++ member function.
    CxxMethod,
    /// A C++ `namespace`.
    Namespace,
    /// An `extern "C"` block.
    LinkageSpec,
    /// A C++ constructor.
    Constructor,
    /// A C++ destructor.
    Destructor,
    /// A C++ function template, uninstantiated.
    FunctionTemplate,
    /// A C++ class template, uninstantiated.
    ClassTemplate,
    /// A C++ `using` alias.
    TypeAliasDecl,
    /// A reference to a type, carried inside a declaration.
    TypeRef,
    /// A C++ base class in a derived record's declaration.
    BaseSpecifier,
    /// A reference to a namespace.
    NamespaceRef,
    /// A reference to a member.
    MemberRef,
    /// A reference to a label.
    LabelRef,
    /// A reference to a template.
    TemplateRef,
    /// An expression clang models but does not name, most often an implicit
    /// conversion.
    UnexposedExpr,
    /// A use of a declared name.
    DeclRefExpr,
    /// A member access, whether written with `.` or `->`.
    MemberRefExpr,
    /// A call.
    CallExpr,
    /// An integer literal.
    IntegerLiteral,
    /// A floating literal.
    FloatingLiteral,
    /// A string literal.
    StringLiteral,
    /// A character literal.
    CharacterLiteral,
    /// A parenthesised expression.
    ParenExpr,
    /// A unary operator.
    UnaryOperator,
    /// An array subscript.
    ArraySubscriptExpr,
    /// A binary operator.
    BinaryOperator,
    /// A compound assignment.
    CompoundAssignOperator,
    /// A `?:` expression.
    ConditionalOperator,
    /// A C cast.
    CStyleCastExpr,
    /// A braced initialiser.
    InitListExpr,
    /// A C++ `static_cast`.
    CxxStaticCastExpr,
    /// A C++ `reinterpret_cast`.
    CxxReinterpretCastExpr,
    /// A C++ `const_cast`.
    CxxConstCastExpr,
    /// A C++ functional cast, spelled as a type followed by parentheses.
    CxxFunctionalCastExpr,
    /// A C++ `true` or `false`.
    CxxBoolLiteralExpr,
    /// A C++ `nullptr`.
    CxxNullPtrLiteralExpr,
    /// A C++ `this`.
    CxxThisExpr,
    /// `sizeof`, `alignof` and their kin.
    UnaryExpr,
    /// A labelled statement.
    LabelStmt,
    /// A braced block.
    CompoundStmt,
    /// One `case` arm.
    CaseStmt,
    /// One `default` arm.
    DefaultStmt,
    /// An `if`.
    IfStmt,
    /// A `switch`.
    SwitchStmt,
    /// A `while`.
    WhileStmt,
    /// A `do`.
    DoStmt,
    /// A `for`.
    ForStmt,
    /// A `goto`.
    GotoStmt,
    /// A `continue`.
    ContinueStmt,
    /// A `break`.
    BreakStmt,
    /// A `return`.
    ReturnStmt,
    /// A bare `;`.
    NullStmt,
    /// One or more declarations used as a statement.
    DeclStmt,
    /// A statement clang models but does not name.
    UnexposedStmt,
    /// Anything else, carrying the tag clang gave it.
    Other(i32),
}

/// The binary operators clang names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinaryOperator {
    /// `*`.
    Multiply,
    /// `/`.
    Divide,
    /// `%`.
    Remainder,
    /// `+`.
    Add,
    /// `-`.
    Subtract,
    /// `<<`.
    ShiftLeft,
    /// `>>`.
    ShiftRight,
    /// `<`.
    Less,
    /// `>`.
    Greater,
    /// `<=`.
    LessEqual,
    /// `>=`.
    GreaterEqual,
    /// `==`.
    Equal,
    /// `!=`.
    NotEqual,
    /// `&`.
    BitAnd,
    /// `^`.
    BitXor,
    /// `|`.
    BitOr,
    /// `&&`.
    LogicalAnd,
    /// `||`.
    LogicalOr,
    /// `=`.
    Assign,
    /// One compound assignment, carrying the operation it applies.
    AssignWith(&'static BinaryOperator),
    /// `,`.
    Comma,
    /// Anything else, carrying the tag clang gave it.
    Other(i32),
}

/// The unary operators clang names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnaryOperator {
    /// `x++`.
    PostIncrement,
    /// `x--`.
    PostDecrement,
    /// `++x`.
    PreIncrement,
    /// `--x`.
    PreDecrement,
    /// `&x`.
    AddressOf,
    /// `*x`.
    Dereference,
    /// `+x`.
    Plus,
    /// `-x`.
    Minus,
    /// `~x`.
    BitNot,
    /// `!x`.
    LogicalNot,
    /// `__extension__ x`, which changes nothing about the operand.
    Extension,
    /// Anything else, carrying the tag clang gave it.
    Other(i32),
}

/// The type kinds this frontend reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TypeKind {
    /// A type clang models but does not name here.
    Unexposed,
    /// `void`.
    Void,
    /// `bool` or `_Bool`.
    Bool,
    /// `char` where plain `char` is unsigned.
    UnsignedPlainChar,
    /// `unsigned char`.
    UnsignedChar,
    /// `char16_t`.
    Char16,
    /// `char32_t`.
    Char32,
    /// `unsigned short`.
    UnsignedShort,
    /// `unsigned int`.
    UnsignedInt,
    /// `unsigned long`.
    UnsignedLong,
    /// `unsigned long long`.
    UnsignedLongLong,
    /// `char` where plain `char` is signed.
    SignedPlainChar,
    /// `signed char`.
    SignedChar,
    /// `wchar_t`.
    WideChar,
    /// `short`.
    Short,
    /// `int`.
    Int,
    /// `long`.
    Long,
    /// `long long`.
    LongLong,
    /// `float`.
    Float,
    /// `double`.
    Double,
    /// `long double`.
    LongDouble,
    /// The type of `nullptr`.
    NullPtr,
    /// A pointer.
    Pointer,
    /// A C++ lvalue reference.
    LValueReference,
    /// A C++ rvalue reference.
    RValueReference,
    /// A `struct`, `union` or `class`.
    Record,
    /// An `enum`.
    Enum,
    /// A `typedef` name.
    Typedef,
    /// A function type written without a prototype.
    FunctionNoProto,
    /// A function type written with a prototype.
    FunctionProto,
    /// An array whose length is a constant.
    ConstantArray,
    /// An array written with no length.
    IncompleteArray,
    /// A variable-length array.
    VariableArray,
    /// A name that stands for another type.
    Elaborated,
    /// Anything else, carrying the tag clang gave it.
    Other(i32),
}

impl CursorKind {
    /// Answers the kind one clang tag names.
    #[expect(clippy::too_many_lines, reason = "one arm per clang tag")]
    #[must_use]
    pub const fn from_tag(tag: i32) -> Self {
        match tag {
            2 => Self::StructDecl,
            3 => Self::UnionDecl,
            4 => Self::ClassDecl,
            5 => Self::EnumDecl,
            6 => Self::FieldDecl,
            7 => Self::EnumConstantDecl,
            8 => Self::FunctionDecl,
            9 => Self::VarDecl,
            10 => Self::ParmDecl,
            20 => Self::TypedefDecl,
            21 => Self::CxxMethod,
            22 => Self::Namespace,
            23 => Self::LinkageSpec,
            24 => Self::Constructor,
            25 => Self::Destructor,
            30 => Self::FunctionTemplate,
            31 => Self::ClassTemplate,
            36 => Self::TypeAliasDecl,
            43 => Self::TypeRef,
            44 => Self::BaseSpecifier,
            45 => Self::TemplateRef,
            46 => Self::NamespaceRef,
            47 => Self::MemberRef,
            48 => Self::LabelRef,
            100 => Self::UnexposedExpr,
            101 => Self::DeclRefExpr,
            102 => Self::MemberRefExpr,
            103 => Self::CallExpr,
            106 => Self::IntegerLiteral,
            107 => Self::FloatingLiteral,
            109 => Self::StringLiteral,
            110 => Self::CharacterLiteral,
            111 => Self::ParenExpr,
            112 => Self::UnaryOperator,
            113 => Self::ArraySubscriptExpr,
            114 => Self::BinaryOperator,
            115 => Self::CompoundAssignOperator,
            116 => Self::ConditionalOperator,
            117 => Self::CStyleCastExpr,
            119 => Self::InitListExpr,
            124 => Self::CxxStaticCastExpr,
            126 => Self::CxxReinterpretCastExpr,
            127 => Self::CxxConstCastExpr,
            128 => Self::CxxFunctionalCastExpr,
            130 => Self::CxxBoolLiteralExpr,
            131 => Self::CxxNullPtrLiteralExpr,
            132 => Self::CxxThisExpr,
            136 => Self::UnaryExpr,
            200 => Self::UnexposedStmt,
            201 => Self::LabelStmt,
            202 => Self::CompoundStmt,
            203 => Self::CaseStmt,
            204 => Self::DefaultStmt,
            205 => Self::IfStmt,
            206 => Self::SwitchStmt,
            207 => Self::WhileStmt,
            208 => Self::DoStmt,
            209 => Self::ForStmt,
            210 => Self::GotoStmt,
            212 => Self::ContinueStmt,
            213 => Self::BreakStmt,
            214 => Self::ReturnStmt,
            230 => Self::NullStmt,
            231 => Self::DeclStmt,
            other => Self::Other(other),
        }
    }

    /// Answers whether a cursor of this kind declares nothing runnable and
    /// can be skipped wherever it appears inside a body.
    ///
    /// A reference cursor is clang's record of a name that is written (the
    /// type in a declaration, the namespace in a qualified name), and it is a
    /// sibling of the thing it belongs to, and no child of it, so a walk
    /// that did not skip these would read a type name as though it are an
    /// initialiser.
    #[inline]
    #[must_use]
    pub const fn is_reference(self) -> bool {
        matches!(
            self,
            Self::TypeRef
                | Self::NamespaceRef
                | Self::TemplateRef
                | Self::MemberRef
                | Self::LabelRef
                | Self::BaseSpecifier
        )
    }
}

impl BinaryOperator {
    /// Answers the operator one clang tag names.
    #[must_use]
    pub const fn from_tag(tag: i32) -> Self {
        match tag {
            3 => Self::Multiply,
            4 => Self::Divide,
            5 => Self::Remainder,
            6 => Self::Add,
            7 => Self::Subtract,
            8 => Self::ShiftLeft,
            9 => Self::ShiftRight,
            11 => Self::Less,
            12 => Self::Greater,
            13 => Self::LessEqual,
            14 => Self::GreaterEqual,
            15 => Self::Equal,
            16 => Self::NotEqual,
            17 => Self::BitAnd,
            18 => Self::BitXor,
            19 => Self::BitOr,
            20 => Self::LogicalAnd,
            21 => Self::LogicalOr,
            22 => Self::Assign,
            23 => Self::AssignWith(&Self::Multiply),
            24 => Self::AssignWith(&Self::Divide),
            25 => Self::AssignWith(&Self::Remainder),
            26 => Self::AssignWith(&Self::Add),
            27 => Self::AssignWith(&Self::Subtract),
            28 => Self::AssignWith(&Self::ShiftLeft),
            29 => Self::AssignWith(&Self::ShiftRight),
            30 => Self::AssignWith(&Self::BitAnd),
            31 => Self::AssignWith(&Self::BitXor),
            32 => Self::AssignWith(&Self::BitOr),
            33 => Self::Comma,
            other => Self::Other(other),
        }
    }
}

impl UnaryOperator {
    /// Answers the operator one clang tag names.
    #[must_use]
    pub const fn from_tag(tag: i32) -> Self {
        match tag {
            1 => Self::PostIncrement,
            2 => Self::PostDecrement,
            3 => Self::PreIncrement,
            4 => Self::PreDecrement,
            5 => Self::AddressOf,
            6 => Self::Dereference,
            7 => Self::Plus,
            8 => Self::Minus,
            9 => Self::BitNot,
            10 => Self::LogicalNot,
            13 => Self::Extension,
            other => Self::Other(other),
        }
    }
}

impl TypeKind {
    /// Answers the kind one clang tag names.
    #[expect(clippy::too_many_lines, reason = "one arm per clang tag")]
    #[must_use]
    pub const fn from_tag(tag: i32) -> Self {
        match tag {
            1 => Self::Unexposed,
            2 => Self::Void,
            3 => Self::Bool,
            4 => Self::UnsignedPlainChar,
            5 => Self::UnsignedChar,
            6 => Self::Char16,
            7 => Self::Char32,
            8 => Self::UnsignedShort,
            9 => Self::UnsignedInt,
            10 => Self::UnsignedLong,
            11 => Self::UnsignedLongLong,
            13 => Self::SignedPlainChar,
            14 => Self::SignedChar,
            15 => Self::WideChar,
            16 => Self::Short,
            17 => Self::Int,
            18 => Self::Long,
            19 => Self::LongLong,
            21 => Self::Float,
            22 => Self::Double,
            23 => Self::LongDouble,
            24 => Self::NullPtr,
            101 => Self::Pointer,
            103 => Self::LValueReference,
            104 => Self::RValueReference,
            105 => Self::Record,
            106 => Self::Enum,
            107 => Self::Typedef,
            110 => Self::FunctionNoProto,
            111 => Self::FunctionProto,
            112 => Self::ConstantArray,
            114 => Self::IncompleteArray,
            115 => Self::VariableArray,
            119 => Self::Elaborated,
            other => Self::Other(other),
        }
    }
}

/// What one visitor callback collects.
///
/// A `Vec` on the Rust side of the callback, so the callback itself does
/// nothing that could unwind across the C frame that called it.
struct Collector {
    children: Vec<CXCursor>,
}

/// The visitor libclang calls once per child cursor.
///
/// `extern "C"` because libclang calls it across a C frame, which is also why
/// nothing in the body may unwind, a panic crossing that frame is undefined.
/// Every operation here is a pointer test and a `Vec` push, and the push's only
/// failure mode is an allocation abort, and never an unwind.
///
/// The null test is not defensive about libclang: it is what makes the
/// `unsafe` dereference below sound without assuming anything the caller did
/// not already promise.
extern "C" fn collect(
    cursor: CXCursor,
    _parent: CXCursor,
    client: *mut c_void,
) -> i32 {
    let collector = client.cast::<Collector>();
    if !collector.is_null() {
        // SAFETY: `client` is the pointer [`Unit::children`] handed to
        // `clang_visitChildren` in the same call that led here, and it points
        // at a `Collector` that call still holds on its stack. libclang
        // passes it back unchanged and calls this on the same thread before
        // that call returns, so the borrow is live and unaliased. Nothing in
        // the body can unwind, which is what a callback crossing a C frame
        // must promise.
        unsafe { (*collector).children.push(cursor) };
    }
    VISIT_CONTINUE
}

impl Unit {
    /// Parses one source buffer and answers the unit it becomes.
    ///
    /// The buffer is handed to clang as an unsaved file under `name`, so a
    /// caller never has to write a temporary file and every diagnostic and
    /// every byte offset refers to the caller's own bytes.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the library cannot be opened, where the source is
    /// not valid UTF-8 or carries an interior `NUL`, where clang answers no
    /// unit at all, or where the parse raised an error diagnostic.
    pub fn parse(
        libclang: &str,
        name: &str,
        source: &[u8],
        arguments: &[String],
    ) -> Result<Self> {
        let library = Library::open(libclang)?;
        let index = library.create_index(1, 0);
        if index.is_null() {
            bail!(Other, "libclang answered no index")
        }
        let unit = Self {
            library,
            index,
            unit: ::core::ptr::null_mut(),
            name: String::from(name),
        };
        unit.parse_into(name, source, arguments)
    }

    /// Parses one in-memory unit into `self`, consuming and answering it.
    ///
    /// By value rather than `&mut self` because the half-built `Unit` already
    /// owns the index that must be disposed: taking it means a parse that
    /// fails drops the value and runs [`Unit`]'s destructor, rather than
    /// leaving a caller holding something half-initialised to clean up by
    /// hand.
    ///
    /// The source is passed as memory rather than written to a file, so
    /// translating a unit needs no temporary path and no filesystem
    /// permission.
    fn parse_into(
        mut self,
        name: &str,
        source: &[u8],
        arguments: &[String],
    ) -> Result<Self> {
        let Ok(filename) = CString::new(name) else {
            bail!(InvalidInput, "the unit name carries an interior NUL")
        };
        let Ok(contents) = CString::new(source) else {
            bail!(InvalidInput, "the source carries an interior NUL")
        };
        let mut held: Vec<CString> = Vec::with_capacity(arguments.len());
        for argument in arguments {
            match CString::new(argument.as_str()) {
                Err(_) => bail!(
                    InvalidInput,
                    "a clang argument carries an interior NUL",
                ),
                Ok(argument) => held.push(argument),
            }
        }
        let pointers: Vec<*const ::core::ffi::c_char> =
            held.iter().map(|argument| argument.as_ptr()).collect();
        let mut unsaved = CXUnsavedFile {
            filename: filename.as_ptr(),
            contents: contents.as_ptr(),
            length: source.len() as ::core::ffi::c_ulong,
        };
        let Ok(argument_count) = ::core::ffi::c_int::try_from(pointers.len())
        else {
            bail!(InvalidInput, "more clang arguments than clang can be given")
        };
        let parsed = self.library.parse_translation_unit(
            self.index,
            filename.as_ptr(),
            pointers.as_ptr(),
            argument_count,
            &raw mut unsaved,
            1,
            PARSE_OPTIONS,
        );
        if parsed.is_null() {
            bail!(InvalidData, "clang refused to parse {name}")
        }
        self.unit = parsed;
        self.refuse_on_diagnostics()?;
        Ok(self)
    }

    /// Refuses the unit if clang reported any error.
    ///
    /// Errors are counted but only the first is kept: a caller acts on the fact
    /// that the unit did not parse, and a second message rarely helps once the
    /// first is known, while carrying all of them would mean owning an
    /// unbounded list of strings for a path that ends in a refusal.
    ///
    /// Warnings are deliberately not errors here. A unit that compiles with
    /// warnings is one clang is able to give a syntax tree for, and this
    /// frontend is not the place a project's warning policy is enforced.
    fn refuse_on_diagnostics(&self) -> Result<()> {
        let count = self.library.number_of_diagnostics(self.unit);
        let mut first = String::new();
        let mut errors = 0_u32;
        for index in 0..count {
            let diagnostic = self.library.diagnostic(self.unit, index);
            if diagnostic.is_null() {
                continue;
            }
            let severity = self.library.diagnostic_severity(diagnostic);
            if severity >= DIAGNOSTIC_ERROR {
                errors += 1;
                if first.is_empty() {
                    let formatted =
                        self.library.format_diagnostic(diagnostic, 0);
                    first = self.own(formatted);
                }
            }
            self.library.dispose_diagnostic(diagnostic);
        }
        if errors == 0 {
            Ok(())
        } else {
            bail!(InvalidData, "clang refused the source: {first}")
        }
    }

    /// Copies a clang-owned string into one this crate owns, then disposes it.
    ///
    /// Copying is not optional: a `CXString` is valid only until it is
    /// disposed, and borrowing it would tie every name in the syntax tree
    /// to a lifetime that ends inside this function. A null pointer answers
    /// the empty string rather than refusing, because clang returns one for
    /// a name that does not exist and that is a fact about the cursor
    /// and no failure.
    fn own(&self, string: CXString) -> String {
        let pointer = self.library.string_c_str(string);
        let owned = if pointer.is_null() {
            String::new()
        } else {
            // SAFETY: `pointer` is what `clang_getCString` answered for a
            // string clang itself made, so it is a live, NUL-terminated C
            // string until `clang_disposeString` is called on it, which is
            // the next thing this function does and never before.
            let bytes = unsafe { ::core::ffi::CStr::from_ptr(pointer) };
            String::from_utf8_lossy(bytes.to_bytes()).into_owned()
        };
        self.library.dispose_string(string);
        owned
    }

    /// Answers the name this unit is parsed under.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Answers the cursor the whole unit hangs from.
    #[inline]
    #[must_use]
    pub fn root(&self) -> Cursor {
        Cursor {
            raw: self.library.translation_unit_cursor(self.unit),
        }
    }

    /// Answers one cursor's children, references included.
    ///
    /// The order is clang's, which is the order they are written.
    #[must_use]
    pub fn children(&self, cursor: Cursor) -> Vec<Cursor> {
        let mut collector = Collector {
            children: Vec::new(),
        };
        let client = (&raw mut collector).cast::<c_void>();
        self.library.visit_children(cursor.raw, collect, client);
        collector
            .children
            .into_iter()
            .map(|raw| Cursor { raw })
            .collect()
    }

    /// Answers one cursor's children with every reference cursor dropped.
    ///
    /// This is the walk every lowering wants: what is left is exactly the
    /// sub-expressions and sub-statements, in source order.
    #[must_use]
    #[inline]
    pub fn parts(&self, cursor: Cursor) -> Vec<Cursor> {
        self.children(cursor)
            .into_iter()
            .filter(|child| !self.kind(*child).is_reference())
            .collect()
    }

    /// Answers what one cursor is.
    #[inline]
    #[must_use]
    pub fn kind(&self, cursor: Cursor) -> CursorKind {
        CursorKind::from_tag(self.library.cursor_kind(cursor.raw))
    }

    /// Answers the name one cursor is written with.
    #[inline]
    #[must_use]
    pub fn spelling(&self, cursor: Cursor) -> String {
        self.own(self.library.cursor_spelling(cursor.raw))
    }

    /// Answers the linker name one declaration carries.
    ///
    /// This is what tells two C++ overloads apart and what makes a namespaced
    /// name one flat symbol, so it (and never the spelling) is what names a
    /// record.
    #[inline]
    #[must_use]
    pub fn mangling(&self, cursor: Cursor) -> String {
        self.own(self.library.cursor_mangling(cursor.raw))
    }

    /// Answers one cursor's type.
    #[inline]
    #[must_use]
    pub fn ty(&self, cursor: Cursor) -> Type {
        Type {
            raw: self.library.cursor_type(cursor.raw),
        }
    }

    /// Answers what one callable cursor answers.
    #[inline]
    #[must_use]
    pub fn result(&self, cursor: Cursor) -> Type {
        Type {
            raw: self.library.cursor_result_type(cursor.raw),
        }
    }

    /// Answers the declaration one use names, or `None` where there is none.
    #[must_use]
    pub fn referenced(&self, cursor: Cursor) -> Option<Cursor> {
        let raw = self.library.cursor_referenced(cursor.raw);
        if self.library.cursor_is_null(raw) == 0 {
            Some(Cursor { raw })
        } else {
            None
        }
    }

    /// Answers the declaration one cursor is written inside.
    #[must_use]
    pub fn parent(&self, cursor: Cursor) -> Option<Cursor> {
        let raw = self.library.cursor_semantic_parent(cursor.raw);
        if self.library.cursor_is_null(raw) == 0 {
            Some(Cursor { raw })
        } else {
            None
        }
    }

    /// Answers a value that identifies one declaration within this unit.
    ///
    /// Clang's own hash of an entity, and nothing derived from a
    /// name, so two overloads, two locals of the same name in two scopes and
    /// two instantiations of one template are told apart. It is paired with
    /// the declaration's byte offset wherever it is used as a key, because a
    /// hash alone is a hash.
    #[inline]
    #[must_use]
    pub fn identity(&self, cursor: Cursor) -> Identity {
        Identity::Declared {
            hash: self.library.cursor_hash(cursor.raw),
            offset: self.site(cursor).offset,
        }
    }

    /// Answers the initialiser one object declaration is given.
    ///
    /// Asked of clang rather than read off the declaration's children, because
    /// a declaration's children carry the type that is written as well as the
    /// value that is given, an array bound is a child, and a walk that took
    /// the last child as the initialiser would read `int cells[8];` as an
    /// object initialised to eight.
    #[must_use]
    pub fn initialiser(&self, cursor: Cursor) -> Option<Cursor> {
        let raw = self.library.variable_initializer(cursor.raw);
        if self.library.cursor_is_null(raw) == 0 {
            Some(Cursor { raw })
        } else {
            None
        }
    }

    /// Answers whether one declaration cursor is the definition.
    #[inline]
    #[must_use]
    pub fn is_definition(&self, cursor: Cursor) -> bool {
        self.library.cursor_is_definition(cursor.raw) != 0
    }

    /// Answers whether one C++ member function is static.
    #[inline]
    #[must_use]
    pub fn is_static_method(&self, cursor: Cursor) -> bool {
        self.library.method_is_static(cursor.raw) != 0
    }

    /// Answers whether one C++ member function is virtual.
    #[inline]
    #[must_use]
    pub fn is_virtual_method(&self, cursor: Cursor) -> bool {
        self.library.method_is_virtual(cursor.raw) != 0
    }

    /// Answers one declaration's storage class tag.
    #[inline]
    #[must_use]
    pub fn storage_class(&self, cursor: Cursor) -> i32 {
        self.library.cursor_storage_class(cursor.raw)
    }

    /// Answers the value one `enum` constant carries.
    #[inline]
    #[must_use]
    pub fn enumerator(&self, cursor: Cursor) -> i64 {
        self.library.enum_constant_value(cursor.raw)
    }

    /// Answers the integer type one `enum` declaration is carried in.
    #[inline]
    #[must_use]
    pub fn enum_integer(&self, cursor: Cursor) -> Type {
        Type {
            raw: self.library.enum_integer_type(cursor.raw),
        }
    }

    /// Answers one record member's offset in bits, or a negative tag where
    /// clang has none.
    #[inline]
    #[must_use]
    pub fn field_offset_bits(&self, cursor: Cursor) -> i64 {
        self.library.cursor_field_offset(cursor.raw)
    }

    /// Answers whether one record member is declared with a width.
    ///
    /// Asked separately from the offset because a bit-field that happens to
    /// start on a byte boundary has a byte offset like any other member, and
    /// the offset alone would say nothing about the width.
    #[inline]
    #[must_use]
    pub fn is_bit_field(&self, cursor: Cursor) -> bool {
        self.library.cursor_is_bit_field(cursor.raw) != 0
    }

    /// Answers the parameters one callable cursor declares.
    #[must_use]
    pub fn parameters(&self, cursor: Cursor) -> Vec<Cursor> {
        let count = self.library.cursor_arguments(cursor.raw);
        if count <= 0 {
            return Vec::new();
        }
        let mut answer =
            Vec::with_capacity(usize::try_from(count).unwrap_or_default());
        for index in 0..count {
            let Ok(index) = c_uint::try_from(index) else {
                break;
            };
            answer.push(Cursor {
                raw: self.library.cursor_argument(cursor.raw, index),
            });
        }
        answer
    }

    /// Answers the binary operator one cursor applies.
    #[inline]
    #[must_use]
    pub fn binary_operator(&self, cursor: Cursor) -> BinaryOperator {
        BinaryOperator::from_tag(
            self.library.cursor_binary_operator(cursor.raw),
        )
    }

    /// Answers the unary operator one cursor applies.
    #[inline]
    #[must_use]
    pub fn unary_operator(&self, cursor: Cursor) -> UnaryOperator {
        UnaryOperator::from_tag(self.library.cursor_unary_operator(cursor.raw))
    }

    /// Answers the integer one expression folds to, where it folds to one.
    ///
    /// This is how a literal is read and how `sizeof`, an enumerator and any
    /// other constant expression is read, so the lowering never re-implements
    /// C's constant evaluation.
    #[must_use]
    pub fn constant(&self, cursor: Cursor) -> Option<i64> {
        let evaluation = self.library.cursor_evaluate(cursor.raw);
        if evaluation.is_null() {
            return None;
        }
        let kind = self.library.evaluation_kind(evaluation);
        let answer = if kind == EVALUATION_INT {
            Some(self.library.evaluation_integer(evaluation))
        } else {
            None
        };
        self.library.dispose_evaluation(evaluation);
        answer
    }

    /// Answers the double one expression folds to, where it folds to one.
    #[must_use]
    pub fn constant_double(&self, cursor: Cursor) -> Option<f64> {
        let evaluation = self.library.cursor_evaluate(cursor.raw);
        if evaluation.is_null() {
            return None;
        }
        let kind = self.library.evaluation_kind(evaluation);
        let answer = if kind == EVALUATION_FLOAT {
            Some(self.library.evaluation_double(evaluation))
        } else if kind == EVALUATION_INT {
            Some(widened_to_double(
                self.library.evaluation_integer(evaluation),
            ))
        } else {
            None
        };
        self.library.dispose_evaluation(evaluation);
        answer
    }

    /// Answers the bytes one string literal carries, without its terminator.
    #[must_use]
    pub fn constant_bytes(&self, cursor: Cursor) -> Option<Vec<u8>> {
        let evaluation = self.library.cursor_evaluate(cursor.raw);
        if evaluation.is_null() {
            return None;
        }
        let kind = self.library.evaluation_kind(evaluation);
        let answer = if kind == EVALUATION_STR_LIT {
            let pointer = self.library.evaluation_string(evaluation);
            if pointer.is_null() {
                None
            } else {
                // SAFETY: `pointer` is what `clang_EvalResult_getAsStr`
                // answered, which is a NUL-terminated C string owned by the
                // evaluation and live until `clang_EvalResult_dispose`,
                // which this function calls only after the copy.
                let bytes = unsafe { ::core::ffi::CStr::from_ptr(pointer) };
                Some(Vec::from(bytes.to_bytes()))
            }
        } else {
            None
        };
        self.library.dispose_evaluation(evaluation);
        answer
    }

    /// Answers the bytes one string literal carries, however it is reached.
    ///
    /// Clang folds a string literal only when it is asked about the
    /// conversion around it and not about the literal itself, so the
    /// evaluation is tried first and the literal's own spelling is decoded
    /// where it answers nothing. The spelling is C source, so decoding it is
    /// exactly C's escape rules and nothing more.
    #[must_use]
    #[inline]
    pub fn literal_bytes(&self, cursor: Cursor) -> Option<Vec<u8>> {
        if let Some(bytes) = self.constant_bytes(cursor) {
            return Some(bytes);
        }
        decode_literal(&self.spelling(cursor))
    }

    /// Answers where one cursor begins.
    #[must_use]
    #[inline]
    pub fn site(&self, cursor: Cursor) -> Site {
        let location = self.library.cursor_location(cursor.raw);
        self.decode(location)
    }

    /// Answers where one cursor's written extent begins and ends.
    #[must_use]
    #[inline]
    pub fn extent(&self, cursor: Cursor) -> (Site, Site) {
        let range = self.library.cursor_extent(cursor.raw);
        let start = self.library.range_start(range);
        let end = self.library.range_end(range);
        (self.decode(start), self.decode(end))
    }

    /// Turns one clang source location into this crate's own site.
    ///
    /// Uses the spelling location rather than the expansion location, so a
    /// construct that came from a macro is reported where it is written rather
    /// than where the macro is used, which is where a reader has to go to
    /// change it.
    fn decode(&self, location: CXSourceLocation) -> Site {
        let mut file: CXFile = ::core::ptr::null_mut();
        let mut line = 0_u32;
        let mut column = 0_u32;
        let mut offset = 0_u32;
        self.library.spelling_location(
            location,
            &raw mut file,
            &raw mut line,
            &raw mut column,
            &raw mut offset,
        );
        Site {
            line,
            column,
            offset,
            main: self.library.location_is_from_main_file(location) != 0,
        }
    }
}

impl Drop for Unit {
    /// Disposes the translation unit and then the index, in that order.
    ///
    /// The order is required: a unit belongs to its index, so disposing the
    /// index first would leave the unit pointing at freed state. Both are
    /// null-tested because a `Unit` can be dropped part-built,
    /// [`Unit::parse_into`] takes `self` by value precisely so that failure
    /// path runs this destructor.
    fn drop(&mut self) {
        if !self.unit.is_null() {
            self.library.dispose_translation_unit(self.unit);
        }
        if !self.index.is_null() {
            self.library.dispose_index(self.index);
        }
    }
}

impl Unit {
    /// Answers what one type is, with every name resolved away.
    ///
    /// The canonical form is the one the lowering reads, because a `typedef`,
    /// an elaborated name and a template argument all name the same object
    /// and only the canonical form says which.
    #[inline]
    #[must_use]
    pub fn canonical(&self, ty: Type) -> Type {
        Type {
            raw: self.library.canonical_type(ty.raw),
        }
    }

    /// Answers what kind of type this is, canonically.
    #[inline]
    #[must_use]
    pub fn type_kind(&self, ty: Type) -> TypeKind {
        TypeKind::from_tag(self.canonical(ty).raw.kind())
    }

    /// Answers how one type is written.
    #[inline]
    #[must_use]
    pub fn type_spelling(&self, ty: Type) -> String {
        self.own(self.library.type_spelling(ty.raw))
    }

    /// Answers what one pointer or reference addresses.
    #[inline]
    #[must_use]
    pub fn pointee(&self, ty: Type) -> Type {
        Type {
            raw: self.library.pointee_type(self.canonical(ty).raw),
        }
    }

    /// Answers what one array holds.
    #[inline]
    #[must_use]
    pub fn element(&self, ty: Type) -> Type {
        Type {
            raw: self.library.array_element_type(self.canonical(ty).raw),
        }
    }

    /// Answers how many elements one array holds, or a negative tag where it
    /// is not a constant-length array.
    #[inline]
    #[must_use]
    pub fn elements(&self, ty: Type) -> i64 {
        self.library.array_size(self.canonical(ty).raw)
    }

    /// Answers what one function type answers.
    #[inline]
    #[must_use]
    pub fn returns(&self, ty: Type) -> Type {
        Type {
            raw: self.library.result_type(self.canonical(ty).raw),
        }
    }

    /// Answers how many parameters one function type declares, or a negative
    /// tag where it is not a prototyped function.
    #[inline]
    #[must_use]
    pub fn parameter_count(&self, ty: Type) -> i32 {
        self.library.argument_types(self.canonical(ty).raw)
    }

    /// Answers one parameter's type.
    #[inline]
    #[must_use]
    pub fn parameter_type(&self, ty: Type, index: u32) -> Type {
        Type {
            raw: self.library.argument_type(self.canonical(ty).raw, index),
        }
    }

    /// Answers the declaration one record or enum type names.
    #[must_use]
    pub fn declaration(&self, ty: Type) -> Option<Cursor> {
        let raw = self.library.type_declaration(self.canonical(ty).raw);
        if self.library.cursor_is_null(raw) == 0 {
            Some(Cursor { raw })
        } else {
            None
        }
    }

    /// Answers how many bytes one object of this type occupies, or a
    /// negative tag where clang cannot say.
    #[inline]
    #[must_use]
    pub fn size_of(&self, ty: Type) -> i64 {
        self.library.type_size(self.canonical(ty).raw)
    }

    /// Answers how one object of this type is aligned, or a negative tag
    /// where clang cannot say.
    #[inline]
    #[must_use]
    pub fn align_of(&self, ty: Type) -> i64 {
        self.library.type_align(self.canonical(ty).raw)
    }

    /// Answers whether one type is `const` qualified.
    #[inline]
    #[must_use]
    pub fn is_const(&self, ty: Type) -> bool {
        self.library.type_is_const(ty.raw) != 0
    }

    /// Answers whether one type is `volatile` qualified.
    #[inline]
    #[must_use]
    pub fn is_volatile(&self, ty: Type) -> bool {
        self.library.type_is_volatile(ty.raw) != 0
    }
}

/// Decodes one written C string literal into the bytes it stands for.
///
/// Concatenation is included, because C joins adjacent literals and clang
/// answers the joined spelling. A prefix (`u8`, `L`, `u`, `U`) is accepted and
/// dropped, because this frontend places bytes and the width a prefix asks for
/// is the type's business rather than the spelling's.
///
/// Answers `None` where the spelling is not a string literal at all.
#[must_use]
pub fn decode_literal(spelling: &str) -> Option<Vec<u8>> {
    let source = spelling.as_bytes();
    let mut bytes = Vec::new();
    let mut at = 0_usize;
    let mut opened = false;
    while at < source.len() {
        while source.get(at).is_some_and(|byte| *byte != b'"') {
            at += 1;
        }
        if at >= source.len() {
            break;
        }
        opened = true;
        at += 1;
        while let Some(byte) =
            source.get(at).copied().filter(|byte| *byte != b'"')
        {
            if byte != b'\\' {
                bytes.push(byte);
                at += 1;
                continue;
            }
            at += 1;
            let Some(escape) = source.get(at).copied() else {
                break;
            };
            at += 1;
            match escape {
                b'n' => bytes.push(b'\n'),
                b't' => bytes.push(b'\t'),
                b'r' => bytes.push(b'\r'),
                b'0' => bytes.push(ASCII_NUL),
                b'a' => bytes.push(ASCII_BELL),
                b'b' => bytes.push(ASCII_BACKSPACE),
                b'f' => bytes.push(ASCII_FORM_FEED),
                b'v' => bytes.push(ASCII_VERTICAL_TAB),
                b'x' => {
                    let mut value = 0_u32;
                    while let Some(digit) =
                        source.get(at).and_then(|byte| hexadecimal(*byte))
                    {
                        value = value
                            .wrapping_mul(HEXADECIMAL_RADIX)
                            .wrapping_add(digit);
                        at += 1;
                    }
                    let [lowest, ..] = value.to_le_bytes();
                    bytes.push(lowest);
                }
                other => bytes.push(other),
            }
        }
        at += 1;
    }
    if opened { Some(bytes) } else { None }
}

/// Answers the value one hexadecimal digit carries.
#[must_use]
fn hexadecimal(byte: u8) -> Option<u32> {
    match byte {
        b'0'..=b'9' => Some(u32::from(byte - ASCII_DIGIT_ZERO)),
        b'a'..=b'f' => {
            Some(u32::from(byte - ASCII_LOWER_A) + DECIMAL_DIGIT_COUNT)
        }
        b'A'..=b'F' => {
            Some(u32::from(byte - ASCII_UPPER_A) + DECIMAL_DIGIT_COUNT)
        }
        _ => None,
    }
}

/// Answers one C integer constant as the `double` a floating object holds.
///
/// C says an integer constant initialising a floating object converts to it,
/// so the precision a very large integer loses is the language's conversion
/// and not this frontend's. It is isolated in one named function so that the
/// one place this file widens an integer into a float reads as a conversion
/// somebody chose.
#[inline]
fn widened_to_double(value: i64) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "C converts an integer constant to the floating type it \
                  initialises"
    )]
    let widened = value as f64;
    widened
}
