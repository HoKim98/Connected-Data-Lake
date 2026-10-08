//! The libclang C ABI, declared rather than generated.
//!
//! Clang's index API is a stable C ABI with a small surface, so the frontend
//! declares the part of it that a lowering needs and opens the library at run
//! time. The build generates nothing and links nothing, which is what lets one
//! built artifact run against whichever `libclang` the host carries: the path
//! is [`crate::Options::libclang`], in place of a link line.
//!
//! Every type here mirrors a `clang-c` declaration exactly. The structs are
//! `repr(C)` and are passed and answered by value, which is how the C API
//! spells them; this module leaves their fields uninterpreted, because their
//! contents are clang's alone.

use ::core::ffi::{c_char, c_double, c_int, c_longlong, c_uint, c_void};

/// An opaque clang index, the owner of one parse session.
pub type CXIndex = *mut c_void;

/// An opaque parsed translation unit.
pub type CXTranslationUnit = *mut c_void;

/// An opaque parse diagnostic.
pub type CXDiagnostic = *mut c_void;

/// An opaque constant-folding answer.
pub type CXEvalResult = *mut c_void;

/// An opaque file the index has read.
pub type CXFile = *mut c_void;

/// The pointer one visitor callback carries for its caller.
pub type CXClientData = *mut c_void;

/// One clang-owned string, released with [`Library::dispose_string`].
#[repr(C)]
#[derive(Copy, Clone)]
pub struct CXString {
    data: *const c_void,
    private_flags: c_uint,
}

/// One position in one AST.
///
/// Three opaque words wide, and copied rather than referenced everywhere,
/// because that is exactly how the C API hands one over.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct CXCursor {
    kind: c_int,
    xdata: c_int,
    data: [*const c_void; 3],
}

impl CXCursor {
    /// Answers the kind tag clang gave this cursor.
    ///
    /// The one field of a cursor that is clang's public reading of it; the
    /// rest is clang's private state and stays unread here.
    #[inline]
    #[must_use]
    pub const fn kind(self) -> c_int {
        self.kind
    }
}

/// One C or C++ type, as clang models it.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct CXType {
    kind: c_int,
    data: [*mut c_void; 2],
}

impl CXType {
    /// Answers the kind tag clang gave this type.
    #[inline]
    #[must_use]
    pub const fn kind(self) -> c_int {
        self.kind
    }
}

/// One source position.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct CXSourceLocation {
    ptr_data: [*const c_void; 2],
    int_data: c_uint,
}

/// One half-open span of source.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct CXSourceRange {
    ptr_data: [*const c_void; 2],
    begin_int_data: c_uint,
    end_int_data: c_uint,
}

/// One source buffer handed to the parser, where a file on disk would go.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct CXUnsavedFile {
    /// The name the parser gives this buffer in diagnostics.
    pub filename: *const c_char,

    /// The buffer itself, terminated or unterminated alike.
    pub contents: *const c_char,

    /// How many bytes of `contents` are the source.
    pub length: ::core::ffi::c_ulong,
}

/// What a child visitor asks the walk to do next.
pub type CXVisitorResult = c_int;

/// The callback shape [`Library::visit_children`] drives.
pub type CXCursorVisitor = extern "C" fn(
    cursor: CXCursor,
    parent: CXCursor,
    client: CXClientData,
) -> CXVisitorResult;

macro_rules! library {
    ($(
        $(#[$note:meta])*
        $field:ident: $symbol:literal => fn($($argument:ident: $ty:ty),* $(,)?) $(-> $answer:ty)?;
    )+) => {
        /// Every libclang entry point this frontend calls, resolved once.
        ///
        /// One struct of function pointers, with zero link-time
        /// dependencies, so a missing symbol is a stop naming the symbol
        /// while the process still starts.
        ///
        /// # Why the methods below are safe
        ///
        /// Each is one call through a pointer this struct resolved from a
        /// `libclang` by the symbol's own name, with a signature declared
        /// here to mirror `clang-c`'s. What would make such a call unsound
        /// is passing a handle libclang left unanswered, and this module
        /// alone holds the means to make one: [`CXCursor`], [`CXType`],
        /// [`CXString`], [`CXSourceLocation`] and [`CXSourceRange`] carry
        /// zero public fields and zero public constructors, so the one way to
        /// hold one is to be answered it by a call through a `Library`.
        /// [`crate::clang::Unit`] owns one `Library` and every handle it
        /// holds came from that one, which is the whole of the invariant.
        pub struct Library {
            handle: ::libloading::Library,
            $($field: unsafe extern "C" fn($($ty),*) $(-> $answer)?,)+
        }

        impl Library {
            /// Opens one shared object and resolves every entry point in it.
            ///
            /// `search` is a list of candidate names separated by
            /// [`crate::consts::LIBRARY_SEPARATOR`], tried in order, so one
            /// spelling serves a host that ships an unversioned soname and
            /// one that ships only a stamped one.
            ///
            /// # Errors
            ///
            /// Answers `Err` where no candidate opens, or where the one that
            /// opened carries no symbol under one of the names below.
            pub fn open(
                search: &str,
            ) -> ::wasm_direct_core::result::Result<Self> {
                let mut handle = None;
                for candidate in
                    search.split(crate::consts::LIBRARY_SEPARATOR)
                {
                    let candidate = candidate.trim();
                    if candidate.is_empty() {
                        continue;
                    }
                    // SAFETY: opening a shared object runs its initialisers,
                    // which is why this is unsafe at all. The object is a
                    // `libclang` named by the caller's own search list and
                    // nothing here dereferences anything from it until every
                    // symbol below has resolved.
                    let opened =
                        unsafe { ::libloading::Library::new(candidate) };
                    if let Ok(opened) = opened {
                        handle = Some(opened);
                        break;
                    }
                }
                let Some(handle) = handle else {
                    ::wasm_direct_core::error::bail!(
                        NotFound,
                        "no libclang could be opened from `{search}`",
                    )
                };
                $(
                    let $field = {
                        // SAFETY: the signature this symbol is read at is
                        // declared above to mirror the `clang-c` header's,
                        // and the name is the C name it is exported under.
                        // `libloading` checks only that the name resolves,
                        // so the agreement of the signature is what is
                        // asserted here and it is asserted by declaration.
                        let found: ::libloading::Symbol<
                            '_,
                            unsafe extern "C" fn($($ty),*) $(-> $answer)?,
                        > = match unsafe { handle.get($symbol) } {
                            Err(error) => ::wasm_direct_core::error::bail!(
                                NotFound,
                                "libclang carries no {}: {error}",
                                ::core::str::from_utf8($symbol)
                                    .unwrap_or("symbol"),
                            ),
                            Ok(found) => found,
                        };
                        *found
                    };
                )+
                Ok(Self { handle, $($field,)+ })
            }

            /// Answers the opened object, so a caller keeps it alive.
            #[inline]
            pub const fn handle(&self) -> &::libloading::Library {
                &self.handle
            }

            $(
                $(#[$note])*
                #[allow(
                    clippy::not_unsafe_ptr_arg_deref,
                    clippy::too_many_arguments,
                    reason = "each entry point mirrors the C declaration \
                              `clang-c` states, pointer arguments and \
                              argument count alike"
                )]
                #[inline]
                pub fn $field(&self, $($argument: $ty),*) $(-> $answer)? {
                    // SAFETY: see the type's own documentation. Every handle
                    // argument is answered by a call through a `Library`
                    // alone, and the signature mirrors the one `clang-c`
                    // declares.
                    unsafe { (self.$field)($($argument),*) }
                }
            )+
        }
    };
}

library! {
    create_index: b"clang_createIndex\0" => fn(arg0: c_int, arg1: c_int) -> CXIndex;
    dispose_index: b"clang_disposeIndex\0" => fn(arg0: CXIndex);
    parse_translation_unit: b"clang_parseTranslationUnit\0" => fn(arg0: CXIndex, arg1: *const c_char, arg2: *const *const c_char, arg3: c_int, arg4: *mut CXUnsavedFile, arg5: c_uint, arg6: c_uint) -> CXTranslationUnit;
    dispose_translation_unit: b"clang_disposeTranslationUnit\0" => fn(arg0: CXTranslationUnit);
    translation_unit_cursor: b"clang_getTranslationUnitCursor\0" => fn(arg0: CXTranslationUnit) -> CXCursor;
    number_of_diagnostics: b"clang_getNumDiagnostics\0" => fn(arg0: CXTranslationUnit) -> c_uint;
    diagnostic: b"clang_getDiagnostic\0" => fn(arg0: CXTranslationUnit, arg1: c_uint) -> CXDiagnostic;
    diagnostic_severity: b"clang_getDiagnosticSeverity\0" => fn(arg0: CXDiagnostic) -> c_int;
    format_diagnostic: b"clang_formatDiagnostic\0" => fn(arg0: CXDiagnostic, arg1: c_uint) -> CXString;
    dispose_diagnostic: b"clang_disposeDiagnostic\0" => fn(arg0: CXDiagnostic);
    visit_children: b"clang_visitChildren\0" => fn(arg0: CXCursor, arg1: CXCursorVisitor, arg2: CXClientData) -> c_uint;
    cursor_kind: b"clang_getCursorKind\0" => fn(arg0: CXCursor) -> c_int;
    cursor_spelling: b"clang_getCursorSpelling\0" => fn(arg0: CXCursor) -> CXString;
    cursor_type: b"clang_getCursorType\0" => fn(arg0: CXCursor) -> CXType;
    cursor_result_type: b"clang_getCursorResultType\0" => fn(arg0: CXCursor) -> CXType;
    cursor_referenced: b"clang_getCursorReferenced\0" => fn(arg0: CXCursor) -> CXCursor;
    cursor_semantic_parent: b"clang_getCursorSemanticParent\0" => fn(arg0: CXCursor) -> CXCursor;
    cursor_is_null: b"clang_Cursor_isNull\0" => fn(arg0: CXCursor) -> c_int;
    cursor_hash: b"clang_hashCursor\0" => fn(arg0: CXCursor) -> c_uint;
    variable_initializer: b"clang_Cursor_getVarDeclInitializer\0" => fn(arg0: CXCursor) -> CXCursor;
    cursor_is_definition: b"clang_isCursorDefinition\0" => fn(arg0: CXCursor) -> c_uint;
    cursor_extent: b"clang_getCursorExtent\0" => fn(arg0: CXCursor) -> CXSourceRange;
    cursor_location: b"clang_getCursorLocation\0" => fn(arg0: CXCursor) -> CXSourceLocation;
    cursor_mangling: b"clang_Cursor_getMangling\0" => fn(arg0: CXCursor) -> CXString;
    cursor_arguments: b"clang_Cursor_getNumArguments\0" => fn(arg0: CXCursor) -> c_int;
    cursor_argument: b"clang_Cursor_getArgument\0" => fn(arg0: CXCursor, arg1: c_uint) -> CXCursor;
    cursor_field_offset: b"clang_Cursor_getOffsetOfField\0" => fn(arg0: CXCursor) -> c_longlong;
    cursor_is_bit_field: b"clang_Cursor_isBitField\0" => fn(arg0: CXCursor) -> c_uint;
    cursor_binary_operator: b"clang_getCursorBinaryOperatorKind\0" => fn(arg0: CXCursor) -> c_int;
    cursor_unary_operator: b"clang_getCursorUnaryOperatorKind\0" => fn(arg0: CXCursor) -> c_int;
    cursor_evaluate: b"clang_Cursor_Evaluate\0" => fn(arg0: CXCursor) -> CXEvalResult;
    cursor_storage_class: b"clang_Cursor_getStorageClass\0" => fn(arg0: CXCursor) -> c_int;
    method_is_static: b"clang_CXXMethod_isStatic\0" => fn(arg0: CXCursor) -> c_uint;
    method_is_virtual: b"clang_CXXMethod_isVirtual\0" => fn(arg0: CXCursor) -> c_uint;
    enum_constant_value: b"clang_getEnumConstantDeclValue\0" => fn(arg0: CXCursor) -> c_longlong;
    enum_integer_type: b"clang_getEnumDeclIntegerType\0" => fn(arg0: CXCursor) -> CXType;
    evaluation_kind: b"clang_EvalResult_getKind\0" => fn(arg0: CXEvalResult) -> c_int;
    evaluation_integer: b"clang_EvalResult_getAsLongLong\0" => fn(arg0: CXEvalResult) -> c_longlong;
    evaluation_double: b"clang_EvalResult_getAsDouble\0" => fn(arg0: CXEvalResult) -> c_double;
    evaluation_string: b"clang_EvalResult_getAsStr\0" => fn(arg0: CXEvalResult) -> *const c_char;
    dispose_evaluation: b"clang_EvalResult_dispose\0" => fn(arg0: CXEvalResult);
    type_spelling: b"clang_getTypeSpelling\0" => fn(arg0: CXType) -> CXString;
    canonical_type: b"clang_getCanonicalType\0" => fn(arg0: CXType) -> CXType;
    pointee_type: b"clang_getPointeeType\0" => fn(arg0: CXType) -> CXType;
    array_element_type: b"clang_getArrayElementType\0" => fn(arg0: CXType) -> CXType;
    array_size: b"clang_getArraySize\0" => fn(arg0: CXType) -> c_longlong;
    result_type: b"clang_getResultType\0" => fn(arg0: CXType) -> CXType;
    argument_types: b"clang_getNumArgTypes\0" => fn(arg0: CXType) -> c_int;
    argument_type: b"clang_getArgType\0" => fn(arg0: CXType, arg1: c_uint) -> CXType;
    type_declaration: b"clang_getTypeDeclaration\0" => fn(arg0: CXType) -> CXCursor;
    type_size: b"clang_Type_getSizeOf\0" => fn(arg0: CXType) -> c_longlong;
    type_align: b"clang_Type_getAlignOf\0" => fn(arg0: CXType) -> c_longlong;
    type_is_const: b"clang_isConstQualifiedType\0" => fn(arg0: CXType) -> c_uint;
    type_is_volatile: b"clang_isVolatileQualifiedType\0" => fn(arg0: CXType) -> c_uint;
    range_start: b"clang_getRangeStart\0" => fn(arg0: CXSourceRange) -> CXSourceLocation;
    range_end: b"clang_getRangeEnd\0" => fn(arg0: CXSourceRange) -> CXSourceLocation;
    spelling_location: b"clang_getSpellingLocation\0" => fn(arg0: CXSourceLocation, arg1: *mut CXFile, arg2: *mut c_uint, arg3: *mut c_uint, arg4: *mut c_uint);
    location_is_from_main_file: b"clang_Location_isFromMainFile\0" => fn(arg0: CXSourceLocation) -> c_int;
    string_c_str: b"clang_getCString\0" => fn(arg0: CXString) -> *const c_char;
    dispose_string: b"clang_disposeString\0" => fn(arg0: CXString);
}
