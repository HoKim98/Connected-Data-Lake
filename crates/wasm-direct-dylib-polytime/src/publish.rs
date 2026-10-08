//! The symbols this process defines for every host operation an emitted guest
//! enters.
//!
//! [`crate::object`] leaves one strongly undefined symbol per operation a
//! lowered body reaches, and [`crate::consts::LINKER_ARGUMENTS`] links the
//! library with `-z now`, so the loader resolves all of them at the moment the
//! library is opened, so the process a guest is opened in defines every one of
//! them, and this module is where they are defined.
//! [`crate::dispatch::host_call`] is a
//! generic Rust function and carries a mangled name no object can import, so
//! one wrapper per registered operation is published under the name the object
//! imports, and each forwards to the operation its own number names.
//!
//! The wrappers are `extern "C"` because an emitted call site is an ordinary
//! call of this host's C convention: the register file in the first argument
//! register, the base of guest linear memory in the second, the status in the
//! answer register.
//!
//! The list below is the closed table's own, and [`PUBLISHED`] states it as a
//! value so [`crate::core_host`] can hold it against
//! [`::polyasm_format::syscall::DESCRIPTORS`] rather than a reader holding the
//! two lists side by side. An operation registered in the table and missing
//! here stops with words at inventory time, ahead of `dlopen`.

#[cfg(feature = "std")]
use ::alloc::{string::String, vec::Vec};
use ::wasm_direct_core::error::{bail, error};

/// Defines one exported entry per registered operation, and states which
/// numbers were published.
///
/// The name is built with `concat!` from
/// [`::polytime_machine_host::host_call_symbol_prefix`] rather
/// than written out, so every numeric name has one spelling. Each entry
/// lives in its own anonymous constant, because a `macro_rules!` builds one
/// identifier for every numeric literal alike, and an item inside an
/// anonymous constant is still an item of this crate: the export name is what
/// the linker sees.
macro_rules! publish_host_calls {
    ($($named:literal),+ $(,)?) => {
        $(
            const _: () = {
                /// Enters the operation this symbol's number names.
                ///
                /// # Safety
                ///
                /// The caller is emitted code, and the obligation is the one
                /// [`crate::dispatch::host_call`] states.
                #[unsafe(export_name = concat!(
                    ::polytime_machine_host::host_call_symbol_prefix!(),
                    stringify!($named),
                ))]
                unsafe extern "C" fn entry(
                    file: *mut u64,
                    memory: *mut u8,
                ) -> u64 {
                    // SAFETY: the obligation is forwarded whole to the
                    // emitted body that entered this symbol.
                    unsafe {
                        crate::dispatch::host_call::<$named>(file, memory)
                    }
                }
            };
        )+

        /// Every operation number this process defines an entry symbol for.
        ///
        /// Written by the same expansion that defines the symbols, so every
        /// number it names has its symbol.
        pub(crate) const PUBLISHED: &[u8] = &[$($named),+];
    };
}

publish_host_calls!(
    0, 1, 2, 3, 32, 33, 34, 35, 36, 37, 38, 39, 48, 49, 50, 51, 52, 53, 54, 55,
    56, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 80, 96, 97, 98, 113, 128, 129,
    130, 131, 132,
);

/// Defines one exported entry per row of the registry a host entry answers.
///
/// Each forwards to the one meaning every lane answers its row with, over
/// the operand words exactly as the guest registers hold them: the
/// elementary rows to [`::polytime_core::elementary`], the operator rows to
/// [`crate::operator`]. The name is the row's registry name after the prefix
/// the first argument names, which is the spelling
/// [`::polytime_machine_host::library::elementary_symbol`] and
/// [`::polytime_machine_host::library::operator_symbol`] derive for the
/// importing side.
macro_rules! publish_elementary {
    (
        $prefix:ident, $unary_answer:path, $binary_answer:path;
        unary: $($unary:ident),*; binary: $($binary:ident),* $(,)?
    ) => {
        $(
            const _: () = {
                /// Answers the row this symbol names.
                #[unsafe(export_name = concat!(
                    ::polytime_machine_host::$prefix!(),
                    stringify!($unary),
                ))]
                extern "C" fn entry(word: u64) -> u64 {
                    $unary_answer(
                        ::polyasm_format::executable::Opcode::$unary,
                        word,
                    )
                    .unwrap_or_default()
                }
            };
        )*
        $(
            const _: () = {
                /// Answers the row this symbol names.
                #[unsafe(export_name = concat!(
                    ::polytime_machine_host::$prefix!(),
                    stringify!($binary),
                ))]
                extern "C" fn entry(left: u64, right: u64) -> u64 {
                    $binary_answer(
                        ::polyasm_format::executable::Opcode::$binary,
                        left,
                        right,
                    )
                    .unwrap_or_default()
                }
            };
        )*
    };
}

publish_elementary!(
    elementary_symbol_prefix,
    ::polytime_core::elementary::unary,
    ::polytime_core::elementary::binary;
    unary: Fexp64, Flog32, Flog64, Fsin32, Fsin64, Fcos32, Fcos64, Ftanh32,
    Ftanh64, Ferf32, Ferf64, Fround32, Fround64, F32FromF16, F16FromF32,
    F32FromBf16, Bf16FromF32, F32FromF8E4m3, F8E4m3FromF32, F32FromF8E5m2,
    F8E5m2FromF32;
    binary: Fpow32, Fpow64,
);

// The operator rows take two words, the descriptor address and the guest
// memory base, and answer the status word, so they publish through the
// two-word form, one entry per row of `polyasm_format::operator_table`.
macro_rules! publish_operators {
    ($($method:ident => $row:ident;)+) => {
        publish_elementary!(
            operator_symbol_prefix,
            crate::operator::unary,
            crate::operator::binary;
            unary: ;
            binary: $($row),+
        );
    };
}

::polyasm_format::operator_table!(publish_operators);

/// Names every strong import of one library that this process leaves
/// undefined.
///
/// The loader answers a failed open with one symbol and a status, and the
/// status alone crosses into `wasm_direct_core::error::Error`, which carries a
/// category. This answers the loader's question as a value, with every name,
/// so a caller tells a missing entry symbol from a truncated file and sees
/// every missing symbol at once.
///
/// A weak import is left out: the library opens with it undefined.
#[cfg(feature = "std")]
pub fn unresolved_imports(
    path: &::std::path::Path,
) -> ::wasm_direct_core::result::Result<Vec<String>> {
    use ::object::{Object, ObjectSymbol};

    let bytes = ::std::fs::read(path)?;
    let Ok(file) = ::object::read::File::parse(bytes.as_slice()) else {
        bail!(
            InvalidData,
            "the library states no readable object: {}",
            path.display()
        )
    };
    let mut missing = Vec::new();
    for symbol in file.dynamic_symbols() {
        if !symbol.is_undefined() || symbol.is_weak() {
            continue;
        }
        let Ok(name) = symbol.name() else {
            continue;
        };
        let Ok(sought) = ::alloc::ffi::CString::new(name) else {
            continue;
        };
        // SAFETY: the name is a nul-terminated C string that outlives the
        // call, and the handle is the process's own global scope, which needs
        // no library to have been opened.
        let found =
            unsafe { ::libc::dlsym(::libc::RTLD_DEFAULT, sought.as_ptr()) };
        if found.is_null() {
            missing.push(String::from(name));
        }
    }
    Ok(missing)
}

/// Answers whether one library reaches guest linear memory.
///
/// The question a caller settles before it treats a library standing alone,
/// with no `.poly` beside it, as a native guest: an emitted image whose
/// container moved looks the same from the file system.
///
/// [`crate::consts::LINEAR_MEMORY_BASE_SYMBOL`] is what parts them, and it
/// parts them by construction. An emitted body
/// reaches every one of its accesses through that symbol because the address
/// is the host's to choose, so an image that addresses memory at all imports
/// it and no other library in this tree names it. Reading it off the object is
/// therefore asking the image what it needs instead of asking the filesystem
/// what happens to be lying next to it.
///
/// Strongly undefined, for the reason the linker arguments state: the loader
/// stops an image whose host publishes no base, so every image takes its
/// address from the host.
///
/// The read error names the file. This runs ahead of the loader, so a path
/// naming no file reaches here first, and the error says which path it was.
#[cfg(feature = "std")]
pub fn addresses_guest_memory(
    path: &::std::path::Path,
) -> ::wasm_direct_core::result::Result<bool> {
    use ::object::{Object, ObjectSymbol};

    let bytes = ::std::fs::read(path).map_err(|error| {
        error!(
            NotFound,
            "this host reads no library at {} to ask what it addresses: \
             {error}",
            path.display()
        )
    })?;
    let Ok(file) = ::object::read::File::parse(bytes.as_slice()) else {
        bail!(
            InvalidData,
            "the library states no readable object: {}",
            path.display()
        )
    };
    let sought = crate::consts::LINEAR_MEMORY_BASE_SYMBOL;
    for symbol in file.dynamic_symbols() {
        if !symbol.is_undefined() {
            continue;
        }
        let Ok(name) = symbol.name() else {
            continue;
        };
        if name == sought {
            return Ok(true);
        }
    }
    Ok(false)
}
