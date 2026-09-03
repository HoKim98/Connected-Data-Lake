//! The symbols this process defines for every host operation an emitted guest
//! enters.
//!
//! [`crate::object`] leaves one strongly undefined symbol per operation a
//! lowered body reaches, and [`crate::consts::LINKER_ARGUMENTS`] links the
//! library with `-z now`, so the loader resolves all of them at the moment the
//! library is opened. That check only buys anything if the process a guest is
//! opened in defines them, and a process that defines none of them cannot open
//! any lowered guest at all: `dlopen` answers `undefined symbol:
//! wasm-direct::polytime::host-call::18` and the run ends before a single
//! record retires.
//!
//! That is what this module answers. [`crate::dispatch::host_call`] is a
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
//! here is then a refusal with words at inventory time instead of a
//! `dlopen` that names one symbol and stops.

#[cfg(feature = "std")]
use ::alloc::{string::String, vec::Vec};

/// Defines one exported entry per registered operation, and states which
/// numbers were published.
///
/// The name is built with `concat!` from [`host_call_symbol_prefix`] rather
/// than written out, so the thirty-six names are one spelling. Each entry
/// lives in its own anonymous constant because a `macro_rules!` cannot build
/// thirty-six distinct identifiers out of thirty-six literals, and an item
/// inside an anonymous constant is still an item of this crate: the export
/// name is what the linker sees, and the Rust name is reached by nothing.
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
                    host_call_symbol_prefix!(),
                    stringify!($named),
                ))]
                unsafe extern "C" fn entry(
                    file: *mut u64,
                    memory: *mut u8,
                ) -> u64 {
                    // SAFETY: the obligation is forwarded whole to the
                    // emitted body that entered this symbol.
                    unsafe { crate::dispatch::host_call::<$named>(file, memory) }
                }
            };
        )+

        /// Every operation number this process defines an entry symbol for.
        ///
        /// Written by the same expansion that defines the symbols, so it
        /// cannot name an operation no symbol was published for.
        pub(crate) const PUBLISHED: &[u8] = &[$($named),+];
    };
}

publish_host_calls!(
    0, 1, 2, 3, 16, 17, 18, 19, 32, 33, 34, 35, 36, 37, 38, 39, 48, 49, 50, 51,
    52, 53, 64, 65, 66, 67, 68, 69, 70, 80, 96, 97, 98, 112, 113, 114,
);

/// Names every strong import of one library that this process does not
/// define.
///
/// The loader answers a library it cannot open with one symbol and a status,
/// and the status is all that survives the boundary to
/// `wasm_direct_core::error::Error`, which carries a category and no words. A
/// caller left holding `invalid data` cannot tell a missing entry symbol from
/// a truncated file, so this answers the same question the loader answered,
/// as a value, with every name rather than the first one.
///
/// It reads the file rather than the loader's message because the message is
/// already gone by the time a caller has the error, and because one name is
/// not the answer: a process missing thirty-six entry symbols is told about
/// one, fixes nothing, and is told about the next.
///
/// A weak import is left out. Nothing has to define one for the library to
/// open, so listing it would name a symbol that is not why the open failed.
#[cfg(feature = "std")]
pub fn unresolved_imports(
    path: &::std::path::Path,
) -> ::wasm_direct_core::result::Result<Vec<String>> {
    use ::object::{Object, ObjectSymbol};

    let bytes = ::std::fs::read(path)?;
    let Ok(file) = ::object::read::File::parse(bytes.as_slice()) else {
        refuse!(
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
