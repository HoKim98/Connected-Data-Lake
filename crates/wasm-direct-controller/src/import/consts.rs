//! The one-shot import of a file into a file store.

/// The command of the import, `store-import`.
pub(super) const ID: &str = "store-import";

/// The environment value of the name of the file in the store.
pub(super) const NAME_ENV: &str = "WASM_DIRECT_CONTROLLER_IMPORT_NAME";

/// The argument of the name of the file in the store, `--name`.
pub(super) const NAME_ID: &str = "name";

/// The environment value of the root directory of the store.
pub(super) const ROOT_ENV: &str = "WASM_DIRECT_CONTROLLER_IMPORT_ROOT";

/// The argument of the root directory of the store, `--root`.
pub(super) const ROOT_ID: &str = "root";

/// The environment value of the file the import reads.
pub(super) const SOURCE_ENV: &str = "WASM_DIRECT_CONTROLLER_IMPORT_SOURCE";

/// The argument of the file the import reads, `--source`.
pub(super) const SOURCE_ID: &str = "source";
