//! What the module was built from, carried inside the module.
//!
//! A `.ko` file says nothing about the sources it came from. The mtime
//! comparison in `vm` answers only "newer than", which one `touch` satisfies
//! and which a module copied in from another work directory satisfies by
//! accident, so a module built hours ago from sources the tree no longer
//! carries could still boot and supply evidence.
//!
//! The module therefore carries a digest of its own inputs. The build writes
//! a manifest naming every input with that input's SHA-256, takes the SHA-256
//! of the manifest, and assembles that digest into the module's `.modinfo`
//! section under the key [`FIELD`], where `modinfo` prints it beside `license`
//! and `vermagic`. Before a guest boots, the runner reads the digest back out
//! of the module and recomputes it from the tree, and a module whose digest
//! differs is refused by name.
//!
//! The inputs are the sources both compilers read and the folded object the
//! kernel half links, so the three ways a module can be stale are all one
//! comparison: a freestanding source changed, a kernel source changed, or the
//! module was linked against a `wdcshim.o` other than the one now on disk.
//!
//! The bound this carries is stated rather than hidden, because a stamp is a
//! string and not a signature.
//!
//! What a `.ko` carrying `sources=<digest>` establishes is one thing: some
//! run of this runner computed that digest over a manifest, and the inputs on
//! disk now answer the same manifest. From that a reader may conclude that
//! the module and the tree tell the same story about these inputs, and
//! nothing more.
//!
//! What it does not establish is everything else. The field lives in
//! `.modinfo`, which is an ordinary section of an ELF file: `objcopy
//! --update-section` rewrites it, `modinfo` then prints whatever was written,
//! and this step compares that string against one it computed itself. A `.ko`
//! built anywhere, from anything, carrying a digest copied out of a `.ko`
//! built here, passes. The stamp is therefore a test of staleness and never a
//! test of origin, and a reader who needs origin needs a module signature and
//! a key, which this example does not carry.
//!
//! Two further bounds follow from what the manifest covers. It covers the
//! sources of both halves, the folded object `wdcshim.o`, and
//! `wdcshim.sources`, which is the record of every source the freestanding
//! archive was built from. It does not cover the kernel headers, the kernel's
//! own `rustc`, or the objtree mirror kbuild was invoked against, so a module
//! built against another kernel carries the same digest as one built against
//! this one; `vermagic` answers that, and the loader reads it.
//!
//! The stamp says nothing about what the object it names is made of, either.
//! That is [`crate::shim::claimed`] and [`crate::shim::corresponds`], which
//! read the object against the record beside it and against the names the
//! tree spells.

use std::path::{Path, PathBuf};

use crate::{Layout, Outcome, Refusal, capture, shim, write_file};

/// The `.modinfo` key the digest is written under.
pub const FIELD: &str = "sources";

/// The manifest the digest is taken over, beside the module it describes.
pub fn manifest_path(layout: &Layout) -> PathBuf {
    layout.module().join("sources.manifest")
}

/// Every input the module's content follows from, in a fixed order.
///
/// The freestanding half reaches the module through `wdcshim.o`, so that
/// object is an input beside the sources: a module linked against a folded
/// object other than the one on disk now is as stale as one whose sources
/// changed, and the `.ko` that condemned this build was stale in exactly that
/// way.
///
/// `wdcshim.sources` is an input for the same reason one step further out. It
/// names every source cargo read to build the archive that object was folded
/// from, the dependency crates and the procedural macro crates among them, so
/// a change anywhere under the freestanding half's dependencies moves this
/// digest even though no file of `guest/src` moved.
fn inputs(layout: &Layout) -> Outcome<Vec<PathBuf>> {
    let mut files = Vec::new();
    collect(&layout.guest().join("src"), &mut files)?;
    files.retain(|path| path.extension().is_some_and(|kind| kind == "rs" || kind == "c"));
    files.push(layout.guest().join("Cargo.toml"));
    files.sort();
    files.push(layout.archive_object());
    files.push(shim::record(layout));
    for file in &files {
        if !file.is_file() {
            return Err(Refusal::new(format!(
                "{}: an input the module's digest covers is absent",
                file.display()
            )));
        }
    }
    Ok(files)
}

/// Every regular file under a directory, following no symbolic link.
fn collect(directory: &Path, into: &mut Vec<PathBuf>) -> Outcome<()> {
    if !directory.is_dir() {
        return Ok(());
    }
    let entries = std::fs::read_dir(directory).map_err(|source| {
        Refusal::new(format!("{}: {source}", directory.display()))
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            Refusal::new(format!("{}: {source}", path.display()))
        })?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            collect(&path, into)?;
        } else {
            into.push(path);
        }
    }
    Ok(())
}

/// The name an input is written under, which no work directory appears in.
///
/// A manifest that named absolute paths would give two checkouts of the same
/// sources two different digests, so each input is named the way the example
/// carries it.
fn name(layout: &Layout, path: &Path) -> String {
    path.strip_prefix(layout.example())
        .map_or_else(
            |_| path.file_name().map(PathBuf::from).unwrap_or_default(),
            Path::to_path_buf,
        )
        .display()
        .to_string()
}

/// The SHA-256 of every file, in the order the files were given.
///
/// One `sha256sum` reads them all, and the answer is refused unless it
/// carries one line per file, so a short answer is never read as the digests
/// of the files that are left.
pub fn digests(files: &[PathBuf]) -> Outcome<Vec<String>> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let mut arguments = Vec::with_capacity(files.len());
    for file in files {
        arguments.push(file.display().to_string());
    }
    let listing = capture(Path::new("sha256sum"), &arguments, None, &[])?;
    let mut answers = Vec::with_capacity(files.len());
    for line in listing.lines() {
        let Some((digest, _)) = line.split_once("  ") else {
            return Err(Refusal::new(format!(
                "sha256sum answered a line this build cannot read: {line}"
            )));
        };
        if digest.len() != 64 {
            return Err(Refusal::new(format!(
                "sha256sum answered {digest}, which is not a SHA-256"
            )));
        }
        answers.push(digest.to_owned());
    }
    if answers.len() != files.len() {
        return Err(Refusal::new(format!(
            "sha256sum answered {} lines for {} files",
            answers.len(),
            files.len()
        )));
    }
    Ok(answers)
}

/// The manifest naming every input with that input's SHA-256.
fn manifest(layout: &Layout) -> Outcome<String> {
    let files = inputs(layout)?;
    let answers = digests(&files)?;
    let mut lines = Vec::new();
    for (digest, file) in answers.iter().zip(files.iter()) {
        lines.push(format!("{digest}  {}\n", name(layout, file)));
    }
    Ok(lines.concat())
}

/// Writes the manifest and answers the digest the module carries.
pub fn digest(layout: &Layout) -> Outcome<String> {
    let contents = manifest(layout)?;
    let path = manifest_path(layout);
    write_file(&path, &contents)?;
    let answers = digests(std::slice::from_ref(&path))?;
    match answers.first() {
        Some(digest) => Ok(digest.clone()),
        None => Err(Refusal::new(format!(
            "sha256sum answered nothing for {}",
            path.display()
        ))),
    }
}

/// The assembly that carries one digest into the module's `.modinfo`.
///
/// The kernel half's sources are what the five streams own, so the digest
/// reaches the module through an object this runner writes rather than
/// through a `MODULE_INFO` line inside a source one stream owns.
pub fn stamp(digest: &str) -> String {
    format!(
        "/* Written by the furiosa-npu-driver-rngd runner. The digest is the\n\
         \x20  SHA-256 of sources.manifest, which names every input the module\n\
         \x20  was built from with that input's own SHA-256. */\n\
         \t.section .modinfo, \"a\"\n\
         \t.asciz \"{FIELD}={digest}\"\n"
    )
}

/// The digest a built module carries, empty when it carries none.
fn carried(module: &Path) -> Outcome<String> {
    let answer = capture(
        Path::new("modinfo"),
        &[
            "-F".to_owned(),
            FIELD.to_owned(),
            module.display().to_string(),
        ],
        None,
        &[],
    )?;
    Ok(answer.trim().to_owned())
}

/// Refuses a module built from inputs other than the ones on disk now.
pub fn verify(layout: &Layout, module: &Path) -> Outcome<()> {
    if !module.is_file() {
        return Err(Refusal::new(format!(
            "{}: build the module before asking what it was built from",
            module.display()
        )));
    }
    let wanted = digest(layout)?;
    let found = carried(module)?;
    if found.is_empty() {
        return Err(Refusal::new(format!(
            "{}: the module carries no `{FIELD}` field, so it was not built \
             by this runner from any sources; run the `build` command or pass \
             --build-module",
            module.display()
        )));
    }
    if found != wanted {
        return Err(Refusal::new(format!(
            "{}: the module was built from other inputs: it carries \
             {FIELD}={found}, and the inputs on disk now are {FIELD}={wanted}, \
             each named with its own SHA-256 in {}; run the `build` command or \
             pass --build-module",
            module.display(),
            manifest_path(layout).display()
        )));
    }
    println!(
        "module: {} carries {FIELD}={found}, which the inputs on disk answer",
        module.display()
    );
    // The digest above is a string in a section, and a module renamed after
    // it was stamped keeps it. The names the module defines are not a string:
    // they are what its symbol table says, so they are read from the module
    // rather than taken from its own account of itself.
    shim::corresponds(layout, module)
}
