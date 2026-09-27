//! Folds the freestanding half of the driver into one relocatable object.
//!
//! A kernel module cannot be the crate that consumes wasm-direct-core
//! directly. kbuild passes `--sysroot=/dev/null` and a fixed
//! `-Zallow-features` list, while wasm-direct-core opens with some forty
//! other `#![feature(...)]` lines, so the two compilers never meet in one
//! invocation. They meet in the linker instead: cargo builds the guest
//! sources for `x86_64-unknown-none` as a static archive, `ld -r` folds the
//! archive into one relocatable object, and kbuild links that object beside
//! the Rust-for-Linux half.
//!
//! The symbols the fold keeps are read from the archive rather than listed
//! here, so a driver function added to any guest module reaches the kernel
//! half with no change to this file.
//!
//! Two steps stand between the sources on disk and the object kbuild links,
//! because cargo decides what to compile by comparing modification times and
//! a source restored with `cp -p` carries the time it had before it was
//! changed. Such a tree is answered from the archive cargo already holds, and
//! that archive carries code no source in the tree spells.
//!
//! The first step is [`scrub`]: the target directory the freestanding build
//! writes into is removed before cargo is invoked, so cargo holds no
//! fingerprint for any unit and compiles each one from the file on disk. The
//! archive that follows is the archive those files make, and the archive
//! existing after a build that began with none is the proof that cargo wrote
//! it in that invocation rather than re-linking one it kept. That directory is
//! private to one work directory, for the reason [`freestanding_target`]
//! gives, and a clean build of it takes about ten seconds.
//!
//! The second step is [`write_record`] and [`claimed`]: the fold writes
//! `wdcshim.sources` beside the object, naming the object, the archive and
//! every source cargo read, each with its own SHA-256, and every later step
//! that hands the object on recomputes those digests and refuses a difference.
//! The source list is cargo's own, read from the dependency record it writes
//! beside the archive, so it covers every crate the archive reaches, the
//! procedural macro crates among them, and no list in this file can fall
//! behind the build.
//!
//! One ABI difference stands and is stated rather than hidden. The kernel is
//! built with return thunks, and `x86_64-unknown-none` is not, so objtool
//! reports a naked return in every folded symbol. Answering it needs a
//! `-Zbuild-std` build that carries `-Zretpoline` through `core` and
//! `compiler_builtins`, because `-Zretpoline` on the archive alone is
//! refused as an ABI mismatch.
//!
//! Two compiler flags the archive build carries answer the module loader
//! rather than the compiler. `plt=yes` keeps `R_X86_64_GOTPCREL` out of the
//! archive, because the loader applies no such relocation and answers
//! `invalid module format` when one reaches it. `relocation-model=static`
//! keeps the text position-dependent, which is what a loaded module is.
//!
//! One archive member decides whether the module builds at all. `core` ships
//! as a single code generation unit, so `core-<hash>.core.<hash>-cgu.0.rcgu.o`
//! defines every symbol `core` has, and `ld -r` takes a member whole. One
//! reference from the freestanding half into that member therefore carries
//! all of `core` into the module, including
//! `core::fmt::float::float_to_decimal_common_exact::<f16>`, whose jump table
//! objtool cannot follow: it answers `can't find switch jump table` and the
//! module is not written. The freestanding half answers every unserved
//! contract with a value and ends no path in a panic, so it names no symbol
//! that member defines, and [`fold`] refuses the fold when it does, naming
//! the call that asks.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use crate::{
    Layout, Outcome, Refusal, capture, make_directory, provenance, run,
    write_file,
};

/// The package that carries the freestanding half.
const PACKAGE: &str = "furiosa-npu-driver-rngd-guest";

/// The target the freestanding half is built for.
const TARGET: &str = "x86_64-unknown-none";

/// The archive cargo writes for that package and target.
const ARCHIVE: &str = "libfuriosa_npu_driver_rngd_guest.a";

/// The record of what the folded object was folded from, beside the object.
pub const RECORD: &str = "wdcshim.sources";

/// The record of what the folded object was folded from.
pub fn record(layout: &Layout) -> PathBuf {
    layout.module().join(RECORD)
}

/// The directory cargo writes the freestanding build into.
///
/// It is private to one work directory, and it has to be. cargo writes one
/// archive per target directory, and [`scrub`] removes that directory before
/// every build, so two work directories sharing one would let each run remove
/// what the other is compiling into. They shared the archive's path before
/// this leaf existed, which was the same race with a quieter failure. The
/// leaf names the work directory by its own path with the separators
/// replaced, so it names that work directory and no other.
fn freestanding_target(layout: &Layout) -> PathBuf {
    let leaf = layout.work.display().to_string().replace('/', "-");
    layout
        .target
        .join("freestanding")
        .join(leaf.trim_matches('-'))
}

/// The archive cargo writes, wherever this layout puts its target directory.
fn archive_path(layout: &Layout) -> PathBuf {
    freestanding_target(layout)
        .join(TARGET)
        .join("release")
        .join(ARCHIVE)
}

/// Builds the archive, folds it and answers the folded object.
pub fn fold(layout: &Layout) -> Outcome<PathBuf> {
    make_directory(&layout.module())?;
    scrub(layout)?;
    let archive = build_archive(layout)?;
    let symbols = exported(&archive)?;
    if symbols.is_empty() {
        return Err(Refusal::new(format!(
            "{}: the archive exports no driver symbol",
            archive.display()
        )));
    }
    let object = layout.archive_object();
    let mut arguments = vec!["-r".to_owned()];
    for symbol in &symbols {
        arguments.push("-u".to_owned());
        arguments.push(symbol.clone());
    }
    arguments.push(archive.display().to_string());
    arguments.push("-o".to_owned());
    arguments.push(object.display().to_string());
    run(Path::new("ld"), &arguments, None, &[])?;

    let undefined = run(
        Path::new("nm"),
        &["-u".to_owned(), object.display().to_string()],
        None,
        &[],
    )?;
    if !undefined.trim().is_empty() {
        return Err(Refusal::new(format!(
            "{}: the folded object carries undefined symbols\n{undefined}",
            object.display()
        )));
    }
    freestanding(&archive, &object)?;
    corresponds(layout, &object)?;

    // modpost reads a command record beside every object a module links, and
    // refuses the module when one is absent. The record states the command
    // that produced this object.
    let command = layout.module().join(".wdcshim.o.cmd");
    let line = arguments.join(" ");
    write_file(&command, &format!("savedcmd_wdcshim.o := ld {line}\n"))?;
    write_record(layout, &archive, &object)?;
    println!(
        "folded object: {} ({} symbols)",
        object.display(),
        symbols.len()
    );
    Ok(object)
}

/// Removes everything cargo wrote for the freestanding build.
///
/// cargo decides whether to compile a crate by comparing modification times.
/// A source restored with `cp -p` carries the time it had before it was
/// changed, so cargo reads such a tree as one it has already compiled and
/// answers with the archive it holds, which was built from the content that
/// stood in between. Removing the target directory takes that decision away:
/// cargo holds no fingerprint for any unit at all and compiles each one from
/// the file on disk.
///
/// The whole directory goes, and not only the `x86_64-unknown-none` half of
/// it. The procedural macro crates and the build scripts are compiled for the
/// host and decide what the freestanding units are given, so a host unit kept
/// across this would be a unit no removal proved. They cost about a second of
/// the ten this removal spends.
fn scrub(layout: &Layout) -> Outcome<()> {
    let directory = freestanding_target(layout);
    if directory.exists() {
        std::fs::remove_dir_all(&directory).map_err(|source| {
            Refusal::new(format!("{}: {source}", directory.display()))
        })?;
    }
    println!(
        "freestanding target: {} removed, so cargo compiles every unit from \
         the file on disk",
        directory.display()
    );
    Ok(())
}

/// Builds the freestanding archive and answers its path.
///
/// [`scrub`] removed the target directory before this ran, so the archive
/// existing when this returns is the archive cargo wrote in this invocation.
/// There is no path by which a kept one reaches this answer: cargo uplifts an
/// archive it holds under `deps/` by linking it here, and that archive was
/// removed with the directory it sat in.
fn build_archive(layout: &Layout) -> Outcome<PathBuf> {
    let variables = vec![(
        "CARGO_TARGET_DIR".to_owned(),
        freestanding_target(layout).display().to_string(),
    )];
    let arguments = [
        "rustc",
        "--offline",
        "--release",
        "-p",
        PACKAGE,
        "--target",
        TARGET,
        "--crate-type",
        "staticlib",
        "--",
        "-C",
        "panic=abort",
        "-C",
        "relocation-model=static",
        // The module loader applies a fixed relocation set, and
        // `R_X86_64_GOTPCREL` is outside it: a module carrying one answers
        // `Unknown rela relocation: 9` and `invalid module format`. Without
        // this flag the compiler reaches `memcpy` through the global offset
        // table, so every buffer a driver function fills carries that
        // relocation. `plt=yes` turns those indirect calls into direct ones,
        // which `ld -r` records as `R_X86_64_PLT32`, a type the loader
        // applies.
        "-Z",
        "plt=yes",
    ]
    .iter()
    .map(|argument| (*argument).to_owned())
    .collect::<Vec<_>>();
    run(
        Path::new("cargo"),
        &arguments,
        Some(&layout.repository),
        &variables,
    )?;
    let archive = archive_path(layout);
    if archive.is_file() {
        Ok(archive)
    } else {
        Err(Refusal::new(format!(
            "{}: cargo wrote no archive",
            archive.display()
        )))
    }
}

/// Every driver symbol the archive defines in its text.
///
/// Two families cross the boundary: the `rngd_` exports each guest module
/// carries, and the eight `wasm-direct::runtime::` definitions the crate root
/// supplies so the fold leaves no undefined symbol behind.
fn exported(archive: &Path) -> Outcome<Vec<String>> {
    let listing = crate::capture(
        Path::new("nm"),
        &[
            "--defined-only".to_owned(),
            "-g".to_owned(),
            archive.display().to_string(),
        ],
        None,
        &[],
    )?;
    let mut symbols = Vec::new();
    for line in listing.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 3 || fields[1] != "T" {
            continue;
        }
        let name = fields[2];
        if name.starts_with("rngd_") || name.starts_with("wasm-direct::runtime")
        {
            symbols.push(name.to_owned());
        }
    }
    symbols.sort();
    symbols.dedup();
    Ok(symbols)
}

/// Verifies the folded object a work directory already carries.
///
/// The `shim` command runs these tests on the object it just wrote, and this
/// entry runs the same tests on an object written earlier, so an object handed
/// to the module build can be examined without folding a new one over it.
///
/// Three tests answer three ways an object reaches a module while saying
/// nothing true about the tree. [`claimed`] refuses an object whose recorded
/// sources carry other content now, which is the `cp -p` restore.
/// [`freestanding`] refuses an object carrying core's own code generation unit,
/// which is the module not being written at all. [`corresponds`] refuses an
/// object whose driver names and the freestanding sources' driver names are not
/// the same set, which is a name in the module that no source in the tree
/// spells.
pub fn survey(layout: &Layout) -> Outcome<()> {
    let archive = archive_path(layout);
    if !archive.is_file() {
        return Err(Refusal::new(format!(
            "{}: no archive to read core's member from; run the `shim` command",
            archive.display()
        )));
    }
    let object = layout.archive_object();
    if !object.is_file() {
        return Err(Refusal::new(format!(
            "{}: the freestanding half is not folded yet",
            object.display()
        )));
    }
    claimed(layout, &archive, &object)?;
    freestanding(&archive, &object)?;
    corresponds(layout, &object)
}

/// The dependency record cargo writes beside the archive.
///
/// cargo emits one for every unit it builds, and the file it leaves beside
/// this archive names the archive and then every source file the build read,
/// across every crate the archive reaches. It is cargo's own statement of
/// what the archive was made from, which is why the record below is taken
/// over it rather than over a list this file carries.
fn dependencies(archive: &Path) -> PathBuf {
    archive.with_extension("d")
}

/// Every source of the freestanding crate itself, as the tree carries them.
///
/// The crate root and the modules it declares sit directly in `guest/src`.
/// `guest/src/kmod` is the kernel half, a separate crate root kbuild compiles,
/// and no file of it reaches this archive.
fn freestanding_sources(layout: &Layout) -> Outcome<Vec<PathBuf>> {
    let directory = layout.guest().join("src");
    let entries = std::fs::read_dir(&directory).map_err(|source| {
        Refusal::new(format!("{}: {source}", directory.display()))
    })?;
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|kind| kind == "rs") {
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(Refusal::new(format!(
            "{}: the freestanding half carries no source, so this step cannot \
             say what the archive was built from",
            directory.display()
        )));
    }
    Ok(files)
}

/// Every source file the archive claims, as cargo's dependency record names
/// them.
///
/// The claim is refused when it leaves out one source of the freestanding
/// crate, so a record naming a subset of the tree cannot stand for the tree.
fn claimed_sources(layout: &Layout, archive: &Path) -> Outcome<Vec<PathBuf>> {
    let path = dependencies(archive);
    let text = std::fs::read_to_string(&path).map_err(|source| {
        Refusal::new(format!(
            "{}: {source}. cargo writes this record beside the archive it \
             builds, so an archive with none beside it was not written by \
             this step; run the `shim` command",
            path.display()
        ))
    })?;
    if text.contains('\\') {
        return Err(Refusal::new(format!(
            "{}: a path in cargo's dependency record carries an escape, and \
             this step reads only records whose paths carry none",
            path.display()
        )));
    }
    let mut files = BTreeSet::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        // Each rule names its target first, ending in a colon, and its
        // sources after it. A line with no target names no source.
        let mut named = false;
        for field in fields.by_ref() {
            if field.ends_with(':') {
                named = true;
                break;
            }
        }
        if !named {
            continue;
        }
        for field in fields {
            if field.starts_with('/') {
                files.insert(PathBuf::from(field));
            }
        }
    }
    for source in freestanding_sources(layout)? {
        if !files.contains(&source) {
            return Err(Refusal::new(format!(
                "{}: cargo's dependency record leaves out {}, so it does not \
                 claim the whole of the freestanding half and this step \
                 cannot take it for what the archive was built from",
                path.display(),
                source.display()
            )));
        }
    }
    Ok(files.into_iter().collect())
}

/// The header the record carries, so a reader knows what the lines are.
const HEADER: &str = "\
# Written by the furiosa-npu-driver-rngd runner. Each line is a kind, a\n\
# SHA-256 and a name. `object` is the folded object this record belongs to\n\
# and `archive` is the archive it was folded from, both named by their file\n\
# name inside the work directory. Every `source` line is one file cargo read\n\
# to build that archive, named as the repository carries it, taken from the\n\
# dependency record cargo writes beside the archive.\n";

/// Writes the record of what the folded object was folded from.
///
/// The record is taken immediately after the build that wrote the archive,
/// and [`scrub`] made that build compile every unit of this target from the
/// file on disk, so the digests here are the digests of the files that build
/// read.
fn write_record(layout: &Layout, archive: &Path, object: &Path) -> Outcome<()> {
    let sources = claimed_sources(layout, archive)?;
    let mut files = vec![object.to_path_buf(), archive.to_path_buf()];
    let mut names =
        vec![name_of(object).to_owned(), name_of(archive).to_owned()];
    for source in sources {
        let name = source
            .strip_prefix(&layout.repository)
            .map_err(|_| {
                Refusal::new(format!(
                    "{}: cargo read a source outside {}, and this record \
                     names a source by the way the repository carries it",
                    source.display(),
                    layout.repository.display()
                ))
            })?
            .display()
            .to_string();
        if name.split_whitespace().count() != 1 {
            return Err(Refusal::new(format!(
                "{name}: a source name carrying whitespace cannot be one \
                 field of one line"
            )));
        }
        names.push(name);
        files.push(source);
    }
    let digests = provenance::digests(&files)?;
    let mut text = String::from(HEADER);
    for (index, name) in names.iter().enumerate() {
        let kind = match index {
            0 => "object",
            1 => "archive",
            _ => "source",
        };
        let digest = digests.get(index).map_or("", String::as_str);
        text.push_str(&format!("{kind} {digest} {name}\n"));
    }
    let path = record(layout);
    write_file(&path, &text)?;
    println!(
        "folded object: {} records the {} files it was folded from in {}",
        object.display(),
        files.len(),
        path.display()
    );
    Ok(())
}

/// One file's name, for a record that names a work directory's own files.
fn name_of(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
}

/// The names a refusal lists before it counts the rest.
const NAMED: usize = 12;

/// Refuses a folded object whose recorded files carry other content now.
///
/// This is the test that answers a source restored with `cp -p`. The object
/// on disk was folded from an archive cargo built from files whose digests
/// this record carries, and a file that answers a different digest now is a
/// file the object does not follow from, whichever direction the change went
/// and whatever modification time it carries.
fn claimed(layout: &Layout, archive: &Path, object: &Path) -> Outcome<()> {
    let path = record(layout);
    let text = std::fs::read_to_string(&path).map_err(|source| {
        Refusal::new(format!(
            "{}: {source}. The fold writes this record beside the object it \
             wrote, naming every file the object follows from with that \
             file's SHA-256, so an object with none beside it carries no \
             statement of what it was folded from; run the `shim` command, or \
             the `build` command which runs it",
            path.display()
        ))
    })?;
    let mut files = Vec::new();
    let mut names = Vec::new();
    let mut recorded = Vec::new();
    let mut sources = BTreeSet::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 3 {
            return Err(Refusal::new(format!(
                "{}: this line carries {} fields and a line of this record \
                 carries three: {line}",
                path.display(),
                fields.len()
            )));
        }
        let file = match fields[0] {
            "object" => object.to_path_buf(),
            "archive" => archive.to_path_buf(),
            "source" => {
                let file = layout.repository.join(fields[2]);
                sources.insert(file.clone());
                file
            }
            other => {
                return Err(Refusal::new(format!(
                    "{}: `{other}` names no kind this record carries",
                    path.display()
                )));
            }
        };
        files.push(file);
        recorded.push(fields[1].to_owned());
        names.push(fields[2].to_owned());
    }
    if files.is_empty() {
        return Err(Refusal::new(format!(
            "{}: the record names no file at all",
            path.display()
        )));
    }
    for source in freestanding_sources(layout)? {
        if !sources.contains(&source) {
            return Err(Refusal::new(format!(
                "{}: the record leaves out {}, so it does not state what the \
                 whole of the freestanding half was, and this step cannot \
                 take it for the object's provenance; run the `shim` command",
                path.display(),
                source.display()
            )));
        }
    }
    let digests = provenance::digests(&files)?;
    let mut moved = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let now = digests.get(index).map_or("", String::as_str);
        let then = recorded.get(index).map_or("", String::as_str);
        if now != then {
            moved.push(format!("{name}: recorded {then}, now {now}"));
        }
    }
    if !moved.is_empty() {
        let mut message = format!(
            "{}: {} of the {} files this object was folded from carry other \
             content now, so the object does not follow from the tree on disk. \
             A modification time says nothing here: a source restored with \
             `cp -p` carries the time it had before it was changed, and cargo \
             answers such a tree from the archive it holds. Run the `shim` \
             command, or the `build` command which runs it, and the fold will \
             compile every unit of this target from the file on disk.\n",
            object.display(),
            moved.len(),
            files.len()
        );
        for (index, line) in moved.iter().enumerate() {
            if index == NAMED {
                message.push_str(&format!(
                    "  and {} further files\n",
                    moved.len() - NAMED
                ));
                break;
            }
            message.push_str(&format!("  {line}\n"));
        }
        return Err(Refusal::new(message));
    }
    println!(
        "folded object: {} answers the record of the {} files it was folded \
         from",
        object.display(),
        files.len()
    );
    Ok(())
}

/// Every driver name the freestanding sources export to the kernel half.
///
/// A name reaches the kernel half by being written `#[unsafe(no_mangle)] pub
/// extern "C" fn rngd_...`, so the attribute is what this reads and a `fn
/// rngd_` under no attribute is not an export. The attribute stands on the
/// line above the function, which is how this tree writes every one of them.
fn exports(layout: &Layout) -> Outcome<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for path in freestanding_sources(layout)? {
        let contents = std::fs::read_to_string(&path).map_err(|source| {
            Refusal::new(format!("{}: {source}", path.display()))
        })?;
        let mut exported = false;
        for line in contents.lines() {
            if line.trim_start().starts_with("#[") {
                exported = exported || line.contains("no_mangle");
                continue;
            }
            if let Some((_, rest)) = line.split_once("fn rngd_")
                && exported
            {
                let name = rest
                    .split(|letter: char| {
                        !letter.is_ascii_alphanumeric() && letter != '_'
                    })
                    .next()
                    .unwrap_or_default();
                if !name.is_empty() {
                    names.insert(format!("rngd_{name}"));
                }
            }
            exported = false;
        }
    }
    if names.is_empty() {
        return Err(Refusal::new(format!(
            "{}: the freestanding half exports no driver name, so this step \
             cannot say whether the folded object carries a name the tree \
             does not spell",
            layout.guest().join("src").display()
        )));
    }
    Ok(names)
}

/// Every driver name one object defines in its text.
fn globals(object: &Path) -> Outcome<BTreeSet<String>> {
    let listing = capture(
        Path::new("nm"),
        &[
            "--defined-only".to_owned(),
            "-g".to_owned(),
            object.display().to_string(),
        ],
        None,
        &[],
    )?;
    let mut names = BTreeSet::new();
    for line in listing.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 3 || fields[1] != "T" {
            continue;
        }
        if fields[2].starts_with("rngd_") {
            names.insert(fields[2].to_owned());
        }
    }
    Ok(names)
}

/// Refuses a file whose driver names are not the tree's.
///
/// The two sets are compared whole, in both directions. A name the file
/// defines that no freestanding source exports is a name that entered it from
/// content the tree no longer carries, which is what a module exporting
/// `rngd_page_size_probe` was. A name the sources export that the file does
/// not define is a file made before those sources, which modpost reports one
/// name at a time and only after every compile has run.
///
/// The folded object and the module both answer to this, and the module for a
/// reason the object does not carry: the module's `.modinfo` digest is a
/// string, and a module renamed or added to after it was stamped keeps that
/// digest. Its driver names are not a string in a section; they are what the
/// symbol table says the module defines.
pub fn corresponds(layout: &Layout, object: &Path) -> Outcome<()> {
    let wanted = exports(layout)?;
    let carried = globals(object)?;
    let strangers = wanted.difference(&carried).cloned().collect::<Vec<_>>();
    let added = carried.difference(&wanted).cloned().collect::<Vec<_>>();
    if !added.is_empty() {
        let mut message = format!(
            "{}: this file defines driver names no source of the \
             freestanding half spells. A name that no source carries entered \
             it from content the tree no longer holds, and these are the \
             names:\n",
            object.display()
        );
        for name in &added {
            message.push_str(&format!("  {name}\n"));
        }
        return Err(Refusal::new(message));
    }
    if !strangers.is_empty() {
        let mut message = format!(
            "{}: the freestanding half exports driver names this file does \
             not define, so it was made before those sources; run the \
             `build` command. These are the names:\n",
            object.display()
        );
        for name in &strangers {
            message.push_str(&format!("  {name}\n"));
        }
        return Err(Refusal::new(message));
    }
    println!(
        "{}: defines the {} driver names the freestanding sources export, \
         and no other",
        object.display(),
        wanted.len()
    );
    Ok(())
}

/// Refuses a folded object that carries core's own code generation unit.
///
/// The test is exact rather than a name pattern: the symbols the archive's
/// `core` member defines are read from the archive, and the folded object is
/// refused when it defines any of them. A symbol `core` owns that rustc
/// instantiated into the driver's own code generation unit, such as a `Zip`
/// iterator, is defined by the driver's member instead and is no stranger
/// here, which is why the member decides and the name does not.
fn freestanding(archive: &Path, object: &Path) -> Outcome<()> {
    let members = members(archive)?;
    let carried = defined(object)?;
    let reached = members
        .iter()
        .filter(|(_, symbols)| symbols.intersection(&carried).next().is_some())
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    println!(
        "folded object: {} of the archive's {} members reached the link",
        reached.len(),
        members.len()
    );
    for name in &reached {
        println!("  {name}");
    }
    let Some((member, strangers)) = members.iter().find(|(name, _)| {
        name.starts_with("core-") && name.ends_with(".rcgu.o")
    }) else {
        return Err(Refusal::new(format!(
            "{}: the archive carries no core member, so this fold cannot say \
             whether core reached the module",
            archive.display()
        )));
    };
    let crossed = strangers
        .intersection(&carried)
        .cloned()
        .collect::<BTreeSet<_>>();
    let strangers = strangers.clone();
    if crossed.is_empty() {
        println!(
            "folded object: none of the {} symbols {member} defines reached \
             the link",
            strangers.len()
        );
        return Ok(());
    }
    let mut message = format!(
        "{}: the freestanding half reached core's own code generation unit, \
         so `ld -r` took {member} whole and {} of its {} symbols joined the \
         module, `core::fmt::float` among them. objtool cannot follow that \
         formatting's jump table and answers `can't find switch jump table`, \
         which is the module not being written at all. The freestanding half \
         answers every unserved contract with a value and ends no path in a \
         panic, and these calls leave that:\n",
        object.display(),
        crossed.len(),
        strangers.len()
    );
    let mut asking = askers(object, &strangers)?;
    // The driver's own calls are named first, because they are the ones a
    // stream owns and can remove; a call inside wasm-direct-core follows one
    // of them.
    asking.sort_by_key(|(caller, _)| !driver(caller));
    if asking.is_empty() {
        message.push_str(
            "  no call is named, because the fold kept no relocation that \
             reaches one\n",
        );
    }
    for (index, (caller, callee)) in asking.iter().enumerate() {
        if index == EDGES {
            message.push_str(&format!(
                "  and {} further calls\n",
                asking.len() - EDGES
            ));
            break;
        }
        message.push_str(&format!("  {caller} -> {callee}\n"));
    }
    Err(Refusal::new(message))
}

/// The calls a refusal names before it counts the rest.
const EDGES: usize = 12;

/// Whether a symbol belongs to the driver's own crate.
fn driver(name: &str) -> bool {
    name.starts_with("rngd_") || name.contains("furiosa_npu_driver_rngd_guest")
}

/// Every archive member with the symbols that member defines.
///
/// `nm` reads an archive member by member, naming each with a line that ends
/// in a colon, so the member a symbol belongs to is the banner above it. The
/// member is what `ld -r` takes or leaves whole, which is why the answer is
/// kept member by member rather than as one set of names.
fn members(archive: &Path) -> Outcome<Vec<(String, BTreeSet<String>)>> {
    let listing = capture(
        Path::new("nm"),
        &["--defined-only".to_owned(), archive.display().to_string()],
        None,
        &[],
    )?;
    let mut members: Vec<(String, BTreeSet<String>)> = Vec::new();
    for line in listing.lines() {
        let trimmed = line.trim_end();
        if let Some(name) = trimmed.strip_suffix(':')
            && name.ends_with(".o")
        {
            members.push((name.to_owned(), BTreeSet::new()));
            continue;
        }
        let Some((_, symbols)) = members.last_mut() else {
            continue;
        };
        if let Some(symbol) = trimmed.split_whitespace().last() {
            symbols.insert(symbol.to_owned());
        }
    }
    Ok(members)
}

/// Every symbol an object defines, local ones among them.
fn defined(object: &Path) -> Outcome<BTreeSet<String>> {
    let listing = capture(
        Path::new("nm"),
        &["--defined-only".to_owned(), object.display().to_string()],
        None,
        &[],
    )?;
    let mut symbols = BTreeSet::new();
    for line in listing.lines() {
        if let Some(symbol) = line.split_whitespace().last() {
            symbols.insert(symbol.to_owned());
        }
    }
    Ok(symbols)
}

/// Every call from the driver's own sections into a stranger symbol.
///
/// The folded object keeps one section per function and one relocation per
/// call, so the caller is the section a relocation sits in. A section `core`
/// itself owns is named after a symbol `core` defines, which is how a call
/// between two of core's own functions is left out of this answer.
fn askers(
    object: &Path,
    strangers: &BTreeSet<String>,
) -> Outcome<Vec<(String, String)>> {
    let listing = capture(
        Path::new("objdump"),
        &["-r".to_owned(), object.display().to_string()],
        None,
        &[],
    )?;
    let mut section = String::new();
    let mut edges = BTreeSet::new();
    for line in listing.lines() {
        if let Some(rest) = line.strip_prefix("RELOCATION RECORDS FOR [")
            && let Some(name) = rest.strip_suffix("]:")
        {
            section = name.to_owned();
            continue;
        }
        if !section.starts_with(".text") || owns(&section, strangers) {
            continue;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 3 || !fields[1].starts_with("R_X86_64") {
            continue;
        }
        // A relocation names its symbol with the addend appended, as
        // `symbol+0x10` or `symbol-0x4`, and the symbol is the part before it.
        let mut symbol = fields[2];
        if let Some((name, _)) = symbol.split_once('+') {
            symbol = name;
        }
        if let Some((name, _)) = symbol.split_once("-0x") {
            symbol = name;
        }
        if strangers.contains(symbol) {
            let caller = section.strip_prefix(".text.").unwrap_or(&section);
            edges.insert((caller.to_owned(), symbol.to_owned()));
        }
    }
    Ok(edges.into_iter().collect())
}

/// Whether a section belongs to a member that defines stranger symbols.
///
/// A code generation unit names each of its sections after the symbol that
/// section holds, and puts a cold part under `unlikely.`, so a section core
/// itself owns is recognised by the symbol its name carries.
fn owns(section: &str, strangers: &BTreeSet<String>) -> bool {
    for kind in [".text.", ".rodata.", ".data.rel.ro.", ".data."] {
        let Some(name) = section.strip_prefix(kind) else {
            continue;
        };
        let name = name.strip_prefix("unlikely.").unwrap_or(name);
        if strangers.contains(name) {
            return true;
        }
    }
    false
}
