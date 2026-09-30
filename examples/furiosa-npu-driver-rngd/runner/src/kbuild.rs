//! Writes the kbuild inputs and builds the module.
//!
//! The example carries no makefile of its own, because a makefile inside
//! `examples/` is refused by this repository's layout check. The makefile is
//! written here, into the work directory, beside the module sources kbuild
//! compiles and the relocatable object the freestanding half folded into.
//!
//! The module is one kbuild object built from three inputs: `main.o`, which
//! Ubuntu's `rustc 1.91.1` compiles from the Rust-for-Linux sources,
//! `wdcshim.o`, which carries wasm-direct-core, and `stamp.o`, which carries
//! the digest of everything the other two were built from. The Rust half is a
//! single crate whose root declares five modules, one per driver stream, and
//! rustc resolves each `mod` against the file beside it.
//!
//! The kernel half calls the freestanding half by name across the linker, and
//! modpost is the first step that notices a name the folded object does not
//! answer. It says only `"rngd_manage_health_source" [furiosa_rngd.ko]
//! undefined!`, after every compile has run and with nothing about which half
//! is behind. This step therefore reads the names the kernel half declares
//! and the names the folded object defines before kbuild is invoked at all,
//! and refuses the pair when one side is missing a name, naming it.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use crate::{
    Layout, Outcome, Refusal, capture, copy_file, make_directory, provenance,
    run, shim, toolchain, write_file,
};

/// The module name, matching the `driver` symbolic link a bound RNGD
/// function carries on a vendor host.
pub const MODULE: &str = "furiosa_rngd";

/// The Rust-for-Linux sources the module is built from, in copy order. The
/// first is the crate root and the rest are the modules it declares.
pub const SOURCES: [&str; 10] = [
    "main.rs",
    "admin.rs",
    "identity.rs",
    "node.rs",
    "pe.rs",
    "peer.rs",
    "p2pmem.rs",
    "transfer.rs",
    "manage.rs",
    "serve.rs",
];


/// Writes the kbuild inputs, builds the module and answers it.
pub fn build(layout: &Layout) -> Outcome<PathBuf> {
    let module = layout.module();
    make_directory(&module)?;
    let kmod = layout.kmod();
    for source in SOURCES {
        let from = kmod.join(source);
        if !from.is_file() {
            return Err(Refusal::new(format!("{}: absent", from.display())));
        }
        copy_file(&from, &module.join(source))?;
    }
    for entry in std::fs::read_dir(&kmod)
        .map_err(|error| Refusal::new(format!("{}: {error}", kmod.display())))? {
        let entry = entry.map_err(|error| Refusal::new(error.to_string()))?;
        if entry.path().extension().is_some_and(|extension| extension == "rs") {
            copy_file(&entry.path(), &module.join(entry.file_name()))?;
        }
    }
    copy_file(&kmod.join("bar_dmabuf.c"), &module.join("bar_dmabuf.c"))?;
    copy_file(&kmod.join("pdma_user.c"), &module.join("pdma_user.c"))?;
    let object = layout.archive_object();
    if !object.is_file() {
        return Err(Refusal::new(format!(
            "{}: the freestanding half is not folded yet",
            object.display()
        )));
    }
    // This step surveys the object before it hands it to kbuild rather than
    // after, and surveys it whoever wrote it. kbuild reads the object through
    // objtool and modpost, which answer `can't find switch jump table` and one
    // undefined name at a time, after every compile has run and with nothing
    // about which half is behind. An object folded from content the tree no
    // longer carries answers neither of those: it links, and the module it
    // makes exports a name no source spells. A caller that folded the object
    // a moment ago pays one `nm` and a run of digests for this; a caller that
    // did not is the reason it is here.
    shim::survey(layout)?;
    answered(&kmod, &object)?;
    let digest = provenance::digest(layout)?;
    write_file(&module.join(STAMP), &provenance::stamp(&digest))?;
    write_file(&module.join("Makefile"), &makefile(layout))?;

    let compiler = layout.kernel_rustc();
    let arguments = [
        "-C".to_owned(),
        layout.mirror().display().to_string(),
        format!("M={}", module.display()),
        format!("RUSTC={}", compiler.display()),
        "modules".to_owned(),
    ];
    run(
        Path::new("make"),
        &arguments,
        None,
        &toolchain::variables(layout),
    )?;
    let built = layout.object();
    if !built.is_file() {
        return Err(Refusal::new(format!(
            "{}: kbuild wrote no module",
            built.display()
        )));
    }
    run(
        Path::new("modinfo"),
        &[built.display().to_string()],
        None,
        &[],
    )?;
    Ok(built)
}

/// The assembly the digest of the module's inputs is carried in.
pub const STAMP: &str = "stamp.S";

/// Verifies the folded object a work directory already carries against the
/// names the kernel half declares.
pub fn declared(layout: &Layout) -> Outcome<()> {
    let object = layout.archive_object();
    if !object.is_file() {
        return Err(Refusal::new(format!(
            "{}: the freestanding half is not folded yet",
            object.display()
        )));
    }
    answered(&layout.kmod(), &object)
}

/// Refuses a folded object that does not answer every name the kernel half
/// declares.
///
/// The kernel half reaches the freestanding half through `unsafe extern "C"`
/// blocks, so every name it expects is written `fn rngd_...` in its own
/// sources. A folded object older than those sources answers all but the
/// newest of them, which is the whole of what modpost reports and none of
/// what a reader needs.
fn answered(kmod: &Path, object: &Path) -> Outcome<()> {
    let mut wanted = BTreeSet::new();
    for source in SOURCES {
        let path = kmod.join(source);
        let contents = std::fs::read_to_string(&path).map_err(|source| {
            Refusal::new(format!("{}: {source}", path.display()))
        })?;
        for line in contents.lines() {
            let Some((_, rest)) = line.split_once("fn rngd_") else {
                continue;
            };
            let name = rest
                .split(|letter: char| {
                    !letter.is_ascii_alphanumeric() && letter != '_'
                })
                .next()
                .unwrap_or_default();
            if !name.is_empty() {
                wanted.insert(format!("rngd_{name}"));
            }
        }
    }
    if wanted.is_empty() {
        return Err(Refusal::new(format!(
            "{}: the kernel half declares no driver name, so this step cannot \
             say whether the folded object answers them",
            kmod.display()
        )));
    }
    let listing = capture(
        Path::new("nm"),
        &["--defined-only".to_owned(), object.display().to_string()],
        None,
        &[],
    )?;
    let mut defined = BTreeSet::new();
    for line in listing.lines() {
        if let Some(symbol) = line.split_whitespace().last() {
            defined.insert(symbol.to_owned());
        }
    }
    let missing = wanted.difference(&defined).cloned().collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(Refusal::new(format!(
            "{}: the folded object answers {} of the {} names the kernel half \
             declares, and these are the rest. A folded object built before \
             the sources that declare them is the usual cause; run the `shim` \
             command, or the `build` command which runs it.\n  {}",
            object.display(),
            wanted.len() - missing.len(),
            wanted.len(),
            missing.join("\n  ")
        )));
    }
    println!(
        "folded object: {} answers each of the {} names the kernel half \
         declares",
        object.display(),
        wanted.len()
    );
    Ok(())
}

/// The makefile kbuild is invoked with.
fn makefile(layout: &Layout) -> String {
    let objects = format!(
        "{} {}",
        SOURCES[0].replace(".rs", ".o"),
        STAMP.replace(".S", ".o")
    );
    format!(
        "# Written by the furiosa-npu-driver-rngd runner. The example carries\n\
         # no makefile of its own.\n\
         obj-m += {MODULE}.o\n\
         {MODULE}-y := {objects} bar_dmabuf.o pdma_user.o wdcshim.o\n\
         \n\
         KDIR ?= {}\n\
         PWD  := $(CURDIR)\n\
         \n\
         all:\n\
         \t$(MAKE) -C $(KDIR) M=$(PWD) modules\n\
         \n\
         clean:\n\
         \t$(MAKE) -C $(KDIR) M=$(PWD) clean\n",
        layout.mirror().display()
    )
}
