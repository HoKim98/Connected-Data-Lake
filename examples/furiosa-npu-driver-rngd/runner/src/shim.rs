//! Builds the freestanding driver archive and folds its exported symbols into
//! the object kbuild links.

use std::path::{Path, PathBuf};

use crate::{
    Layout, Outcome, capture,
    consts::shim::{ARCHIVE, PACKAGE, RUSTFLAGS, TARGET},
    make_directory, run, write_file,
};

/// The cargo target directory of the freestanding build, one per work
/// directory.
fn freestanding_target(layout: &Layout) -> PathBuf {
    let leaf = layout.work.display().to_string().replace('/', "-");
    layout
        .target
        .join("freestanding")
        .join(leaf.trim_matches('-'))
}

/// Builds the archive and folds it into the object kbuild links.
pub fn fold(layout: &Layout) -> Outcome<PathBuf> {
    make_directory(&layout.module())?;
    let archive = build_archive(layout)?;
    let symbols = exported(&archive)?;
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

    // modpost reads kbuild's command record of every linked object.
    let command = layout.module().join(".wdcshim.o.cmd");
    write_file(
        &command,
        &format!("savedcmd_wdcshim.o := ld {}\n", arguments.join(" ")),
    )?;
    ::wasm_direct_core::tracing::info!(
        object = %object.display(),
        symbols = symbols.len(),
        "the freestanding object stands",
    );
    Ok(object)
}

/// Builds the freestanding archive and answers its path.
fn build_archive(layout: &Layout) -> Outcome<PathBuf> {
    let target = freestanding_target(layout);
    let mut arguments = [
        "rustc",
        "--offline",
        "--release",
        "-p",
        PACKAGE,
        "--target",
        TARGET,
        "--crate-type",
        "staticlib",
        "-Zbuild-std=alloc,core",
        "--config",
        RUSTFLAGS,
        "--target-dir",
    ]
    .iter()
    .map(|argument| (*argument).to_owned())
    .collect::<Vec<_>>();
    arguments.push(target.display().to_string());
    arguments.push("-j".to_owned());
    arguments.push(layout.jobs.to_string());
    arguments.extend(
        [
            "--",
            "-C",
            "panic=abort",
            "-C",
            "relocation-model=static",
            "-Z",
            "plt=yes",
        ]
        .iter()
        .map(|argument| (*argument).to_owned()),
    );
    run(
        Path::new("cargo"),
        &arguments,
        Some(&layout.repository),
        &[],
    )?;
    Ok(target.join(TARGET).join("release").join(ARCHIVE))
}

/// Every driver symbol the archive defines.
fn exported(archive: &Path) -> Outcome<Vec<String>> {
    let listing = capture(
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
