//! Builds the freestanding driver archive and folds its exported symbols into
//! the object linked by kbuild.

use std::path::{Path, PathBuf};

use crate::{
    Layout, Outcome, Refusal, capture, make_directory, run, write_file,
};

const PACKAGE: &str = "wasm-direct-example-furiosa-npu-driver-rngd-guest";
const TARGET: &str = "x86_64-unknown-none";
const ARCHIVE: &str = "libfuriosa_npu_driver_rngd_guest.a";

fn freestanding_target(layout: &Layout) -> PathBuf {
    let leaf = layout.work.display().to_string().replace('/', "-");
    layout
        .target
        .join("freestanding")
        .join(leaf.trim_matches('-'))
}

fn archive_path(layout: &Layout) -> PathBuf {
    freestanding_target(layout)
        .join(TARGET)
        .join("release")
        .join(ARCHIVE)
}

pub fn fold(layout: &Layout) -> Outcome<PathBuf> {
    make_directory(&layout.module())?;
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

    // modpost consumes kbuild's command metadata for every linked object.
    let command = layout.module().join(".wdcshim.o.cmd");
    write_file(
        &command,
        &format!("savedcmd_wdcshim.o := ld {}\n", arguments.join(" ")),
    )?;
    println!("folded object: {}", object.display());
    Ok(object)
}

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
