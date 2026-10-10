//! Prepares the kernel toolchain this module build needs.
//!
//! A Rust out-of-tree module on a stock Ubuntu host takes two inputs this
//! step supplies inside the work directory.
//!
//! The first is the kernel Rust tree. `/usr/src/linux-headers-<release>/rust`
//! is a symbolic link into a directory the package `linux-lib-rust-<release>`
//! unpacks elsewhere, so kbuild's `-L $(objtree)/rust/` takes a private mirror
//! of the headers directory whose `rust` entry points at the unpacked tree.
//!
//! The second is the compiler identity. Ubuntu's `rustc 1.91.1` built the
//! kernel objects, and `CONFIG_RUSTC_VERSION_TEXT` records its version
//! string. The unpacked Ubuntu compiler, loaded through its own shared
//! libraries, builds the module.
//!
//! Every package lands unpacked in the work directory.

use std::path::{Path, PathBuf};

use crate::{
    Fault, Layout, Outcome, consts::toolchain::PACKAGES, make_directory, run,
};

/// Prepares the mirror and the compiler, and answers the mirror.
pub fn prepare(layout: &Layout) -> Outcome<PathBuf> {
    let headers =
        PathBuf::from(format!("/usr/src/linux-headers-{}", layout.release));
    make_directory(&layout.toolchain())?;
    let library = rust_library(layout)?;
    compiler(layout)?;
    mirror(layout, &headers, &library)
}

/// The environment the kernel's own rustc runs in.
pub fn variables(layout: &Layout) -> Vec<(String, String)> {
    let path = layout
        .kernel_rustc_libraries()
        .iter()
        .map(|entry| entry.display().to_string())
        .collect::<Vec<_>>()
        .join(":");
    vec![("LD_LIBRARY_PATH".to_owned(), path)]
}

/// The kernel Rust tree `-L $(objtree)/rust/` reaches.
fn rust_library(layout: &Layout) -> Outcome<PathBuf> {
    let name = format!("linux-lib-rust-{}", layout.release);
    let candidates = [
        layout
            .toolchain()
            .join(format!("extract/usr/src/{name}/rust")),
        PathBuf::from(format!("/usr/src/{name}/rust")),
        PathBuf::from(format!(
            "/mnt/build/polytime-npu-work/kmod-probe/extract/usr/src/{name}/rust"
        )),
    ];
    for candidate in &candidates {
        if candidate.is_dir() {
            return Ok(candidate.clone());
        }
    }
    let extract = layout.toolchain().join("extract");
    unpack(layout, &name, &extract)?;
    Ok(extract.join(format!("usr/src/{name}/rust")))
}

/// The kernel's own rustc, unpacked beside its shared libraries.
fn compiler(layout: &Layout) -> Outcome<PathBuf> {
    let compiler = layout.kernel_rustc();
    if compiler.is_file() {
        return Ok(compiler);
    }
    let root = layout.toolchain().join("rustc191");
    for package in PACKAGES {
        unpack(layout, package, &root)?;
    }
    Ok(compiler)
}

/// Unpacks one package into a directory, downloading it when it is absent.
///
/// The work directory holds the first copy looked for and the probe
/// directory the second, so a host downloads each package once.
fn unpack(layout: &Layout, package: &str, into: &Path) -> Outcome<()> {
    let debs = layout.toolchain().join("debs");
    make_directory(&debs)?;
    make_directory(into)?;
    let mut archive = find_archive(&debs, package);
    if archive.is_none() {
        let probe =
            PathBuf::from("/mnt/build/polytime-npu-work/kmod-probe/debs");
        archive = find_archive(&probe, package);
    }
    let archive = match archive {
        Some(archive) => archive,
        None => {
            run(
                Path::new("apt-get"),
                &["download".to_owned(), package.to_owned()],
                Some(&debs),
                &[],
            )?;
            find_archive(&debs, package).ok_or_else(|| {
                Fault::new(format!(
                    "{}: the download of {package} left zero archives",
                    debs.display()
                ))
            })?
        }
    };
    run(
        Path::new("dpkg-deb"),
        &[
            "-x".to_owned(),
            archive.display().to_string(),
            into.display().to_string(),
        ],
        None,
        &[],
    )
    .map(|_| ())
}

/// One archive of a package in a directory, by its name prefix.
fn find_archive(directory: &Path, package: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(directory).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name()?.to_string_lossy().into_owned();
        if name.starts_with(&format!("{package}_")) && name.ends_with(".deb") {
            return Some(path);
        }
    }
    None
}

/// Builds the private objtree mirror and answers it.
///
/// Every entry of the headers directory links through, and `rust` links to
/// the unpacked tree. Every run rebuilds the mirror, so the mirror follows
/// the headers directory as it stands.
fn mirror(layout: &Layout, headers: &Path, library: &Path) -> Outcome<PathBuf> {
    let mirror = layout.mirror();
    if mirror.exists()
        && let Err(source) = std::fs::remove_dir_all(&mirror)
    {
        return Err(Fault::new(format!("{}: {source}", mirror.display())));
    }
    make_directory(&mirror)?;
    let entries = std::fs::read_dir(headers).map_err(|source| {
        Fault::new(format!("{}: {source}", headers.display()))
    })?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let target = if name == std::ffi::OsStr::new("rust") {
            library.to_path_buf()
        } else {
            entry.path()
        };
        let link = mirror.join(&name);
        std::os::unix::fs::symlink(&target, &link).map_err(|source| {
            Fault::new(format!("{}: {source}", link.display()))
        })?;
    }
    if !mirror.join("rust").is_dir() {
        let link = mirror.join("rust");
        std::os::unix::fs::symlink(library, &link).map_err(|source| {
            Fault::new(format!("{}: {source}", link.display()))
        })?;
    }
    ::wasm_direct_core::tracing::info!(
        mirror = %mirror.display(),
        "the objtree mirror stands",
    );
    Ok(mirror)
}
