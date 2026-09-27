//! Prepares the kernel toolchain this module build needs.
//!
//! Two defects stand between a stock Ubuntu host and a Rust out-of-tree
//! module, and this step works around both without changing the system.
//!
//! The first is a packaging defect. `/usr/src/linux-headers-<release>/rust`
//! is a symbolic link to a directory no package delivers, and the package
//! that does exist unpacks somewhere else, so kbuild's `-L $(objtree)/rust/`
//! reaches nothing and every Rust module build answers `can't find crate for
//! core`. The answer is a private mirror of the headers directory whose one
//! `rust` entry points at the unpacked tree.
//!
//! The second is a compiler identity. The kernel objects were built by
//! Ubuntu's `rustc 1.91.1`, whose version string `CONFIG_RUSTC_VERSION_TEXT`
//! records; another 1.91.1 answers `found crate compiler_builtins compiled by
//! an incompatible version of rustc` and `unknown feature slice_ptr_len`. The
//! answer is the unpacked Ubuntu compiler, loaded through its own shared
//! libraries.
//!
//! Nothing here installs a package or writes outside the work directory.

use std::path::{Path, PathBuf};

use crate::{Layout, Outcome, Refusal, make_directory, run};

/// The packages that carry the kernel Rust tree and the kernel's compiler.
const PACKAGES: [&str; 3] =
    ["rustc-1.91", "libstd-rust-1.91", "libstd-rust-1.91-dev"];

/// Prepares the mirror and the compiler, and answers the mirror.
pub fn prepare(layout: &Layout) -> Outcome<PathBuf> {
    let headers =
        PathBuf::from(format!("/usr/src/linux-headers-{}", layout.release));
    if !headers.is_dir() {
        return Err(Refusal::new(format!(
            "{}: no kernel headers for {}",
            headers.display(),
            layout.release
        )));
    }
    make_directory(&layout.toolchain())?;
    let library = rust_library(layout)?;
    let compiler = compiler(layout)?;
    let mirror = mirror(layout, &headers, &library)?;
    let version = run(
        &compiler,
        &["--version".to_owned()],
        None,
        &variables(layout),
    )?;
    let expected = expected_version(&layout.release);
    match expected {
        Some(expected) if !version.contains(&expected) => {
            return Err(Refusal::new(format!(
                "{} answers {} and the kernel was built by {expected}",
                compiler.display(),
                version.trim()
            )));
        }
        _ => {}
    }
    Ok(mirror)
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

/// The compiler version `/boot/config-<release>` records.
fn expected_version(release: &str) -> Option<String> {
    let text =
        std::fs::read_to_string(format!("/boot/config-{release}")).ok()?;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("CONFIG_RUSTC_VERSION_TEXT=") {
            return Some(value.trim_matches('"').to_owned());
        }
    }
    None
}

/// The kernel Rust tree `-L $(objtree)/rust/` must reach.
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
    let unpacked = extract.join(format!("usr/src/{name}/rust"));
    if unpacked.is_dir() {
        Ok(unpacked)
    } else {
        Err(Refusal::new(format!(
            "{}: the kernel Rust tree is absent after unpacking {name}",
            unpacked.display()
        )))
    }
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
    if compiler.is_file() {
        Ok(compiler)
    } else {
        Err(Refusal::new(format!(
            "{}: the kernel compiler is absent after unpacking",
            compiler.display()
        )))
    }
}

/// Unpacks one package into a directory, downloading it when it is absent.
///
/// The package is looked for in the work directory first and in the probe
/// directory next, so a host that already downloaded it repeats no download.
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
            match find_archive(&debs, package) {
                Some(archive) => archive,
                None => {
                    return Err(Refusal::new(format!(
                        "{}: no archive for {package} after download",
                        debs.display()
                    )));
                }
            }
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
/// Every entry of the headers directory is linked through, except `rust`,
/// which is linked to the unpacked tree. The mirror is rebuilt on every run,
/// so a changed headers directory never leaves a stale entry behind.
fn mirror(layout: &Layout, headers: &Path, library: &Path) -> Outcome<PathBuf> {
    let mirror = layout.mirror();
    if mirror.exists()
        && let Err(source) = std::fs::remove_dir_all(&mirror)
    {
        return Err(Refusal::new(format!("{}: {source}", mirror.display())));
    }
    make_directory(&mirror)?;
    let entries = std::fs::read_dir(headers).map_err(|source| {
        Refusal::new(format!("{}: {source}", headers.display()))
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
            Refusal::new(format!("{}: {source}", link.display()))
        })?;
    }
    if !mirror.join("rust").is_dir() {
        let link = mirror.join("rust");
        std::os::unix::fs::symlink(library, &link).map_err(|source| {
            Refusal::new(format!("{}: {source}", link.display()))
        })?;
    }
    println!("objtree mirror: {}", mirror.display());
    Ok(mirror)
}
