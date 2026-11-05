//! The one object an image becomes where its frontend translated every
//! record into a machine's code.
//!
//! A frontend that carries a program all the way to target code writes each
//! part of that code as one target section of the container (one section
//! kind per instruction set). The ahead-of-time form is what follows: every
//! record is translated before any is entered, so every part of the machine's
//! instruction set is linked into one shared object here, at once, and the
//! object is kept under the stamp of its parts, so a second compilation of
//! the same parts reads it back in place of linking again.

use ::alloc::{format, string::String, vec::Vec};
use ::core::time::Duration;
use ::std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::SystemTime,
};

use ::polyasm_format::{SectionKind, ir::Program};
use ::polytime_core::{
    capability::Arch,
    machine::Machines,
    portable::container::{ExecutableContainer, decode},
};
use ::wasm_direct_core::error::bail;

use crate::{
    Result,
    consts::{
        LINKED, LINKER_ARGUMENTS, ROOT_FILESYSTEM_DIRECTORY, RUNTIME_LIBRARIES,
    },
    lay::Laid,
};

/// What one ahead-of-time compilation answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Compiled {
    /// The object: its index names every record a machine takes whole, its
    /// call graph names every call site, and the bytes those records become
    /// follow.
    pub object: Vec<u8>,
    /// Every record directed step by step, and every cause a record is left
    /// out for.
    pub laid: Laid,
}

/// Answers the section kind an instruction set's code stands under.
const fn kind(arch: Arch) -> Option<SectionKind> {
    match arch {
        Arch::X86_64 => Some(SectionKind::NativeX86_64),
        Arch::Aarch64 => Some(SectionKind::NativeAarch64),
        Arch::Riscv64 => Some(SectionKind::NativeRiscv64),
        _ => None,
    }
}

/// One program, its machines and the settings that link them.
pub(crate) struct Linking<'a, P: ?Sized, M: ?Sized> {
    /// The program, whose container carries the target sections.
    pub(crate) program: &'a P,
    /// The machines the program is compiled for.
    pub(crate) machines: &'a M,
    /// The compiler driver the object is linked with.
    pub(crate) linker: &'a str,
    /// The directory the object is kept in.
    pub(crate) directory: &'a Path,
    /// How long an entry of the directory stands unread before a link
    /// removes it.
    pub(crate) kept_for: Duration,
}

/// Links the target code of the first machine whose instruction set the
/// program carries code for, and answers nothing where it carries none.
pub(crate) fn linked<P, M>(
    linking: Linking<'_, P, M>,
) -> Result<Option<Compiled>>
where
    P: Program + ?Sized,
    M: Machines<P> + ?Sized,
{
    let Linking {
        program,
        machines,
        linker,
        directory,
        kept_for,
    } = linking;
    let Some(encoded) = program.encoded() else {
        return Ok(None);
    };
    let ExecutableContainer { sections, .. } = match decode(encoded) {
        Err(error) => {
            bail!(InvalidData, "the program holds no container: {error}")
        }
        Ok(container) => container,
    };
    for index in 0..M::COUNT {
        let Some(kind) = machines
            .capabilities(index)
            .and_then(|capabilities| self::kind(capabilities.arch))
        else {
            continue;
        };
        let parts: Vec<&[u8]> = sections
            .iter()
            .filter(|section| section.standardized_kind() == kind)
            .map(|section| section.contents())
            .collect();
        if parts.is_empty() {
            continue;
        }
        let object = self::object(&Storing {
            parts: &parts,
            linker,
            directory,
            kept_for,
        })?;
        let mut laid = Laid::default();
        for record in 0..program.records() {
            if program.record(record).is_some() {
                laid.kept.push((record, program.length(record)));
            }
        }
        ::wasm_direct_core::tracing::info!(
            parts = parts.len(),
            records = laid.kept.len(),
            bytes = object.len(),
            "every record is linked into one object"
        );
        return Ok(Some(Compiled { object, laid }));
    }
    Ok(None)
}

/// The parts of one object and the place it is kept in.
struct Storing<'a> {
    /// Every part the object links, one target section each.
    parts: &'a [&'a [u8]],
    /// The compiler driver the object is linked with.
    linker: &'a str,
    /// The directory the object is kept in.
    directory: &'a Path,
    /// How long an entry of the directory stands unread before a link
    /// removes it.
    kept_for: Duration,
}

/// Answers the shared object the parts link into through the linker, kept in
/// the directory under their stamp.
fn object(storing: &Storing<'_>) -> Result<Vec<u8>> {
    let &Storing {
        parts,
        linker,
        directory,
        kept_for,
    } = storing;
    let kept = directory.join(self::stamp(parts, linker));
    let module = kept.join(LINKED);
    if let Ok(bytes) = fs::read(&module) {
        self::touch(&kept);
        return Ok(bytes);
    }
    let scratch = directory.join(format!(
        "{}.{}",
        self::stamp(parts, linker),
        ::std::process::id()
    ));
    fs::create_dir_all(&scratch)?;
    let mut paths: Vec<PathBuf> = Vec::with_capacity(parts.len());
    for (number, part) in parts.iter().enumerate() {
        let path = scratch.join(format!("{number}.o"));
        fs::write(&path, part)?;
        paths.push(path);
    }
    let output = scratch.join(LINKED);
    let status = Command::new(linker)
        .args(LINKER_ARGUMENTS)
        .arg("-o")
        .arg(&output)
        .args(&paths)
        .args(RUNTIME_LIBRARIES)
        .status()?;
    if !status.success() {
        let _ = fs::remove_dir_all(&scratch);
        bail!(
            InvalidData,
            "{linker} stopped at {} objects: {status}",
            parts.len()
        )
    }
    let bytes = fs::read(&output)?;
    self::keep(&scratch, &paths, &kept);
    self::sweep(directory, kept_for);
    self::sweep(Path::new(ROOT_FILESYSTEM_DIRECTORY), kept_for);
    Ok(bytes)
}

/// Marks a kept object as read now, so the sweep keeps an object a
/// compilation still opens.
fn touch(kept: &Path) {
    if let Ok(entry) = fs::File::open(kept) {
        let _ = entry.set_modified(SystemTime::now());
    }
}

/// Removes every entry of `directory` left unread for longer than
/// `kept_for`: the object of parts no compilation names again, and the
/// scratch of a link that stopped midway.
fn sweep(directory: &Path, kept_for: Duration) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let unread = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok());
        if unread.is_some_and(|unread| unread > kept_for) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Moves a freshly linked object to the place its stamp names; a concurrent
/// compilation that kept the same parts first leaves its own object there.
fn keep(scratch: &Path, parts: &[PathBuf], kept: &Path) {
    for part in parts {
        let _ = fs::remove_file(part);
    }
    if fs::rename(scratch, kept).is_err() {
        let _ = fs::remove_dir_all(scratch);
    }
}

/// Folds every part, the linker and its arguments into the name the linked
/// object is kept under: two different folds and the length.
fn stamp(parts: &[&[u8]], linker: &str) -> String {
    let mut first = 0xcbf2_9ce4_8422_2325_u64;
    let mut second = 0x9e37_79b9_7f4a_7c15_u64;
    let mut length = 0_usize;
    let mut feed = |bytes: &[u8]| {
        length = length.wrapping_add(bytes.len());
        for byte in bytes {
            first ^= u64::from(*byte);
            first = first.wrapping_mul(0x0000_0100_0000_01b3);
            second =
                (second ^ u64::from(*byte)).wrapping_mul(0xff51_afd7_ed55_8ccd);
            second ^= second >> 29;
        }
        first ^= 0xff;
    };
    for part in parts {
        feed(part);
    }
    feed(linker.as_bytes());
    for argument in LINKER_ARGUMENTS.iter().chain(RUNTIME_LIBRARIES) {
        feed(argument.as_bytes());
    }
    format!("{first:016x}{second:016x}-{length:x}")
}
