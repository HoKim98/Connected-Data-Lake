//! Prints one row per driver function with the level it reached.
//!
//! Three levels stand apart and the report keeps them apart. A function that
//! compiles is not one that loads, and one that loads is not one that works.
//! A driver whose module links says only that its symbols exist; a guest that
//! accepted the module says only that the module loaded; a function works
//! only when the guest printed the marker that function owns.
//!
//! Every level is read from an artifact this runner produced. A missing
//! artifact is reported as a missing artifact, never as a level.

use std::path::Path;

use crate::{Layout, Outcome, provenance, vm};

/// The level one function reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// No artifact carries this function yet.
    Absent,
    /// The function is defined in the object the module links.
    Compiles,
    /// The module carrying the function loaded inside the guest.
    Loads,
    /// The function printed its own marker inside the guest.
    Works,
}

impl Level {
    /// The text one level prints as.
    pub fn text(self) -> &'static str {
        match self {
            Self::Absent => "not built",
            Self::Compiles => "compiles",
            Self::Loads => "loads in the guest",
            Self::Works => "works in the guest",
        }
    }
}

/// The marker a guest prints for a function that worked.
pub fn marker(function: &str) -> String {
    format!("FUNCTION {function} OK")
}

/// Prints the report.
pub fn print(layout: &Layout) -> Outcome<()> {
    let object = layout.archive_object();
    let module = layout.object();
    let log = std::fs::read_to_string(layout.guest_run().join("boot.log"))
        .unwrap_or_default();
    let loaded = recorded_run(layout, &module, &log);
    let functions = defined(&object)?;

    println!("{:<40} {:<20}", "function", "level");
    if functions.is_empty() {
        println!("{:<40} {:<20}", "(none)", Level::Absent.text());
        return Ok(());
    }
    for function in &functions {
        let level = if loaded
            && log
                .lines()
                .any(|line| line.trim_end().ends_with(&marker(function)))
        {
            Level::Works
        } else if loaded {
            Level::Loads
        } else {
            Level::Compiles
        };
        println!("{function:<40} {:<20}", level.text());
    }
    println!();
    println!("folded object: {}", object.display());
    println!("module: {}", module.display());
    if log.is_empty() {
        println!("guest: no run recorded");
    } else if loaded {
        println!("guest: the module loaded");
    } else {
        println!("guest: the module did not load");
    }
    Ok(())
}

/// Accepts a guest run only for the module bytes still on disk.
///
/// `vm` writes the receipt after it checks load, commands, unload and its
/// completion marker. A later build changes the module digest, so an older
/// console log cannot promote functions of the new object to `loads` or
/// `works`. The markers are checked again here with that run's exact token.
fn recorded_run(layout: &Layout, module: &Path, log: &str) -> bool {
    if !module.is_file() {
        return false;
    }
    let Ok(receipt) =
        std::fs::read_to_string(layout.guest_run().join(vm::RECEIPT))
    else {
        return false;
    };
    let mut fields = receipt.split_whitespace();
    let (Some(token), Some(expected), None) =
        (fields.next(), fields.next(), fields.next())
    else {
        return false;
    };
    if token.len() != 32
        || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
        || expected.len() != 64
        || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return false;
    }
    let Ok(hashes) = provenance::digests(&[module.to_path_buf()]) else {
        return false;
    };
    if hashes.first().is_none_or(|hash| hash != expected) {
        return false;
    }
    [vm::LOADED, vm::UNLOADED, vm::COMPLETE]
        .into_iter()
        .all(|marker| {
            log.lines()
                .any(|line| line.trim() == format!("{marker} {token}"))
        })
}

/// Every driver function the folded object defines.
fn defined(object: &Path) -> Outcome<Vec<String>> {
    if !object.is_file() {
        return Ok(Vec::new());
    }
    let listing = crate::capture(
        Path::new("nm"),
        &[
            "--defined-only".to_owned(),
            "-g".to_owned(),
            object.display().to_string(),
        ],
        None,
        &[],
    )?;
    let mut functions = Vec::new();
    for line in listing.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() == 3
            && fields[1] == "T"
            && fields[2].starts_with("rngd_")
        {
            functions.push(fields[2].to_owned());
        }
    }
    functions.sort();
    functions.dedup();
    Ok(functions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebuilding_a_module_invalidates_its_guest_run() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let work = std::env::temp_dir().join(format!(
            "rngd-driver-report-{}-{unique}",
            std::process::id()
        ));
        let guest = work.join("guest");
        std::fs::create_dir_all(&guest).expect("guest directory");
        let module = work.join("furiosa_rngd.ko");
        std::fs::write(&module, b"first build").expect("module");
        let digest = provenance::digests(&[module.clone()])
            .expect("module digest")
            .remove(0);
        let token = "0123456789abcdef0123456789abcdef";
        std::fs::write(guest.join(vm::RECEIPT), format!("{token} {digest}\n"))
            .expect("receipt");
        let log = format!(
            "{} {token}\n{} {token}\n{} {token}\n",
            vm::LOADED,
            vm::UNLOADED,
            vm::COMPLETE,
        );
        let layout = Layout {
            repository: work.clone(),
            work: work.clone(),
            target: work.join("target"),
            release: String::new(),
            module_source: None,
        };
        assert!(recorded_run(&layout, &module, &log));
        std::fs::write(&module, b"second build").expect("replacement module");
        assert!(!recorded_run(&layout, &module, &log));
        std::fs::remove_dir_all(&work).expect("cleanup");
    }
}
