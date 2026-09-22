//! The work table one emitted `.poly` publishes.
//!
//! `crates/wasm-direct/src/gateway.rs` selects a route by walking every work
//! identity a PolyASM container publishes and deserializing each work's
//! manifest as `wasm_direct_http::HttpRoutePatternOwned`. The manifest is the
//! bytes the work table carries beside that work, so whether a container is
//! servable is a property of this table and is readable without loading the
//! container, reserving a guest memory or entering a record.
//!
//! This reads the table and writes one row per work: the numeric identity, the
//! five lifecycle function records, and the manifest bytes as text. A work
//! that publishes its own `namespace::name` label carries that label here; a
//! work that declares a manifest data object carries the declared bytes. The
//! two are told apart by reading, which is what this is for.

use std::{fs, path::PathBuf, process::ExitCode};

use clap::Parser;
use polyasm_format::{
    container::Spanned,
    decode_container, decode_sections,
    work::{self, Work},
    Section, SectionKind,
};

/// Read the work table of an emitted PolyASM container
#[derive(Parser)]
#[command(name = "work-table")]
struct Arguments {
    /// The container to read.
    #[arg(value_name = "IMAGE")]
    image: PathBuf,

    /// Where the table is written; standard output when absent.
    #[arg(long, short, value_name = "PATH")]
    output: Option<PathBuf>,
}

/// The manifest bytes as one line of text.
///
/// A manifest is a NUL-terminated byte string, and the terminator is part of
/// what the table carries, so it is named rather than dropped. A byte that is
/// not printable ASCII is written as its hexadecimal escape, because a row of
/// this file is read by splitting on tabs.
fn readable(manifest: &[u8]) -> String {
    let mut text = String::new();
    for byte in manifest {
        match byte {
            0 => text.push_str("\\0"),
            b'\t' => text.push_str("\\t"),
            b'\n' => text.push_str("\\n"),
            b'\\' => text.push_str("\\\\"),
            0x20..=0x7e => text.push(char::from(*byte)),
            other => text.push_str(&format!("\\x{other:02x}")),
        }
    }
    text
}

/// Whether a manifest is a JSON object rather than a `namespace::name` label.
///
/// The gateway reads a manifest with `serde` and keeps the first work whose
/// bytes deserialize as a route pattern. A label deserializes as nothing, so
/// the shape of the first byte is what separates a servable work from one that
/// publishes only its own name.
fn declared(manifest: &[u8]) -> bool {
    matches!(manifest.first(), Some(b'{'))
}

/// The work-lifecycle section of one container.
fn lifecycle(sections: &[Section]) -> Option<&Section> {
    sections
        .iter()
        .find(|section| section.standardized_kind() == SectionKind::WorkLifecycle)
}

/// One row per work, and the header above them.
fn rows(table: &work::Table) -> String {
    let mut text = String::new();
    text.push_str(
        "# id\talloc\tstart\tpoll\tdrop\tdealloc\tmanifest_len\tdeclared\tmanifest\n",
    );
    text.push_str(&format!(
        "# heap_alloc\t{}\theap_dealloc\t{}\tworks\t{}\n",
        table.heap_alloc,
        table.heap_dealloc,
        table.works.len(),
    ));
    for entry in &table.works {
        let Work {
            id,
            alloc,
            start,
            poll,
            drop,
            dealloc,
            manifest,
        } = entry;
        text.push_str(&format!(
            "{id:#010x}\t{alloc}\t{start}\t{poll}\t{drop}\t{dealloc}\t{}\t{}\t{}\n",
            manifest.len(),
            if declared(manifest) { "route" } else { "label" },
            readable(manifest),
        ));
    }
    text
}

fn main() -> ExitCode {
    let Arguments { image, output } = Arguments::parse();
    let bytes = match fs::read(&image) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("{}: {error}", image.display());
            return ExitCode::FAILURE;
        }
    };
    let view = match decode_container(&bytes) {
        Ok(view) => view,
        Err(error) => {
            eprintln!("{}: {error}", image.display());
            return ExitCode::FAILURE;
        }
    };
    let table_bytes = match view.spanned() {
        Spanned::Table { sections } => sections,
        Spanned::Domained { .. } => {
            eprintln!(
                "{}: the container carries domain records this reader does not span",
                image.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let sections = match decode_sections(table_bytes) {
        Ok(sections) => sections,
        Err(error) => {
            eprintln!("{}: {error}", image.display());
            return ExitCode::FAILURE;
        }
    };
    let Some(section) = lifecycle(&sections) else {
        eprintln!("{}: the container publishes no work table", image.display());
        return ExitCode::FAILURE;
    };
    let table = match work::decode(section) {
        Ok(table) => table,
        Err(error) => {
            eprintln!("{}: {error}", image.display());
            return ExitCode::FAILURE;
        }
    };
    let text = rows(&table);
    match output {
        Some(path) => match fs::write(&path, text.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}: {error}", path.display());
                ExitCode::FAILURE
            }
        },
        None => {
            print!("{text}");
            ExitCode::SUCCESS
        }
    }
}
