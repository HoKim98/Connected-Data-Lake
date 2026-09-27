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
    Section, SectionKind, decode_container, executable,
    work::{self, Work},
};
use polytime_core::portable::link::{Linkable, link};
use polytime_core::portable::decode;
use polytime_machine_npu::arch::furiosa::rngd::machine;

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

    /// Directory receiving the raw code bytes of each requested function.
    #[arg(long, value_name = "DIR")]
    request_code_dir: Option<PathBuf>,

    /// Directory receiving framed instructions of each requested function.
    #[arg(long, value_name = "DIR")]
    request_step_dir: Option<PathBuf>,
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
    sections.iter().find(|section| {
        section.standardized_kind() == SectionKind::WorkLifecycle
    })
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
    let Arguments {
        image,
        output,
        request_code_dir,
        request_step_dir,
    } = Arguments::parse();
    let bytes = match fs::read(&image) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("{}: {error}", image.display());
            return ExitCode::FAILURE;
        }
    };
    let module = match polyasm::decode(&bytes) {
        Ok(module) => module,
        Err(error) => {
            eprintln!("{}: {error}", image.display());
            return ExitCode::FAILURE;
        }
    };
    let header = match decode_container(&bytes) {
        Ok(view) => view.header(),
        Err(error) => {
            eprintln!("{}: {error}", image.display());
            return ExitCode::FAILURE;
        }
    };
    let linked = match link(Linkable {
        sections: &module.sections,
        header,
        heap_end: Some(u64::from(u32::MAX)),
    }) {
        Ok(linked) => linked,
        Err(error) => {
            eprintln!("{}: {error}", image.display());
            return ExitCode::FAILURE;
        }
    };
    let program = match decode::decode(&linked.functions) {
        Ok(program) => program,
        Err(error) => {
            eprintln!("{}: {error}", image.display());
            return ExitCode::FAILURE;
        }
    };
    let mut text = if let Some(section) = lifecycle(&module.sections) {
        let table = match work::decode(section) {
            Ok(table) => table,
            Err(error) => {
                eprintln!("{}: {error}", image.display());
                return ExitCode::FAILURE;
            }
        };
        rows(&table)
    } else {
        String::from("# no work lifecycle; machine record image\n")
    };
    text.push_str(&format!(
        "# memory_bytes\t{}\tpages_4096\t{}\n",
        module.memory_bytes,
        module.memory_bytes.div_ceil(4096)
    ));
    if let Some(section) = module.sections.iter().find(|section| {
        section.standardized_kind() == SectionKind::PolytimeExecutable
    }) {
        let executable = match executable::decode(section) {
            Ok(executable) => executable,
            Err(error) => {
                eprintln!("{}: {error}", image.display());
                return ExitCode::FAILURE;
            }
        };
        text.push_str("# kind\trecord\tname\tarchitecture\tproperty\tcode_bytes\tparams\treturns\n");
        for (record, function) in executable.functions().iter().enumerate() {
            let request = function.requested();
            if request.is_none() {
                continue;
            }
            if let Some(dir) = &request_code_dir {
                let path = dir.join(format!("requested-{record}.bin"));
                if let Err(error) = fs::create_dir_all(dir)
                    .and_then(|_| fs::write(&path, function.code()))
                {
                    eprintln!("{}: {error}", path.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(dir) = &request_step_dir {
                let path = dir.join(format!("requested-{record}.txt"));
                let mut steps = String::new();
                for (index, instruction) in
                    function.instructions().enumerate()
                {
                    steps.push_str(&format!("{index}\t{instruction:?}\n"));
                }
                if let Err(error) = fs::create_dir_all(dir)
                    .and_then(|_| fs::write(&path, steps))
                {
                    eprintln!("{}: {error}", path.display());
                    return ExitCode::FAILURE;
                }
            }
            text.push_str(&format!(
                "# request\t{record}\t{}\t{:?}\t{:?}\t{}\t{:?}\t{:?}\n",
                function.name(),
                request.architecture(),
                request.property(),
                function.code().len(),
                function.params(),
                function.returns(),
            ));
            text.push_str(&format!(
                "# rngd_static\t{record}\t{:?}\n",
                machine::proves(&program, record as u32)
            ));
            for relocation in function.relocations() {
                if relocation.target != executable::RelocationTarget::Data {
                    continue;
                }
                let data_record = relocation.target_index as usize;
                let Some(data) = executable.data().get(data_record) else {
                    eprintln!("{}: data record {}", image.display(), data_record);
                    return ExitCode::FAILURE;
                };
                let Some(placement) = linked.data_placements.get(data_record)
                else {
                    eprintln!("{}: linked data record {}", image.display(), data_record);
                    return ExitCode::FAILURE;
                };
                let start = placement.start.address as usize;
                let end = placement.end.address as usize;
                let Some(placed) = linked.data.get(start..end) else {
                    eprintln!("{}: placed data record {}", image.display(), data_record);
                    return ExitCode::FAILURE;
                };
                let head = placed.iter().take(16).map(|byte| format!("{byte:02x}")).collect::<String>();
                text.push_str(&format!(
                    "# data_ref\t{record}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                    relocation.offset,
                    relocation.target_index,
                    relocation.target_offset,
                    relocation.addend,
                    data.name,
                    start,
                    end,
                    !placement.writable,
                    head,
                    format!("{:?}", relocation.kind),
                ));
            }
        }
    }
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
