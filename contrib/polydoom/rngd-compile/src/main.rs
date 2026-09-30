//! `polydoom-rngd-compile <in.poly> --out <dir> [--linear-mib 256] [--text-budget N]
//! [--data-functions union|vtables|reached|all] [--no-compact] [--entry NAME|@CREATOR|+TARGET]...`
//!
//! `--entry NAME` lowers one entry; `@CREATOR` adds the address-taken
//! functions a CPU-side creator reaches (e.g. `@polydoom_boot` when boot runs
//! on the CPU); `+TARGET` adds one indirect-call target to every root.
//!
//! Writes `<dir>/manifest.json`, `<dir>/<name>.text` per entry and
//! `<dir>/data.bin`, then prints a size table.

use std::{fmt::Write as _, path::PathBuf};

use polydoom_rngd_compile::{CompileOptions, DataFunctions, Tuning, compile_with};

fn usage() -> ! {
    eprintln!("usage: polydoom-rngd-compile <in.poly> --out <dir> [--linear-mib 256] [--text-budget BYTES] [--data-functions union|vtables|reached|all] [--no-compact] [--entry NAME|@CREATOR|+TARGET]...");
    std::process::exit(2);
}

fn number(text: &str) -> u64 {
    let parsed = match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    };
    parsed.unwrap_or_else(|_| usage())
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut input = None;
    let mut out = None;
    let mut options = CompileOptions::default();
    let mut data_functions = DataFunctions::Union;
    let mut compact = true;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => out = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "--linear-mib" => options.linear_memory_bytes = number(&args.next().unwrap_or_else(|| usage())) << 20,
            "--text-budget" => options.text_budget = number(&args.next().unwrap_or_else(|| usage())) as usize,
            "--data-functions" => data_functions = match args.next().as_deref() {
                Some("union") => DataFunctions::Union,
                Some("reached") => DataFunctions::Reached,
                Some("vtables") => DataFunctions::Vtables,
                Some("all") => DataFunctions::All,
                _ => usage(),
            },
            "--no-compact" => compact = false,
            "--entry" => options.entries.push(args.next().unwrap_or_else(|| usage())),
            "-h" | "--help" => usage(),
            _ if input.is_none() => input = Some(PathBuf::from(arg)),
            _ => usage(),
        }
    }
    let (Some(input), Some(out)) = (input, out) else { usage() };
    let bytes = std::fs::read(&input).unwrap_or_else(|error| {
        eprintln!("read {}: {error}", input.display());
        std::process::exit(1)
    });
    let started = std::time::Instant::now();
    let program = match compile_with(&bytes, &options, &Tuning { data_functions, compact }) {
        Ok(program) => program,
        Err(error) => {
            eprintln!("polydoom-rngd-compile: {error}");
            std::process::exit(1)
        }
    };
    let elapsed = started.elapsed();
    std::fs::create_dir_all(&out).expect("create output directory");
    std::fs::write(out.join("data.bin"), &program.data).expect("write data.bin");
    let mut json = String::new();
    let _ = writeln!(json, "{{");
    let _ = writeln!(json, "  \"input\": {},", quote(&input.display().to_string()));
    let _ = writeln!(json, "  \"guest_stack\": \"linear_memory\",");
    let _ = writeln!(json, "  \"compact\": {compact},");
    let _ = writeln!(json, "  \"data_functions\": \"{}\",", match data_functions {
        DataFunctions::Union => "union",
        DataFunctions::Reached => "reached",
        DataFunctions::Vtables => "vtables",
        DataFunctions::All => "all",
    });
    let _ = writeln!(json, "  \"linear_memory_bytes\": {},", program.linear_memory_bytes);
    let _ = writeln!(json, "  \"guest_stack_top\": {},", program.guest_stack_top);
    let _ = writeln!(json, "  \"heap_base\": {},", program.heap_base);
    let _ = writeln!(json, "  \"heap_end\": {},", program.heap_end);
    let _ = writeln!(json, "  \"host_area\": [{}, {}],", program.host_area.0, program.host_area.1);
    let _ = writeln!(json, "  \"text_budget\": {},", program.text_budget);
    let _ = writeln!(json, "  \"data_file\": \"data.bin\",");
    let _ = writeln!(json, "  \"data_bytes\": {},", program.data.len());
    let _ = writeln!(json, "  \"entry_abi\": \"X0 = PolyASM register file (R0 = mailbox pointer in, R0 = i32 result out), X1 = linear memory base, AAPCS64 native stack; X0 returns 0 returned / 1 trapped\",");
    let _ = writeln!(json, "  \"host_stub\": \"trap stub stores refusal 0xD0 in R0 and the stubbed record in R1, returns status 1\",");
    let _ = writeln!(json, "  \"symbols\": [");
    for (index, (name, record, address)) in program.symbols.iter().enumerate() {
        let comma = if index + 1 == program.symbols.len() { "" } else { "," };
        let _ = writeln!(json, "    {{\"name\": {}, \"record\": {record}, \"address\": {address}}}{comma}", quote(name));
    }
    let _ = writeln!(json, "  ],");
    let _ = writeln!(json, "  \"entries\": [");
    for (index, (function, item)) in program.functions.iter().zip(&program.report).enumerate() {
        let file = format!("{}.text", function.name);
        std::fs::write(out.join(&file), &function.image.text).expect("write text");
        let comma = if index + 1 == program.functions.len() { "" } else { "," };
        let stubs = item.host_stubs.iter().map(|(record, symbol, ops)| {
            format!("{{\"record\": {record}, \"symbol\": {}, \"ops\": [{}]}}", quote(symbol),
                ops.iter().map(|op| quote(op)).collect::<Vec<_>>().join(", "))
        }).collect::<Vec<_>>().join(", ");
        let native_stack = function.image.native_stack_bytes.map(|bytes| bytes.to_string()).unwrap_or_else(|| "null".into());
        let _ = writeln!(json, "    {{\"name\": {}, \"symbol\": {}, \"record\": {}, \"root_record\": {}, \"marked\": {}, \"text_file\": {}, \"entry_offset\": {}, \"text_bytes\": {}, \"fits_text_budget\": {}, \"data_bytes\": {}, \"register_file_bytes\": {}, \"native_stack_bytes\": {native_stack}, \"guest_stack_top\": {}, \"guest_frame_reserve\": {}, \"linear_memory_bytes\": {}, \"indirect_index_offset\": {}, \"indirect_entries\": {}, \"lowered_records\": {}, \"lowered_polyasm_bytes\": {}, \"data_referenced_functions\": {}, \"call_indirect_sites\": {}, \"trap_sites\": {}, \"br_table_sites\": {}, \"memory_copy_sites\": {}, \"lowering_rounds\": {}, \"lowered_text_bytes\": {}, \"compacted_bytes\": {}, \"host_stubs\": [{stubs}]}}{comma}",
            quote(&function.name), quote(&item.symbol), function.record, item.root_record, item.marked, quote(&file),
            function.image.entry_offset, function.image.text.len(), item.fits_text_budget, function.image.data.len(),
            function.image.register_file_bytes, function.image.guest_stack_top, item.guest_frame_reserve,
            function.image.linear_memory_bytes, function.image.indirect_index_offset, function.image.indirect_entries.len(),
            item.lowered_records, item.lowered_code_bytes, item.data_referenced_functions, item.call_indirect_sites,
            item.trap_sites, item.br_table_sites, item.memory_copy_sites, item.lowering_rounds,
            item.lowered_text_bytes, item.compacted_bytes);
    }
    let _ = writeln!(json, "  ]");
    let _ = writeln!(json, "}}");
    std::fs::write(out.join("manifest.json"), json).expect("write manifest");

    println!("input {} ({} bytes) compiled in {:.2}s", input.display(), bytes.len(), elapsed.as_secs_f64());
    println!("linear {:#x} heap [{:#x}, {:#x}) frames up to {:#x} host_area [{:#x}, {:#x}) data {} B",
        program.linear_memory_bytes, program.heap_base, program.heap_end, program.guest_stack_top,
        program.host_area.0, program.host_area.1, program.data.len());
    println!("{:<18} {:>6} {:>8} {:>9} {:>9} {:>6} {:>8} {:>9} {:>8} {:>8} {:>6} {:>6} {:>6} {:>5}",
        "entry", "record", "records", "lowered", "text", "fits", "regfile", "native_sp", "frames", "indirect", "calli", "traps", "stubs", "data_fn");
    for (function, item) in program.functions.iter().zip(&program.report) {
        println!("{:<18} {:>6} {:>8} {:>9} {:>9} {:>6} {:>8} {:>9} {:>8} {:>8} {:>6} {:>6} {:>6} {:>5}",
            function.name, function.record, item.lowered_records, item.lowered_text_bytes, function.image.text.len(), item.fits_text_budget,
            function.image.register_file_bytes,
            function.image.native_stack_bytes.map(|bytes| bytes.to_string()).unwrap_or_else(|| "dynamic".into()),
            item.guest_frame_reserve, function.image.indirect_entries.len(), item.call_indirect_sites, item.trap_sites,
            item.host_stubs.len(), item.data_referenced_functions);
        for (record, symbol, ops) in &item.host_stubs {
            println!("  host_stub record={record} {} ops={}", polydoom_rngd_compile::short_name(symbol), ops.join(","));
        }
    }
    println!("wrote {}", out.display());
}
