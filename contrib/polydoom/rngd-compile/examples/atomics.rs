//! Lists every record of a `.poly` container that carries an atomic step,
//! with the atomic opcodes it holds and the direct callers of that record.
//!
//! `cargo run --release --example atomics -p polydoom-rngd-compile -- IN.poly`

use std::{collections::BTreeMap, env, fs};

use polyasm_format::{
    SectionKind,
    executable::{self, Opcode},
};
use polydoom_rngd_compile::short_name;
use polytime_core::portable::container;

fn main() {
    let path = env::args().nth(1).expect("usage: atomics IN.poly");
    let bytes = fs::read(&path).expect("read container");
    let opened = container::decode(&bytes).expect("container");
    let section = opened
        .sections
        .iter()
        .find(|section| {
            section.standardized_kind() == SectionKind::PolytimeExecutable
        })
        .expect("executable section");
    let image = executable::decode(section).expect("executable image");
    let functions = image.functions();
    let mut totals: BTreeMap<String, usize> = BTreeMap::new();
    let mut carriers = 0_usize;
    for (record, function) in functions.iter().enumerate() {
        if !function.is_defined() {
            continue;
        }
        let mut found: BTreeMap<String, usize> = BTreeMap::new();
        for instruction in function.instructions() {
            let opcode: Opcode = instruction.opcode();
            let name = format!("{opcode:?}");
            if name.starts_with("Atomic") {
                *found.entry(name.clone()).or_default() += 1;
                *totals.entry(name).or_default() += 1;
            }
        }
        if found.is_empty() {
            continue;
        }
        carriers += 1;
        let listed: Vec<String> = found
            .iter()
            .map(|(name, count)| format!("{name}x{count}"))
            .collect();
        println!(
            "{record}\t{}\t{}\t{}",
            short_name(function.name()),
            listed.join(","),
            function.name()
        );
    }
    println!("# records with atomics: {carriers} of {}", functions.len());
    if let (Some(flag), Some(list)) = (env::args().nth(2), env::args().nth(3)) {
        if flag == "names" {
            for record in list.split(',') {
                let record: usize = record.parse().expect("record");
                println!("{record}\t{}", functions[record].name());
            }
            return;
        }
    }
    if let Some(wanted) = env::args().nth(2) {
        // Callers of the named records, walked upward until nothing new
        // appears.
        let mut frontier: Vec<usize> = wanted
            .split(',')
            .map(|it| it.parse().expect("record"))
            .collect();
        let mut seen: std::collections::BTreeSet<usize> =
            frontier.iter().copied().collect();
        let mut depth = 0;
        while !frontier.is_empty() && depth < 12 {
            let mut next = Vec::new();
            for &target in &frontier {
                for (record, function) in functions.iter().enumerate() {
                    let named =
                        function.relocations().iter().any(|relocation| {
                            relocation.target
                                == executable::RelocationTarget::Function
                                && relocation.target_index as usize == target
                        });
                    if named && seen.insert(record) {
                        println!(
                            "@{depth}\t{record} <- calls {target}\t{}",
                            function.name()
                        );
                        next.push(record);
                    }
                }
                for (record, data) in image.data().iter().enumerate() {
                    if data.relocations.iter().any(|relocation| relocation.target_index as usize == target
                        && matches!(relocation.target, executable::RelocationTarget::Function | executable::RelocationTarget::FunctionOffset)) {
                        println!("@{depth}\tdata {record} holds {target}");
                    }
                }
            }
            frontier = next;
            depth += 1;
        }
        return;
    }
    let carrying: Vec<usize> = functions
        .iter()
        .enumerate()
        .filter(|(_, function)| {
            function.is_defined()
                && function.instructions().any(|instruction| {
                    format!("{:?}", instruction.opcode()).starts_with("Atomic")
                })
        })
        .map(|(record, _)| record)
        .collect();
    for &target in &carrying {
        for (record, function) in functions.iter().enumerate() {
            let named = function
                .relocations()
                .iter()
                .filter(|relocation| {
                    relocation.target == executable::RelocationTarget::Function
                        && relocation.target_index as usize == target
                })
                .count();
            if named > 0 {
                println!(
                    "# caller of {}: {record}\t{}\tx{named}\t{}",
                    short_name(functions[target].name()),
                    short_name(function.name()),
                    function.name()
                );
            }
        }
        for (record, data) in image.data().iter().enumerate() {
            let named = data
                .relocations
                .iter()
                .filter(|relocation| {
                    relocation.target_index as usize == target
                        && matches!(
                            relocation.target,
                            executable::RelocationTarget::Function
                                | executable::RelocationTarget::FunctionOffset
                        )
                })
                .count();
            if named > 0 {
                println!(
                    "# data holding {}: data {record} x{named}",
                    short_name(functions[target].name())
                );
            }
        }
    }
    for (name, count) in totals {
        println!("# {name}\t{count}");
    }
}
