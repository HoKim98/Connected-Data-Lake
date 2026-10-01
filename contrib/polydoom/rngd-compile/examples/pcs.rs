//! Prints the linked program counter of every record of a `.poly` container
//! and whether a relocation takes its address (an indirect-call target).
//!
//! `pcs IN.poly` prints `record<TAB>start<TAB>addressed<TAB>name` rows.

use std::{collections::BTreeSet, env, fs};

use polytime_core::portable::{
    container,
    link::{Linkable, link},
};

fn main() {
    let path = env::args().nth(1).expect("usage: pcs IN.poly");
    let bytes = fs::read(&path).expect("read container");
    let container::ExecutableContainer { header, sections } =
        container::decode(&bytes).expect("container");
    let linked = link(Linkable {
        sections: &sections,
        header,
        heap_end: None,
    })
    .expect("link");
    let addressed: BTreeSet<u32> = linked.addressed.iter().copied().collect();
    for function in &linked.functions {
        println!(
            "{}\t{}\t{}\t{}",
            function.record,
            function.start,
            u8::from(addressed.contains(&function.start)),
            function.name
        );
    }
    eprintln!(
        "# functions {} addressed {}",
        linked.functions.len(),
        addressed.len()
    );
}
