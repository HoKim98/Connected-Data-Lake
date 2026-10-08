//! Read-only inspection of the exact optimized PolyASM artifact.
//! Built against the frozen repository libraries; this runs no guest or timer.
use polyasm_format::ir::{Program, Site};
use polytime_core::ir::{Image, LinkedBytes};

fn main() {
    let args: Vec<_> =
        wasm_direct_example_base::arguments().into_iter().collect();
    assert_eq!(
        args.len(),
        3,
        "inspect INPUT.poly NAME_SUBSTRING[,SUBSTRING]"
    );
    let bytes = std::fs::read(&args[1]).expect("read artifact");
    let image = Image::try_linked(LinkedBytes {
        bytes,
        heap_end: polytime_core::geometry::stack_base(),
    })
    .expect("decode and link exact artifact");
    let mut selected = 0;
    for record in 0..image.records() {
        let name = image.record_name(record);
        if !args[2].split(',').any(|part| name.contains(part)) {
            continue;
        }
        selected += 1;
        println!(
            "record={record}\tsteps={}\tname={name}",
            image.length(record)
        );
        for index in 0..image.length(record) {
            let site = Site { record, index };
            println!(
                "{index}\t{:?}\tcallee={:?}",
                image.at(site),
                image.callee(site)
            );
        }
    }
    assert!(
        selected > 0,
        "no matching records: inspect the artifact names"
    );
}
