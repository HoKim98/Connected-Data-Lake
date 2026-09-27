use polyasm_format::{SectionKind, executable, work};

fn main() {
    let image = std::fs::read(std::env::args().nth(1).expect("image"))
        .expect("read image");
    let module = polyasm::decode(&image).expect("decode image");
    let executable = module
        .sections
        .iter()
        .find(|section| {
            section.standardized_kind() == SectionKind::PolytimeExecutable
        })
        .map(executable::decode)
        .expect("executable")
        .expect("decode executable");
    let works = module
        .sections
        .iter()
        .find(|section| {
            section.standardized_kind() == SectionKind::WorkLifecycle
        })
        .map(work::decode)
        .expect("work table")
        .expect("decode work table");
    println!("pointer_width={:?} expected_address={:?}", executable.pointer_width(), executable.pointer_width().map(|width| width.address()));
    println!("heap_alloc={} heap_dealloc={}", works.heap_alloc, works.heap_dealloc);
    for work in &works.works {
        println!("work id={:#x} manifest={:?} functions={:?}",work.id,work.manifest,(work.alloc,work.start,work.poll,work.drop,work.dealloc));
    }
    for (record, function) in executable.functions().iter().enumerate() {
        if record == works.heap_alloc as usize
            || record == works.heap_dealloc as usize
            || works.works.iter().any(|work| [work.alloc,work.start,work.poll,work.drop,work.dealloc].contains(&(record as u32)))
        {
            println!("record={record} defined={} params={:?} returns={:?}",function.is_defined(),function.params(),function.returns());
        }
    }
}
