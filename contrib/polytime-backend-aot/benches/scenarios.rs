//! What taking a whole image at once costs, as the record count rises.
//!
//! The backend underneath is the one that reaches nothing, so what is measured
//! is the ahead-of-time layer itself: decoding the image once and handing every
//! record over on its own. Nothing is emitted, which is the point, what a
//! directive becomes is the machine's and is measured where the machine lives.

use ::criterion::{Criterion, criterion_group, criterion_main};
use ::polyasm_format::{
    Header, Section, encode_container,
    executable::{
        CallingConvention, Function, Image, InstructionRecord,
        InstructionStream, Linkage, Opcode, Relocation, RelocationKind,
        RelocationTarget, encode as encode_executable,
    },
};
use ::polytime_backend_aot::{
    AotBackend, Backend, Reach, Reacher, options::AotBackendOptions,
};

/// The register file width every record here is walked against.
const REGISTERS: usize = 32;

const WIDTHS: &[u32] = &[1, 8, 64, 512];

fn chain(records: u32) -> Vec<u8> {
    let mut image = Image::new(None);
    for record in 0..records {
        let name = format!("record{record:06}");
        let calls = record + 1 < records;
        let mut body = Vec::new();
        if calls {
            body.push(
                InstructionRecord::new(Opcode::Call, 6, 2, vec![0; 4])
                    .expect("a call frames"),
            );
        }
        body.push(
            InstructionRecord::new(Opcode::Ret, 2, 2, Vec::new())
                .expect("a return frames"),
        );
        let stream = InstructionStream::new(&body).expect("the body frames");
        let relocations = if calls {
            let offset = stream
                .operand_wire_offset(0, 0)
                .expect("the first operand is placed");
            vec![Relocation::new(
                offset,
                0,
                RelocationKind::PcRelative32,
                RelocationTarget::Function,
                format!("record{:06}", record + 1),
                0,
                record + 1,
                0,
            )]
        } else {
            Vec::new()
        };
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: name.to_owned(),
            params: Vec::new(),
            relocations,
            returns: Vec::new(),
            stream,
        }));
    }
    let section = encode_executable(&image).expect("the image encodes");
    let sections: [Section; 1] = [section];
    let header = Header::new(1, None, records, 0);
    encode_container(header, &[], &sections).expect("the container encodes")
}

fn scenarios(criterion: &mut Criterion) {
    let backend = AotBackend::new((), AotBackendOptions::default());
    let mut machine = ();
    let mut group = criterion.benchmark_group("reach");
    for records in WIDTHS {
        let program = chain(*records);
        group.bench_function(format!("records-{records}"), |bencher| {
            bencher.iter(|| {
                let _measured = Reacher::reach::<(), _>(
                    &backend,
                    &program,
                    Reach::Loaded,
                    &(),
                    &mut machine,
                );
            })
        });
    }
    group.finish();
}

criterion_group!(benches, scenarios);
criterion_main!(benches);
