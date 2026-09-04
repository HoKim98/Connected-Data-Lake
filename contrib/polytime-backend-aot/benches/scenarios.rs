//! What taking a whole image at once costs, as the record count rises.
//!
//! What is measured is the ahead-of-time layer's own work: decoding the
//! container once and reading the call graph the whole image spells, which is
//! everything this backend decides before a machine is handed anything.
//! Nothing is emitted, which is the point — what a directive becomes is the
//! machine's and is measured where the machine lives.

use ::criterion::{Criterion, criterion_group, criterion_main};
use ::polyasm_format::{
    Container, Header, Section, encode_container,
    executable::{
        CallingConvention, DefinedFunction, Function, Image,
        InstructionRecord, InstructionStream, Linkage, Opcode, OperandSite,
        Relocation, RelocationKind, RelocationTarget,
        encode as encode_executable,
    },
};
use ::polytime_backend_aot::{AheadOfTime, decode_image};
use ::std::hint::black_box;

const WIDTHS: &[u32] = &[1, 8, 64, 512];

/// How wide a call's frame is, header and operands together.
const CALL_FRAME: u16 = 6;

/// How wide a return's frame is, which is its header and nothing else.
const RETURN_FRAME: u16 = 2;

/// How far into any frame this format's operands begin.
const OPERAND_OFFSET: u16 = 2;

/// How many bytes a program-counter-relative displacement occupies.
const DISPLACEMENT_BYTES: usize = 4;

/// The first operand byte of the first framed instruction of a body.
const FIRST_OPERAND: OperandSite = OperandSite {
    instruction: 0,
    operand: 0,
};

fn chain(records: u32) -> Vec<u8> {
    let mut image = Image::empty(None);
    for record in 0..records {
        let name = format!("record{record:06}");
        let calls = record + 1 < records;
        let mut body = Vec::new();
        if calls {
            body.push(InstructionRecord {
                advance: CALL_FRAME,
                opcode: Opcode::Call,
                operand_offset: OPERAND_OFFSET,
                operands: vec![0; DISPLACEMENT_BYTES],
            });
        }
        body.push(InstructionRecord {
            advance: RETURN_FRAME,
            opcode: Opcode::Ret,
            operand_offset: OPERAND_OFFSET,
            operands: Vec::new(),
        });
        let stream =
            InstructionStream::try_encoded(&body).expect("the body frames");
        let relocations = if calls {
            let offset = stream
                .operand_wire_offset(FIRST_OPERAND)
                .expect("the first operand is placed");
            vec![Relocation {
                addend: 0,
                kind: RelocationKind::PcRelative32,
                name: format!("record{:06}", record + 1),
                offset,
                place_offset: 0,
                target: RelocationTarget::Function,
                target_index: record + 1,
                target_offset: 0,
            }]
        } else {
            Vec::new()
        };
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name,
            params: Vec::new(),
            relocations,
            returns: Vec::new(),
            stream,
        }));
    }
    let section = encode_executable(&image).expect("the image encodes");
    let sections: [Section; 1] = [section];
    let header = Header {
        entry: None,
        function_count: records,
        memory_bytes: 0,
        source_count: 0,
    };
    encode_container(Container {
        domain: &[],
        header,
        sections: &sections,
    })
    .expect("the container encodes")
}

fn scenarios(criterion: &mut Criterion) {
    let backend = AheadOfTime::default();
    let mut group = criterion.benchmark_group("edges");
    for records in WIDTHS {
        let program = chain(*records);
        group.bench_function(format!("records-{records}"), |bencher| {
            bencher.iter(|| {
                let image = decode_image(black_box(program.as_slice()));
                let measured = image.map(|image| backend.edges(&image));
                black_box(measured)
            })
        });
    }
    group.finish();
}

criterion_group!(benches, scenarios);
criterion_main!(benches);
