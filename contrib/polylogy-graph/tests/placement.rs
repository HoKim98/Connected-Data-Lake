use ::polylogy_graph::placement::Requested;
use ::polytime_core::{
    ir::{Architecture, Attributes, Hint, Instruction, Program, Record},
    machine::Capabilities,
    placement::Placement,
};

#[test]
fn test_placement_requested_hints() {
    // The record a hinted call enters asks first the machine of the
    // architecture the hint names, `Current` naming the first machine, where
    // the established attributes cover the attributes of the hint.
    let record = |body| Record {
        name: String::new(),
        parameters: Vec::new(),
        results: Vec::new(),
        body,
    };
    let call = Instruction::Call {
        record: 1,
        arguments: Vec::new(),
        results: Vec::new(),
    };
    let mut program = Program {
        records: vec![record(vec![call]), record(Vec::new())],
        ..Program::default()
    };
    let offers = [Architecture::Host, Architecture::Gpu].map(|architecture| {
        Capabilities {
            architecture,
            ..Capabilities::default()
        }
    });
    let empty = Attributes::empty();
    let place =
        |program: &Program| Requested.machine_for(program, 1, empty, &offers);
    assert_eq!(place(&program), Some(0));
    let hinted = [
        (Architecture::Gpu, empty, 1),
        (Architecture::Current, empty, 0),
        (Architecture::Npu, empty, 0),
        (Architecture::Gpu, Attributes::BOUNDED_LOOPS, 0),
    ];
    for (architecture, attributes, machine) in hinted {
        program.hints = vec![Hint {
            record: 0,
            call: 0,
            attributes,
            architecture,
        }];
        assert_eq!(place(&program), Some(machine));
    }
}
