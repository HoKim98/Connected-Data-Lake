use ::polylogy_graph::{
    Body, Calibration, Edge, EdgeBody, Graph, Vertex,
    placement::{Fleet, Instance, Requested, Seated, Stage},
    vertex::{Machine, Numa, PciFunction},
};
use ::polytime_core::{
    ir::{
        Architecture, Attributes, Extension, Hint, Instruction, Program, Record,
    },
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
        extension: None,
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

/// Answers a record named `name` of `body`.
fn named(name: &str, body: Vec<Instruction>) -> Record {
    Record {
        name: String::from(name),
        extension: None,
        parameters: Vec::new(),
        results: Vec::new(),
        body,
    }
}

#[test]
fn test_placement_requested_extensions() {
    // The record of an extension function asks first the machine that
    // accelerates its set, and a record of zero extension functions takes
    // the first machine.
    let mut gemm = self::named("gemm", Vec::new());
    gemm.extension = Some(Extension {
        namespace: String::from("matrix"),
        name: String::from("gemm"),
    });
    let sets: [&'static [&'static str]; 2] = [&[], &["math", "matrix"]];
    let offers = sets.map(|extensions| Capabilities {
        extensions,
        ..Capabilities::default()
    });
    let plain = self::named("plain", Vec::new());
    for (record, machine) in [(gemm, 1), (plain, 0)] {
        let program = Program {
            records: vec![record],
            ..Program::default()
        };
        let empty = Attributes::empty();
        let placed = Requested.machine_for(&program, 0, empty, &offers);
        assert_eq!(placed, Some(machine));
    }
}

#[test]
fn test_placement_fleet_stages() {
    // One machine holds two NUMA nodes with a GPU function on each; every
    // instance runs at node 0, where the host machine stands, and a hop of
    // the tree takes one microsecond.
    let vertex = |id: &str, body| Vertex::new(String::from(id), body);
    let contains = |from: &str, to: &str| {
        Edge::new(String::from(from), String::from(to), EdgeBody::Contains)
    };
    let graph = Graph {
        vertices: vec![
            vertex("machine:m", Body::Machine(Machine::default())),
            vertex("numa:m/0", Body::Numa(Numa::default())),
            vertex("numa:m/1", Body::Numa(Numa::default())),
            vertex("pci:m/a", Body::PciFunction(PciFunction::default())),
            vertex("pci:m/b", Body::PciFunction(PciFunction::default())),
        ],
        edges: vec![
            contains("machine:m", "numa:m/0"),
            contains("machine:m", "numa:m/1"),
            contains("numa:m/0", "pci:m/a"),
            contains("numa:m/1", "pci:m/b"),
        ],
    };
    let calibration = Calibration {
        hop_latency_us: Some(1.0),
        ..Calibration::default()
    };
    let fleet = Fleet::new(graph, calibration);
    let seats = || ["numa:m/0", "pci:m/a", "pci:m/b"].map(String::from);
    let architectures =
        [Architecture::Host, Architecture::Gpu, Architecture::Gpu];
    let offers = architectures.map(|architecture| Capabilities {
        architecture,
        ..Capabilities::default()
    });
    // The entry enters the kernel through a call the hint names for a GPU.
    let call = Instruction::Call {
        record: 1,
        arguments: Vec::new(),
        results: Vec::new(),
    };
    let program = Program {
        records: vec![
            self::named("entry", vec![call]),
            self::named("kernel", Vec::new()),
        ],
        hints: vec![Hint {
            record: 0,
            call: 0,
            attributes: Attributes::empty(),
            architecture: Architecture::Gpu,
        }],
        ..Program::default()
    };
    let place = |instance: &Instance<'_>, record| {
        instance.machine_for(&program, record, Attributes::empty(), &offers)
    };
    let row =
        |each: Seated| (each.user, each.instance, each.machine, each.stage);
    let seated = || fleet.seated().into_iter().map(row).collect::<Vec<_>>();
    // Two instances of user 1 and one of user 2: the entry stays where
    // `Requested` puts it, and each kernel takes the nearest of the least
    // held GPUs.
    let first = fleet.instance(1, 1, "numa:m/0", seats().to_vec());
    let second = fleet.instance(2, 1, "numa:m/0", seats().to_vec());
    let third = fleet.instance(1, 2, "numa:m/0", seats().to_vec());
    assert_eq!(place(&first, 0), Some(0));
    assert_eq!(place(&first, 1), Some(1));
    assert_eq!(place(&second, 1), Some(2));
    assert_eq!(place(&third, 1), Some(1));
    let topology = [
        (1, 1, 1, Stage::Topology),
        (2, 1, 2, Stage::Topology),
        (1, 2, 1, Stage::Topology),
    ];
    assert_eq!(seated(), topology);
    // A call of 4 s on the GPU moves the kernel of user 2 to the host it has
    // yet to run on, and a call of 1 s there keeps it on the host.
    second.observe("kernel", 4.0);
    assert_eq!(place(&second, 1), Some(0));
    assert_eq!(seated().last(), Some(&(2, 1, 0, Stage::Explored)));
    second.observe("kernel", 1.0);
    assert_eq!(place(&second, 1), Some(0));
    assert_eq!(seated().last(), Some(&(2, 1, 0, Stage::Measured)));
    // The measured seconds times the instances sharing each device: 2 s on
    // the host beside user 2 against 4 s on the GPU of node 1 alone.
    assert_eq!(place(&third, 1), Some(0));
    fleet.release(2, 1);
    let released = [(1, 1, 1, Stage::Topology), (1, 2, 0, Stage::Measured)];
    assert_eq!(seated(), released);
}
