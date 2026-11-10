use ::std::collections::BTreeSet;

use ::polytime_core::{
    ir::{
        Access, Attributes, Bytes, Instruction, Program, Record, Register, Type,
    },
    machine::Capabilities,
    plugin::{Asked, Guard, Plugin},
};
use ::polytime_plugin_admission::AdmissionPlugin;

#[test]
fn test_admission_guard() {
    let row = Instruction::Trap;
    let access = Access {
        address: Register {
            index: 0,
            ty: Type::I32,
        },
        offset: 0,
        bytes: Bytes::Four,
        atomic: false,
    };
    let asked = [
        Asked::Record(0),
        Asked::Record(u32::MAX),
        Asked::Instruction(&row),
        Asked::Read(&access),
        Asked::Write(&access),
        Asked::Division,
        Asked::Depth(u32::MAX),
        Asked::Steps(u64::MAX),
    ];
    // The default set holds zero records and admits every question.
    let plugin = AdmissionPlugin::default();
    assert_eq!(AdmissionPlugin::from(BTreeSet::new()), plugin);
    let guards: [&dyn Guard; 2] = [&plugin, &(plugin.clone(), ())];
    for guard in guards {
        let mut names = Vec::new();
        guard.names(&mut |name| names.push(name.to_owned()));
        assert_eq!(names, ["admission"]);
        assert_eq!(guard.establish(0), Attributes::empty());
        assert!(asked.into_iter().all(|asked| guard.admit(asked)));
        assert!(guard.settle(0).is_ok());
    }
    // A set stops the entry of its records alone: every other question of
    // those records stays admitted.
    let plugin = AdmissionPlugin::from(BTreeSet::from([0]));
    let (entry, rest) = asked.split_first().unwrap();
    assert!(!plugin.admit(*entry));
    assert!(rest.iter().all(|&asked| plugin.admit(asked)));
    assert_eq!(plugin.establish(0), Attributes::empty());
    assert!(plugin.settle(0).is_ok());
}

#[test]
fn test_admission_records() {
    // The placement gives records 1, 3 and u32::MAX to another target.
    let plugin = AdmissionPlugin::from(BTreeSet::from([1, 3, u32::MAX]));
    let records = [0, 1, 2, 3, 4, u32::MAX - 1, u32::MAX];
    let admitted = records.map(|record| plugin.admit(Asked::Record(record)));
    assert_eq!(admitted, [true, false, true, false, true, true, false]);
    // A clone holds the same set, and every answer stays with the set.
    let copy = plugin.clone();
    assert_eq!(copy, plugin);
    assert_ne!(copy, AdmissionPlugin::default());
    let again = records.map(|record| copy.admit(Asked::Record(record)));
    assert_eq!(again, admitted);
}

#[test]
fn test_admission_chain() {
    // A chain stops the records of both sets and names both plugins.
    let chain = (
        AdmissionPlugin::from(BTreeSet::from([1])),
        ((), AdmissionPlugin::from(BTreeSet::from([2]))),
    );
    let mut names = Vec::new();
    chain.names(&mut |name| names.push(name.to_owned()));
    assert_eq!(names, ["admission", "admission"]);
    let admitted =
        [0, 1, 2, 3].map(|record| chain.admit(Asked::Record(record)));
    assert_eq!(admitted, [true, false, false, true]);
    assert_eq!(chain.establish(1), Attributes::empty());
    // The rewrite half keeps every program as it stands.
    let record = Record {
        name: "record".into(),
        extension: None,
        parameters: Vec::new(),
        results: Vec::new(),
        body: vec![Instruction::Trap],
    };
    let program = Program {
        entry: Some(0),
        records: vec![record.clone(), record.clone(), record],
        pages: 1,
        ..Program::default()
    };
    let offers = [Capabilities::default()];
    let mut rewritten = program.clone();
    chain.transform(&mut rewritten, &offers).unwrap();
    AdmissionPlugin::default()
        .transform(&mut rewritten, &[])
        .unwrap();
    assert_eq!(rewritten, program);
}
