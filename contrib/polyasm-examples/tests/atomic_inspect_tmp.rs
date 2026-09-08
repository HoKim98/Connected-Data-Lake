use polyasm_format::ir::{Program, Site};

#[test]
fn inspect() {
    let path = std::env::var("POLYASM_INSPECT").unwrap();
    let bytes = std::fs::read(path).unwrap();
    let bodies = polytime_backend_jit::analysis::Bodies::open(&bytes).unwrap();
    eprintln!("entry={:?} records={}", bodies.entry(), bodies.records());
    for body in bodies.bodies() {
        eprintln!("record={} count={} name={:?}", body.record, body.count, std::str::from_utf8(bodies.name(body)));
        for index in 0..body.count {
            let site = Site { record: body.record, index };
            eprintln!("  {index}: {:?} callee={:?}", bodies.at(site), bodies.callee(site));
        }
    }
}
