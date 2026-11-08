use ::polytime::{
    Runtime,
    backend_aot::AotBackend,
    core::{
        frontend::Frontend,
        ir::{Attributes, Instruction, Value},
        plugin::Guard,
    },
    frontend_llvm::LlvmFrontend,
    frontend_polyasm::PolyasmFrontend,
    machine_polyasm::PolyasmMachine,
    plugin_bounds::BoundsPlugin,
    plugin_cost::CostPlugin,
    plugin_fuel::FuelPlugin,
    plugin_loops::LoopsPlugin,
};
use ::wasm_direct_core::error::ErrorKind;

/// The plugins of the composition, chained in the order each rewrites.
type Plugins = (BoundsPlugin, (CostPlugin, (FuelPlugin, LoopsPlugin)));

#[test]
fn test_runtime_identity() {
    // The identity components read every source into the program of zero
    // records and compile it on every set of machines.
    let runtime: Runtime = Runtime::default();
    assert!(runtime.run(b"source", &mut []).is_ok());
    assert!(runtime.run(b"source", &mut [&mut ()]).is_ok());
}

#[test]
fn test_runtime_composition() {
    // LLVM carries the program the four plugins rewrite onto the PolyASM
    // machine ahead of time: every record lands on the one machine, the fuel
    // global follows the globals of the source, every record holds the trap
    // of its guards, and the chain establishes every attribute of each record.
    let runtime = self::composition(1 << 20, 1 << 16);
    let mut machine = PolyasmMachine::default();
    let laid = runtime.run(self::source(), &mut [&mut machine]).unwrap();
    assert_eq!(laid.len(), 2);
    assert!(laid.iter().all(|each| matches!(each, Some((0, 1..)))));
    let image = PolyasmFrontend.translate(&Vec::from(&machine)).unwrap();
    assert_eq!(image.entry, Some(0));
    assert_eq!(image.globals.last(), Some(&Value::I64(1 << 16)));
    let names = image.records.iter().map(|each| each.name.as_str());
    assert_eq!(names.collect::<Vec<_>>(), ["main", "first"]);
    for record in &image.records {
        assert!(record.body.contains(&Instruction::Trap));
    }
    let mut names = Vec::new();
    let plugin = &runtime.plugin;
    plugin.names(&mut |name| names.push(name.to_owned()));
    assert_eq!(names, ["bounds", "cost", "fuel", "loops"]);
    for record in [0, 1] {
        assert_eq!(plugin.establish(record), Attributes::all());
    }
}

#[test]
fn test_runtime_machines() {
    // Zero machines leave every record to the stepping form, and the PolyASM
    // composition carries the image of a run onto a machine that writes the
    // same image.
    let runtime = self::composition(1 << 20, 1 << 16);
    let laid = runtime.run(self::source(), &mut []).unwrap();
    assert_eq!(laid, [None, None]);
    let mut machine = PolyasmMachine::default();
    runtime.run(self::source(), &mut [&mut machine]).unwrap();
    let image = Vec::from(&machine);
    let runtime = Runtime {
        frontend: PolyasmFrontend,
        plugin: (),
        backend: AotBackend,
        placement: (),
    };
    let mut again = PolyasmMachine::default();
    runtime.run(&image, &mut [&mut again]).unwrap();
    assert_eq!(Vec::<u8>::from(&again), image);
}

#[test]
fn test_runtime_stops() {
    // A source outside LLVM IR answers invalid data, a record past the cost
    // budget answers a denial, and the unit machine, which spells zero
    // instructions, answers unsupported.
    let runtime = self::composition(1 << 20, 1 << 16);
    let stop = runtime.run(b"define", &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidData);
    let mut machine = PolyasmMachine::default();
    let stop = self::composition(1, 1 << 16)
        .run(self::source(), &mut [&mut machine])
        .unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::PermissionDenied);
    let stop = runtime.run(self::source(), &mut [&mut ()]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Unsupported);
}

/// Answers the composition of LLVM, the bounds, cost, fuel and loops plugins
/// and the ahead-of-time backend under the unit placement, with the budgets
/// of cost and of fuel.
fn composition(
    cost: u64,
    fuel: u64,
) -> Runtime<LlvmFrontend, Plugins, AotBackend> {
    let (cost, fuel) =
        (CostPlugin::from(Some(cost)), FuelPlugin::from(Some(fuel)));
    Runtime {
        frontend: LlvmFrontend,
        plugin: (BoundsPlugin, (cost, (fuel, LoopsPlugin::default()))),
        backend: AotBackend,
        placement: (),
    }
}

/// Answers an LLVM module of 32-bit addresses: `main` writes `n` below 8 to
/// the word `p` addresses and answers the word there, and `first` reads the
/// word its argument addresses.
fn source() -> &'static [u8] {
    b"target datalayout = \"e-p:32:32\"
      define i32 @main(ptr %p, i32 %n) {
      entry:
        %small = icmp ult i32 %n, 8
        br i1 %small, label %write, label %exit
      write:
        store i32 %n, ptr %p
        br label %exit
      exit:
        %v = load i32, ptr %p
        ret i32 %v
      }
      define i32 @first(ptr %p) {
        %v = load i32, ptr %p
        ret i32 %v
      }"
}
