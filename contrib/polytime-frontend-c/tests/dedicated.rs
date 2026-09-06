//! Dedicated ePipe and runtime operations emitted from C linker names.
//!
//! Each operation has its own test because sharing one assertion loop would
//! let one linker name accidentally select another operation while the total
//! count still looked right.  Every test also rules out the two generic call
//! representations: a raw host-call opcode and a direct-call relocation.

use ::polyasm_format::{
    bank::IntegerFile, executable::Opcode, ir::Site, operands::OpCode,
};
use ::polytime_frontend_c::{
    CFrontend, CIr, Frontend, Options, Program, Shape,
};

fn lower(source: &str) -> CIr {
    CFrontend::new(Options::default())
        .translate(source.as_bytes())
        .expect("the dedicated operation should lower")
}

#[test]
fn epipe_run_host_is_one_typed_instruction_with_no_call_or_relocation() {
    let ir = lower(
        r#"
extern unsigned long run_host(
    unsigned long *return_slot,
    const char *command_pointer,
    unsigned long command_length
) __asm__("wasm-direct::interface::e-pipe::run-host-raw");

unsigned long probe(
    unsigned long *return_slot,
    const char *command_pointer,
    unsigned long command_length
) {
    return run_host(return_slot, command_pointer, command_length);
}
"#,
    );
    let shape = Shape::of(&ir, 0);
    assert_eq!(shape.epipe_run_host, 1);
    assert_eq!(shape.calls, 0);
    assert!(!ir.body(0).expect("the probe record").calls);
    let mut selected = 0;
    for index in 0..ir.length(0) {
        let site = Site { record: 0, index };
        match ir.at(site).expect("one instruction") {
            OpCode::EpipeRunHost(operands) => {
                selected += 1;
                assert_eq!(operands.answer.file, IntegerFile);
                assert_eq!(operands.return_slot.file, IntegerFile);
                assert_eq!(operands.command_pointer.file, IntegerFile);
                assert_eq!(operands.command_length.file, IntegerFile);
                assert_ne!(
                    operands.answer.register,
                    operands.return_slot.register
                );
                assert_ne!(
                    operands.answer.register,
                    operands.command_pointer.register
                );
                assert_ne!(
                    operands.answer.register,
                    operands.command_length.register
                );
                assert_eq!(ir.callee(site), None);
            }
            OpCode::CallIndirectHost(_) => {
                panic!("an ePipe host run reached the raw host-call opcode")
            }
            _ => {}
        }
    }
    assert_eq!(selected, 1);
}

#[test]
fn runtime_work_read_is_one_typed_instruction_with_no_call_or_relocation() {
    let ir = lower(
        r#"
extern unsigned long current_work(void)
    __asm__("wasm-direct::runtime::current::id");

unsigned long probe(void) { return current_work(); }
"#,
    );
    let shape = Shape::of(&ir, 0);
    assert_eq!(shape.runtime_work_reads, 1);
    assert_eq!(shape.calls, 0);
    assert!(!ir.body(0).expect("the probe record").calls);
    let mut selected = 0;
    for index in 0..ir.length(0) {
        let site = Site { record: 0, index };
        match ir.at(site).expect("one instruction") {
            OpCode::RuntimeWorkRead(operands) => {
                selected += 1;
                assert_eq!(operands.answer.file, IntegerFile);
                assert_eq!(ir.callee(site), None);
            }
            OpCode::CallIndirectHost(_) => {
                panic!("a runtime work read reached the raw host-call opcode")
            }
            _ => {}
        }
    }
    assert_eq!(selected, 1);
}

#[test]
fn runtime_work_abort_is_one_typed_instruction_with_no_call_or_relocation() {
    let ir = lower(
        r#"
extern void abort_work(unsigned long target)
    __asm__("wasm-direct::runtime::abort");

unsigned long probe(unsigned long target) {
    abort_work(target);
    return target;
}
"#,
    );
    let shape = Shape::of(&ir, 0);
    assert_eq!(shape.runtime_work_aborts, 1);
    assert_eq!(shape.calls, 0);
    assert!(!ir.body(0).expect("the probe record").calls);
    let mut selected = 0;
    for index in 0..ir.length(0) {
        let site = Site { record: 0, index };
        match ir.at(site).expect("one instruction") {
            OpCode::RuntimeWorkAbort(operands) => {
                selected += 1;
                assert_eq!(operands.target.file, IntegerFile);
                assert_eq!(ir.callee(site), None);
            }
            OpCode::CallIndirectHost(_) => {
                panic!("a runtime work abort reached the raw host-call opcode")
            }
            _ => {}
        }
    }
    assert_eq!(selected, 1);
}

#[test]
fn runtime_work_wake_is_one_typed_instruction_with_no_call_or_relocation() {
    let ir = lower(
        r#"
extern void wake_work(unsigned long target)
    __asm__("wasm-direct::runtime::wake");

unsigned long probe(unsigned long target) {
    wake_work(target);
    return target;
}
"#,
    );
    let shape = Shape::of(&ir, 0);
    assert_eq!(shape.runtime_work_wakes, 1);
    assert_eq!(shape.calls, 0);
    assert!(!ir.body(0).expect("the probe record").calls);
    let mut selected = 0;
    for index in 0..ir.length(0) {
        let site = Site { record: 0, index };
        match ir.at(site).expect("one instruction") {
            OpCode::RuntimeWorkWake(operands) => {
                selected += 1;
                assert_eq!(operands.target.file, IntegerFile);
                assert_eq!(ir.callee(site), None);
            }
            OpCode::CallIndirectHost(_) => {
                panic!("a runtime work wake reached the raw host-call opcode")
            }
            _ => {}
        }
    }
    assert_eq!(selected, 1);
}

#[test]
fn runtime_work_wake_current_is_one_typed_instruction_with_no_call_or_relocation()
 {
    let ir = lower(
        r#"
extern void wake_current_work(void)
    __asm__("wasm-direct::runtime::current::wake");

unsigned long probe(unsigned long value) {
    wake_current_work();
    return value;
}
"#,
    );
    let shape = Shape::of(&ir, 0);
    assert_eq!(shape.runtime_work_wakes_current, 1);
    assert_eq!(shape.calls, 0);
    assert!(!ir.body(0).expect("the probe record").calls);
    let mut selected = 0;
    for index in 0..ir.length(0) {
        let site = Site { record: 0, index };
        match ir.at(site).expect("one instruction") {
            OpCode::RuntimeWorkWakeCurrent(_) => {
                selected += 1;
                assert_eq!(ir.callee(site), None);
            }
            OpCode::CallIndirectHost(_) => panic!(
                "a current runtime work wake reached the raw host-call opcode"
            ),
            _ => {}
        }
    }
    assert_eq!(selected, 1);
}

#[test]
fn removed_epipe_spawn_has_no_generic_fallback() {
    let source = r#"
extern unsigned long spawn(unsigned long target)
    __asm__("wasm-direct::interface::e-pipe::spawn-raw");

unsigned long probe(unsigned long target) { return spawn(target); }
"#;
    assert!(
        CFrontend::new(Options::default())
            .translate(source.as_bytes())
            .is_err(),
        "the removed spawn spelling must be refused"
    );
}

#[test]
fn dedicated_operations_validate_their_arity_results_and_register_banks() {
    for source in [
        r#"
extern unsigned long current_work(unsigned long unexpected)
    __asm__("wasm-direct::runtime::current::id");
unsigned long probe(unsigned long value) { return current_work(value); }
"#,
        r#"
extern double wake_work(double target)
    __asm__("wasm-direct::runtime::wake");
double probe(double value) { return wake_work(value); }
"#,
        r#"
extern void run_host(double return_slot, double command_pointer, double length)
    __asm__("wasm-direct::interface::e-pipe::run-host-raw");
void probe(double a, double b, double c) { run_host(a, b, c); }
"#,
        r#"
extern unsigned long wake_current_work(void)
    __asm__("wasm-direct::runtime::current::wake");
unsigned long probe(void) { return wake_current_work(); }
"#,
        r#"
extern unsigned long abort_work(unsigned long target)
    __asm__("wasm-direct::runtime::abort");
unsigned long probe(unsigned long target) { return abort_work(target); }
"#,
    ] {
        assert!(
            CFrontend::new(Options::default())
                .translate(source.as_bytes())
                .is_err(),
            "an invalid dedicated operation signature must be refused"
        );
    }
}

#[test]
fn dedicated_steps_are_not_raw_host_call_opcodes() {
    for opcode in [
        Opcode::EpipeRunHost,
        Opcode::RuntimeWorkRead,
        Opcode::RuntimeWorkAbort,
        Opcode::RuntimeWorkWake,
        Opcode::RuntimeWorkWakeCurrent,
    ] {
        assert_ne!(opcode, Opcode::CallIndirectHost);
    }
}
