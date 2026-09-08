use std::cell::RefCell;

use polytime_machine_qemu::{
    Architecture, Command, Engine, Limits, Output, Qemu, Status, System,
    Transport, User,
};

struct RecordingTransport {
    commands: RefCell<Vec<Command>>,
}

impl Transport for RecordingTransport {
    fn execute(
        &self,
        command: &Command,
    ) -> polytime_machine_qemu::Result<Output> {
        self.commands.borrow_mut().push(command.clone());
        Ok(Output {
            status: Status::Exited(0),
            stdout: b"transport".to_vec(),
            stderr: Vec::new(),
        })
    }
}

struct NativeVm;

impl Engine<[u8]> for NativeVm {
    type Output = usize;

    fn run(
        &self,
        request: &[u8],
    ) -> polytime_machine_qemu::Result<Self::Output> {
        Ok(request.len())
    }
}

#[test]
fn qemu_engine_and_process_transport_are_separate_boundaries() {
    let transport = RecordingTransport {
        commands: RefCell::new(Vec::new()),
    };
    let engine = Qemu::new(transport);
    let request = User {
        architecture: Architecture::Aarch64,
        executable: Some(c"/emulator"),
        image: c"/guest",
        arguments: &[c"one"],
        environment: &[c"NAME=value"],
        input: b"input",
        sysroot: Some(c"/sysroot"),
        cpu: Some(c"max"),
        limits: Limits::default(),
    };
    let output = engine.run(&request).unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"transport");
    let commands = engine.transport().commands.borrow();
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].executable.as_bytes(), b"/emulator");
    assert_eq!(
        commands[0]
            .arguments
            .iter()
            .map(|argument| argument.as_bytes())
            .collect::<Vec<_>>(),
        [
            b"-L".as_slice(),
            b"/sysroot",
            b"-cpu",
            b"max",
            b"--",
            b"/guest",
            b"one"
        ]
    );
}

#[test]
fn engine_contract_admits_an_in_process_vm_without_a_process_transport() {
    assert_eq!(NativeVm.run(b"polyasm").unwrap(), 7);
}

#[test]
fn invalid_system_request_never_reaches_its_transport() {
    let transport = RecordingTransport {
        commands: RefCell::new(Vec::new()),
    };
    let engine = Qemu::new(transport);
    let request = System {
        architecture: Architecture::X86_64,
        executable: None,
        board: None,
        cpu: None,
        acceleration: Default::default(),
        memory_mib: 0,
        processors: 1,
        boot: polytime_machine_qemu::Boot::Firmware {
            image: c"/firmware",
        },
        bios: None,
        semihosting: false,
        devices: &[],
        arguments: &[],
        environment: &[],
        input: &[],
        limits: Limits::default(),
    };
    assert!(engine.run(&request).is_err());
    assert!(engine.transport().commands.borrow().is_empty());
}
