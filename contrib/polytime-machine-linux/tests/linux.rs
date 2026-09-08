//! Linux itself judges the product loader, runner, and XDP link lifetime.

#![cfg(all(feature = "std", target_os = "linux"))]

use ::std::{
    process::{Command, Output},
    string::String,
};

use ::polytime_machine_linux::{
    AttachXdp, Insn, Interface, LinuxProgram, Load, Program, ProgramType,
    TestRun, XdpMode,
};

const XDP_PASS: u32 = 2;

struct Privilege<'a> {
    environment: &'a str,
    test: &'a str,
}

fn enter_privileged(request: Privilege<'_>) -> bool {
    if ::std::env::var_os(request.environment).is_some() {
        return true;
    }
    let output = Command::new("sudo")
        .args(["-n", "env"])
        .arg(format!("{}=1", request.environment))
        .arg(
            ::std::env::current_exe()
                .expect("the Linux runner test has a path"),
        )
        .arg(request.test)
        .args(["--exact", "--nocapture"])
        .output()
        .expect("the privileged Linux runner test starts");
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .contains("1 passed; 0 failed"),
        "the privileged Linux runner test failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    false
}

fn command(program: &str, arguments: &[&str]) -> Output {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{program} did not start: {error}"));
    assert!(
        output.status.success(),
        "{program} refused {:?}: {}",
        arguments,
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

fn returning(value: i32) -> Program {
    Program::from_instructions(vec![
        Insn {
            opcode: 0xb7,
            registers: 0,
            offset: 0,
            immediate: value,
        },
        Insn {
            opcode: 0x95,
            registers: 0,
            offset: 0,
            immediate: 0,
        },
    ])
    .expect("the two-word control program is nonempty")
}

#[test]
fn socket_filter_is_verified_and_executed_by_linux() {
    const CHILD: &str = "POLYTIME_MACHINE_LINUX_FILTER_CHILD";
    const NAME: &str = "socket_filter_is_verified_and_executed_by_linux";
    if !enter_privileged(Privilege {
        environment: CHILD,
        test: NAME,
    }) {
        return;
    }

    let image = returning(42);
    let program = LinuxProgram::load(Load {
        program: &image,
        program_type: ProgramType::SocketFilter,
    })
    .expect("Linux verifies the control filter");
    let output = program
        .test_run(TestRun {
            input: &[0_u8; 64],
            repeat: 1,
        })
        .expect("Linux executes the control filter");

    assert_eq!(output.return_value, 42);
}

struct TestLink {
    endpoint: String,
    present: bool,
}

impl TestLink {
    fn create() -> Self {
        let suffix = format!("{:x}", ::std::process::id());
        let endpoint = format!("pxl{suffix}");
        let peer = format!("pxm{suffix}");
        command(
            "ip",
            &[
                "link", "add", "dev", &endpoint, "type", "veth", "peer",
                "name", &peer,
            ],
        );
        command("ip", &["link", "set", "dev", &endpoint, "up"]);
        command("ip", &["link", "set", "dev", &peer, "up"]);
        Self {
            endpoint,
            present: true,
        }
    }

    fn details(&self) -> String {
        String::from_utf8(
            command("ip", &["-details", "link", "show", "dev", &self.endpoint])
                .stdout,
        )
        .expect("ip link details are UTF-8")
    }

    fn remove(mut self) {
        command("ip", &["link", "delete", "dev", &self.endpoint]);
        self.present = false;
    }
}

impl Drop for TestLink {
    fn drop(&mut self) {
        if self.present {
            let _ = Command::new("ip")
                .args(["link", "delete", "dev", &self.endpoint])
                .output();
        }
    }
}

#[test]
fn xdp_program_is_executed_attached_and_detached_by_owned_fds() {
    const CHILD: &str = "POLYTIME_MACHINE_LINUX_XDP_CHILD";
    const NAME: &str =
        "xdp_program_is_executed_attached_and_detached_by_owned_fds";
    if !enter_privileged(Privilege {
        environment: CHILD,
        test: NAME,
    }) {
        return;
    }

    let device = TestLink::create();
    let interface = Interface::named(&device.endpoint)
        .expect("the temporary interface resolves through sysfs");
    let image = returning(i32::try_from(XDP_PASS).expect("XDP_PASS fits i32"));
    let program = LinuxProgram::load(Load {
        program: &image,
        program_type: ProgramType::Xdp,
    })
    .expect("Linux verifies the XDP program");
    let output = program
        .test_run(TestRun {
            input: &[0_u8; 64],
            repeat: 1,
        })
        .expect("Linux executes the XDP program");
    assert_eq!(output.return_value, XDP_PASS);
    assert!(!device.details().contains("prog/xdp id"));

    let link = program
        .attach_xdp(AttachXdp {
            interface: &interface,
            mode: XdpMode::Driver,
        })
        .expect("Linux attaches the XDP program");
    assert_eq!(link.interface_index(), interface.index());
    assert!(device.details().contains("prog/xdp id"));
    drop(link);
    assert!(!device.details().contains("prog/xdp id"));
    drop(program);
    device.remove();
}
