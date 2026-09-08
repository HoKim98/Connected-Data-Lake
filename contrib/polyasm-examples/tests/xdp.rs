//! Compile the proved Rust filter, build through the CLI, and execute on Linux.

#![cfg(all(feature = "compiler-tests", target_os = "linux"))]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    string::String,
};

use polytime_machine_linux::{
    AttachXdp, Interface, LinuxProgram, Load, Program, ProgramType, TestRun,
    XdpMode,
};

const CHILD: &str = "POLYASM_XDP_LINUX_CHILD";
const TEST: &str = "polyasm_filter_runs_on_linux_xdp";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the example tests belong to the repository workspace")
        .to_owned()
}

struct CommandLine<'a> {
    program: &'a str,
    arguments: &'a [&'a str],
}

fn command(request: CommandLine<'_>) -> Output {
    let CommandLine { program, arguments } = request;
    let output = Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{program} did not start: {error}"));
    assert!(
        output.status.success(),
        "{program} refused {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

fn build(root: &Path) -> PathBuf {
    let target = root.join("target/polyasm-example-cranelift");
    let status = Command::new("cargo")
        .current_dir(root)
        .env("CARGO_TARGET_DIR", &target)
        .env("RUSTFLAGS", "-Zcodegen-backend=cranelift")
        .args([
            "+polyasm-stage1",
            "build",
            "--locked",
            "--offline",
            "--release",
            "--lib",
            "--target",
            "polyasm64-unknown-unknown",
            "--package",
            "polyasm-xdp-example",
        ])
        .status()
        .expect("the PolyASM Rust toolchain starts");
    assert!(status.success(), "the XDP example must compile to PolyASM");
    let image = target
        .join("polyasm64-unknown-unknown/release/polyasm_xdp_example.poly");
    let opened = fs::read(&image).expect("the compiled PolyASM image reads");
    let bodies = polytime_backend_jit::analysis::Bodies::open(&opened)
        .expect("the compiled PolyASM image opens");
    let opcodes: Vec<_> = bodies
        .bodies()
        .iter()
        .flat_map(|body| {
            bodies
                .window(body)
                .iter()
                .map(move |step| (body.record, step.pc, step.opcode, step.regs))
        })
        .collect();
    panic!("compiled XDP opcodes: {opcodes:?}");
    let status = Command::new("cargo")
        .current_dir(root)
        .args([
            "build",
            "--locked",
            "--offline",
            "--package",
            "wasm-direct",
            "--features",
            "tracing",
        ])
        .status()
        .expect("the machine command builds");
    assert!(status.success(), "the machine command must compile");
    let output = Command::new(root.join("target/debug/wasm-direct"))
        .env("RUST_LOG", "info")
        .args(["build", "--machine", "xdp"])
        .arg(&image)
        .output()
        .expect("the machine command starts");
    assert!(
        output.status.success(),
        "the public XDP build failed: status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    image.with_extension("bpf")
}

fn enter_privileged(root: &Path) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let image = build(root);
    assert!(
        image.is_file(),
        "the public build command must publish a .bpf image"
    );
    let output = Command::new("sudo")
        .args(["-n", "env", &format!("{CHILD}=1")])
        .arg(std::env::current_exe().expect("the XDP test has a path"))
        .args([TEST, "--exact", "--nocapture"])
        .output()
        .expect("the privileged XDP test starts");
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .contains("1 passed; 0 failed"),
        "the privileged XDP test failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    false
}

struct Packet<'a> {
    program: &'a LinuxProgram,
    ethertype: u16,
}

fn answer(packet: Packet<'_>) -> u32 {
    let Packet { program, ethertype } = packet;
    let mut packet = [0_u8; 64];
    packet[12..14].copy_from_slice(&ethertype.to_be_bytes());
    program
        .test_run(TestRun {
            input: &packet,
            repeat: 1,
        })
        .expect("Linux executes the emitted XDP filter")
        .return_value
}

struct TestLink {
    endpoint: String,
    present: bool,
}

impl TestLink {
    fn create() -> Self {
        let suffix = format!("{:x}", std::process::id());
        let endpoint = format!("pxe{suffix}");
        let peer = format!("pxp{suffix}");
        command(CommandLine {
            program: "ip",
            arguments: &[
                "link", "add", "dev", &endpoint, "type", "veth", "peer",
                "name", &peer,
            ],
        });
        command(CommandLine {
            program: "ip",
            arguments: &["link", "set", "dev", &endpoint, "up"],
        });
        command(CommandLine {
            program: "ip",
            arguments: &["link", "set", "dev", &peer, "up"],
        });
        Self {
            endpoint,
            present: true,
        }
    }

    fn details(&self) -> String {
        String::from_utf8(
            command(CommandLine {
                program: "ip",
                arguments: &["-details", "link", "show", "dev", &self.endpoint],
            })
            .stdout,
        )
        .expect("ip link details are UTF-8")
    }

    fn remove(mut self) {
        command(CommandLine {
            program: "ip",
            arguments: &["link", "delete", "dev", &self.endpoint],
        });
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
fn polyasm_filter_runs_on_linux_xdp() {
    let root = root();
    if !enter_privileged(&root) {
        return;
    }

    let image = fs::read(
        root.join("target/polyasm-example-cranelift")
            .join("polyasm64-unknown-unknown/release/polyasm_xdp_example.bpf"),
    )
    .expect("the compiled XDP example reads");
    let image =
        Program::decode(&image).expect("the lowered XDP program is nonempty");
    let loaded = LinuxProgram::load(Load {
        program: &image,
        program_type: ProgramType::Xdp,
    })
    .expect("Linux verifies the PolyASM-generated XDP filter");

    assert_eq!(
        answer(Packet {
            program: &loaded,
            ethertype: 0x0800
        }),
        1
    );
    assert_eq!(
        answer(Packet {
            program: &loaded,
            ethertype: 0x0806
        }),
        2
    );
    assert_eq!(
        answer(Packet {
            program: &loaded,
            ethertype: 0x86dd
        }),
        2
    );

    let device = TestLink::create();
    let interface = Interface::named(&device.endpoint)
        .expect("the temporary veth resolves through sysfs");
    assert!(!device.details().contains("prog/xdp id"));
    let link = loaded
        .attach_xdp(AttachXdp {
            interface: &interface,
            mode: XdpMode::Driver,
        })
        .expect("Linux attaches the PolyASM-generated XDP filter");
    assert!(device.details().contains("prog/xdp id"));
    drop(link);
    assert!(!device.details().contains("prog/xdp id"));
    drop(loaded);
    device.remove();
}
