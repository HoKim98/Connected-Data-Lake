//! Installed toolchains exercise each production device boundary.

#![cfg(feature = "std")]

use ::std::{
    ffi::OsString,
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    vec::Vec,
};

use ::polytime_machine_device::{
    ExternalCommand,
    dpu::{AssembleDpu, DpuTools, LinkDpu, RunDpu, run as run_dpu},
    error::{Error, Tool},
    fpga::{
        BitstreamBuild, IcarusBuild, ProgramFpga, VerilatorLint, VerilogTools,
        VvpRun, YosysSynthesis, build_bitstream, program,
    },
    gpu::{CudaTools, PtxAssemble},
    p4::{
        CompileP4, CompileP4Custom, P4Tools, RunP4Custom, compile_custom,
        run_custom,
    },
    target::{
        ComputeCapability, DpuArchitecture, ExecutionPlace, ExpectedExit,
        FpgaBoard, Identifier, P4Architecture, PtxOptimization,
        VerilogStandard,
    },
};

static DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn create(name: &str) -> Self {
        let serial = DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = ::std::env::temp_dir().join(format!(
            "polytime-machine-device-{name}-{}-{serial}",
            ::std::process::id(),
        ));
        fs::create_dir(&path).expect("the device test directory is created");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

fn command(executable: &str) -> ExternalCommand {
    ExternalCommand {
        executable: PathBuf::from(executable),
        arguments: Vec::new(),
        environment: Vec::new(),
        current_directory: None,
    }
}

#[test]
fn verilog_reaches_simulation_lint_synthesis_and_an_explicit_fpga_boundary() {
    if !["iverilog", "vvp", "verilator", "yosys"]
        .into_iter()
        .all(available)
    {
        return;
    }
    let scratch = Scratch::create("verilog");
    let design = scratch.path("design.v");
    let bench = scratch.path("bench.v");
    fs::write(
        &design,
        "module top(input wire [7:0] lhs, input wire [7:0] rhs, \
         output wire [7:0] answer); assign answer = lhs + rhs; endmodule\n",
    )
    .unwrap();
    fs::write(
        &bench,
        "module testbench; reg [7:0] lhs; reg [7:0] rhs; \
         wire [7:0] answer; top dut(lhs, rhs, answer); initial begin \
         lhs = 19; rhs = 23; #1; if (answer !== 42) $fatal(1); \
         $finish; end endmodule\n",
    )
    .unwrap();
    let tools = VerilogTools::default();
    let image_path = scratch.path("simulation.vvp");
    let image = tools
        .build_icarus(IcarusBuild {
            sources: &[design.clone(), bench],
            output: &image_path,
            standard: VerilogStandard::SystemVerilog2012,
            top: Some(&Identifier::checked("testbench").unwrap()),
        })
        .unwrap();
    tools
        .run_vvp(VvpRun {
            image: &image.artifact,
            arguments: &[],
            expected: ExpectedExit::Success,
        })
        .unwrap();
    tools
        .lint_verilator(VerilatorLint {
            sources: ::core::slice::from_ref(&design),
            top: Some(&Identifier::checked("top").unwrap()),
        })
        .unwrap();

    let netlist_path = scratch.path("zynq.json");
    let synthesis = tools
        .synthesize_yosys(YosysSynthesis {
            sources: ::core::slice::from_ref(&design),
            output: &netlist_path,
            top: &Identifier::checked("top").unwrap(),
            board: FpgaBoard::XilinxZynq7000At100Mhz,
        })
        .unwrap();
    let alveo_path = scratch.path("alveo.json");
    let alveo = tools
        .synthesize_yosys(YosysSynthesis {
            sources: ::core::slice::from_ref(&design),
            output: &alveo_path,
            top: &Identifier::checked("top").unwrap(),
            board: FpgaBoard::XilinxAlveoU250At250Mhz,
        })
        .unwrap();
    assert_eq!(alveo.netlist.board, FpgaBoard::XilinxAlveoU250At250Mhz,);
    let bitstream_path = scratch.path("zynq.bit");
    let bitstream = build_bitstream(BitstreamBuild {
        command: &command("/bin/cp"),
        netlist: &synthesis.netlist,
        output: &bitstream_path,
    })
    .unwrap();
    assert_eq!(bitstream.bitstream.board, FpgaBoard::XilinxZynq7000At100Mhz,);
    let mut programmer_boundary = command("/usr/bin/test");
    programmer_boundary.arguments.push(OsString::from("-s"));
    program(ProgramFpga {
        command: &programmer_boundary,
        bitstream: &bitstream.bitstream,
        expected: ExpectedExit::Success,
    })
    .unwrap();

    let unsupported = tools
        .synthesize_yosys(YosysSynthesis {
            sources: ::core::slice::from_ref(&design),
            output: &scratch.path("agilex.json"),
            top: &Identifier::checked("top").unwrap(),
            board: FpgaBoard::IntelAgilexAt300Mhz,
        })
        .unwrap_err();
    assert!(matches!(
        unsupported,
        Error::UnsupportedTarget {
            tool: Tool::Yosys,
            ..
        }
    ));
}

#[test]
fn ptx_is_assembled_and_absent_cuda_inventory_refuses() {
    if !available("ptxas") {
        return;
    }
    let scratch = Scratch::create("cuda");
    let source = scratch.path("noop.ptx");
    let cubin = scratch.path("noop.cubin");
    fs::write(
        &source,
        ".version 7.0\n.target sm_70\n.address_size 64\n\n\
         .visible .entry noop()\n{\n    ret;\n}\n",
    )
    .unwrap();
    let capability = ComputeCapability::checked(7, 0).unwrap();
    let built = CudaTools::default()
        .assemble(PtxAssemble {
            source: &source,
            output: &cubin,
            capability,
            optimization: PtxOptimization::O3,
            relocatable: false,
        })
        .unwrap();
    assert_eq!(built.module.capability, capability);

    let absent = CudaTools {
        nvidia_smi: PathBuf::from("/no/polytime-nvidia-smi"),
        ptxas: PathBuf::from("ptxas"),
    }
    .devices()
    .unwrap_err();
    assert!(matches!(
        absent,
        Error::ToolUnavailable {
            tool: Tool::NvidiaSmi,
            ..
        }
    ));
}

#[test]
fn dpu_image_runs_in_qemu_and_preserves_the_explicit_bare_metal_boundary() {
    if ![
        "aarch64-linux-gnu-as",
        "aarch64-linux-gnu-ld",
        "qemu-aarch64",
    ]
    .into_iter()
    .all(available)
    {
        return;
    }
    let scratch = Scratch::create("dpu");
    let source = scratch.path("start.s");
    let object = scratch.path("start.o");
    let executable = scratch.path("start");
    fs::write(
        &source,
        ".arch armv8.1-a\n.text\n.globl _start\n.type _start, %function\n\
         _start:\n    mov x0, #0\n    mov x8, #93\n    svc #0\n",
    )
    .unwrap();
    let tools = DpuTools::default();
    let object = tools
        .assemble(AssembleDpu {
            source: &source,
            output: &object,
            architecture: DpuArchitecture::Armv8_1AWithLse,
        })
        .unwrap();
    let executable = tools
        .link(LinkDpu {
            objects: ::core::slice::from_ref(&object.artifact),
            output: &executable,
            entry: &Identifier::checked("_start").unwrap(),
        })
        .unwrap();
    let qemu = run_dpu(RunDpu {
        runner: &command("qemu-aarch64"),
        executable: &executable.artifact,
        arguments: &[],
        place: ExecutionPlace::VirtualMachine,
        expected: ExpectedExit::Success,
    })
    .unwrap();
    assert_eq!(qemu.place, ExecutionPlace::VirtualMachine);
    let mut bare_metal_boundary = command("/usr/bin/test");
    bare_metal_boundary.arguments.push(OsString::from("-s"));
    let bare = run_dpu(RunDpu {
        runner: &bare_metal_boundary,
        executable: &executable.artifact,
        arguments: &[],
        place: ExecutionPlace::BareMetal,
        expected: ExpectedExit::Success,
    })
    .unwrap();
    assert_eq!(bare.place, ExecutionPlace::BareMetal);
}

#[test]
fn p4_custom_artifact_boundary_runs_and_missing_p4c_refuses() {
    let scratch = Scratch::create("p4");
    let source = scratch.path("pipeline.p4");
    let output = scratch.path("pipeline.json");
    fs::write(&source, "// explicit vendor compiler fixture\n").unwrap();
    let built = compile_custom(CompileP4Custom {
        command: &command("/bin/cp"),
        source: &source,
        output: &output,
        architecture: P4Architecture::Bmv2V1Model,
    })
    .unwrap();
    let mut switch_boundary = command("/usr/bin/test");
    switch_boundary.arguments.push(OsString::from("-s"));
    let ran = run_custom(RunP4Custom {
        runner: &switch_boundary,
        pipeline: &built.pipeline,
        arguments: &[],
        place: ExecutionPlace::BareMetal,
        expected: ExpectedExit::Success,
    })
    .unwrap();
    assert_eq!(ran.place, ExecutionPlace::BareMetal);

    let missing_output = scratch.path("missing.json");
    let error = P4Tools {
        compiler: PathBuf::from("/no/polytime-p4c"),
        bmv2: PathBuf::from("/no/polytime-bmv2"),
    }
    .compile(CompileP4 {
        source: &source,
        output: &missing_output,
        architecture: P4Architecture::Bmv2V1Model,
    })
    .unwrap_err();
    assert!(matches!(
        error,
        Error::ToolUnavailable {
            tool: Tool::P4Compiler,
            ..
        }
    ));
}

#[test]
fn unexpected_child_exit_is_never_a_successful_device_run() {
    let error = command("/bin/false")
        .run(Tool::DpuRunner, ExpectedExit::Success)
        .unwrap_err();
    assert!(matches!(
        error,
        Error::ChildFailed {
            tool: Tool::DpuRunner,
            ..
        }
    ));
}
