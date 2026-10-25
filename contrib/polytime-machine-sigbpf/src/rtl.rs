//! Signal admission for the emitted scalar RTL invocation.

use crate::{Options, Rule, signal};
mod relations;
#[cfg(unix)]
use std::os::unix::{fs::DirBuilderExt, process::CommandExt};
use std::{
    fmt::{self, Write},
    format, fs, io,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    string::String,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
    vec,
    vec::Vec,
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Bit(u32);

impl fmt::Display for Bit {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 | 1 => write!(output, "1'b{}", self.0),
            node => write!(output, "n{node}"),
        }
    }
}

fn circuit_image(circuit: signal::Circuit<'_>) -> Option<Vec<u8>> {
    let mut live = Vec::new();
    live.try_reserve_exact(circuit.node_count()).ok()?;
    live.resize(circuit.node_count(), false);
    for &node in circuit.outputs() {
        live[node as usize] = true;
    }
    for node in (2..live.len()).rev() {
        if live[node] {
            let (_, low, high) = circuit.gate(node)?;
            live[low as usize] = true;
            live[high as usize] = true;
        }
    }
    let count = live[2..].iter().filter(|&&used| used).count();
    let capacity = count.checked_mul(128)?.checked_add(4096)?;
    let mut design = String::new();
    design.try_reserve_exact(capacity).ok()?;
    design.push_str(
        "module polytime_top(\n\
         input wire clk, rst, start,\n\
         input wire [31:0] record,\n\
         input wire [2047:0] arguments,\n\
         output reg done, trapped,\n\
         output reg [63:0] status,\n\
         output wire mem_read, mem_write, host_request,\n\
         input wire [63:0] mem_rdata, host_answer,\n\
         input wire host_ready);\n\
         reg [319:0] captured;\n\
         assign mem_read = 1'b0;\n\
         assign mem_write = 1'b0;\n\
         assign host_request = 1'b0;\n",
    );
    for (node, &used) in live.iter().enumerate().skip(2) {
        if used {
            let (variable, low, high) = circuit.gate(node)?;
            let input = (variable % 5) * 64 + variable / 5;
            writeln!(
                design,
                "wire n{node} = captured[{input}] ? {} : {};",
                Bit(high),
                Bit(low)
            )
            .ok()?;
        }
    }
    design.push_str("wire [63:0] transition = {");
    for (index, &node) in circuit.outputs().iter().rev().enumerate() {
        if index != 0 {
            design.push(',');
        }
        write!(design, "{}", Bit(node)).ok()?;
    }
    design.push_str(
        "};\n\
         always @(posedge clk) begin\n\
         if (rst) begin\n\
         captured <= arguments[319:0];\n\
         done <= 1'b0;\n\
         trapped <= (record != 32'd0);\n\
         status <= 64'b0;\n\
         end else if (start && !done) begin\n\
         status <= transition;\n\
         done <= 1'b1;\n\
         end\n\
         end\n\
         endmodule\n",
    );
    Some(design.into_bytes())
}

pub fn synthesize(
    image: &[u8],
    rules: &[Rule],
    options: Options,
) -> Result<Vec<u8>, crate::Outcome> {
    let mut design = None;
    let outcome = signal::synthesize_with(
        image,
        rules,
        options,
        &crate::Heap,
        &mut |circuit| {
            design = circuit_image(circuit);
            design.is_some()
        },
    );
    if outcome.status == 0 {
        Ok(design.unwrap())
    } else {
        Err(outcome)
    }
}

#[derive(Copy, Clone, Debug, clap::ValueEnum)]
pub enum Mapping {
    Rtl,
    Logic,
    #[value(name = "xc7")]
    Xilinx7,
}

#[derive(Debug)]
pub struct Outcome {
    /// 0 established through induction, 1 reachable counterexample,
    /// 3 analysis limit, 4 tool or input error.
    pub status: u32,
    pub cycles: u32,
    pub log: String,
    pub counterexample: Option<String>,
}

#[derive(Debug)]
pub struct BoundedOutcome {
    /// 0 holds within the requested interval, 1 reachable counterexample,
    /// 3 analysis limit, 4 tool or input error.
    pub status: u32,
    pub cycles: u32,
    pub log: String,
    pub counterexample: Option<String>,
}

#[derive(Copy, Clone)]
enum Horizon {
    Inductive,
    Bounded,
}

const INDUCTION_STEPS: u32 = 16;

struct Workspace(PathBuf);

impl Workspace {
    fn create(scratch: &Path) -> io::Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        loop {
            let serial = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = scratch
                .join(format!("sigbpf-rtl-{}-{serial}", std::process::id()));
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn equivalent(
    scratch: &Path,
    reference: &[u8],
    record: u32,
    candidate: &[u8],
    cycles: u32,
    mapping: Mapping,
) -> io::Result<Outcome> {
    if !(3..=4096).contains(&cycles) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RTL invocation bound must be in 3..=4096",
        ));
    }
    let workspace = Workspace::create(scratch)?;
    fs::write(workspace.0.join("reference.v"), reference)?;
    fs::write(workspace.0.join("candidate.v"), candidate)?;
    let relation = r#"
module sigbpf_relation(input clk, input rst, input [319:0] arguments,
                      output correct, output settled);
    reg fault;
    wire left_done, right_done, left_trapped, right_trapped;
    wire left_read, left_write, left_host, right_read, right_write, right_host;
    wire [63:0] left_status, right_status;
    wire effect = left_trapped | right_trapped | left_read | left_write |
                  left_host | right_read | right_write | right_host;
    always @(posedge clk) begin
        if (rst) fault <= 0;
        else fault <= fault | effect;
    end
    sigbpf_reference left(.clk(clk), .rst(rst), .start(1'b1), .record(RECORD),
        .arguments({1728'b0, arguments}), .done(left_done), .trapped(left_trapped),
        .status(left_status), .mem_read(left_read), .mem_write(left_write),
        .host_request(left_host), .mem_rdata(64'b0),
        .host_ready(1'b0), .host_answer(64'b0));
    sigbpf_candidate right(.clk(clk), .rst(rst), .start(1'b1), .record(32'd0),
        .arguments({1728'b0, arguments}), .done(right_done), .trapped(right_trapped),
        .status(right_status), .mem_read(right_read), .mem_write(right_write),
        .host_request(right_host), .mem_rdata(64'b0),
        .host_ready(1'b0), .host_answer(64'b0));
    assign correct = !fault && !effect &&
                     (!(left_done && right_done) || left_status == right_status);
    assign settled = left_done && right_done && correct;
endmodule
"#
    .replace("RECORD", &format!("32'd{record}"));
    fs::write(workspace.0.join("relation.v"), relation)?;
    analyze(
        workspace,
        "read_verilog -sv reference.v\nrename polytime_top sigbpf_reference\n\
         read_verilog -sv candidate.v\nrename polytime_top sigbpf_candidate\n\
         read_verilog -sv relation.v\n",
        cycles,
        mapping,
    )
}

/// Applies the same masked conditions and XOR projections as the eBPF
/// signal engine to one selected RTL record following reset, writing the
/// analysis scripts under `scratch`.
pub fn admit(
    scratch: &Path,
    image: &[u8],
    record: u32,
    rules: &[Rule],
    cycles: u32,
    mapping: Mapping,
) -> io::Result<Outcome> {
    if !(3..=4096).contains(&cycles) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RTL invocation bound must be in 3..=4096",
        ));
    }
    if rules.is_empty() || rules.len() > 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RTL signal relation count must be in 1..=64",
        ));
    }
    let mut relations = Vec::with_capacity(rules.len());
    for rule in rules {
        let condition_count =
            usize::try_from(rule.condition_count).unwrap_or(usize::MAX);
        let projection_count =
            usize::try_from(rule.projection_count).unwrap_or(usize::MAX);
        if condition_count > 4 || !(1..=4).contains(&projection_count) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "signal term count exceeds its declaration",
            ));
        }
        let mut conditions = vec![String::from("1'b1")];
        for condition in &rule.conditions[..condition_count] {
            if condition.argument >= 5
                || condition.reserved != 0
                || condition.value & !condition.mask != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid signal condition",
                ));
            }
            conditions.push(format!(
                "((captured[{} +: 64] & 64'h{:016x}) == 64'h{:016x})",
                condition.argument * 64,
                condition.mask,
                condition.value
            ));
        }
        let mut projections = Vec::with_capacity(projection_count);
        for projection in &rule.projections[..projection_count] {
            if projection.value > 5 || projection.shift >= 64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid signal projection",
                ));
            }
            let value = if projection.value == 5 {
                String::from("status")
            } else {
                format!("captured[{} +: 64]", projection.value * 64)
            };
            projections.push(format!(
                "(({value} >> {}) & 64'h{:016x})",
                projection.shift, projection.mask
            ));
        }
        relations.push(format!(
            "(!({}) || (({}) == 64'h{:016x}))",
            conditions.join(" && "),
            projections.join(" ^ "),
            rule.expected
        ));
    }
    let workspace = Workspace::create(scratch)?;
    fs::write(workspace.0.join("design.v"), image)?;
    let relation = r#"
module sigbpf_relation(input clk, input rst, input [319:0] arguments,
                      output correct, output settled);
    reg [319:0] captured;
    reg fault;
    wire done, trapped, mem_read, mem_write, host_request;
    wire [63:0] status;
    always @(posedge clk) begin
        if (rst) begin captured <= arguments; fault <= 0; end
        else fault <= fault | trapped | mem_read | mem_write | host_request;
    end
    polytime_top dut(.clk(clk), .rst(rst), .start(1'b1), .record(RECORD),
        .arguments({1728'b0, arguments}), .done(done), .trapped(trapped),
        .status(status), .mem_read(mem_read), .mem_write(mem_write),
        .host_request(host_request), .mem_rdata(64'b0),
        .host_ready(1'b0), .host_answer(64'b0));
    assign correct = !fault && !trapped && !mem_read && !mem_write &&
                     !host_request && (!done || (RELATIONS));
    assign settled = done && correct;
endmodule
"#
    .replace("RECORD", &format!("32'd{record}"))
    .replace("RELATIONS", &relations.join(" && "));
    fs::write(workspace.0.join("relation.v"), relation)?;
    analyze(
        workspace,
        "read_verilog -sv design.v relation.v\n",
        cycles,
        mapping,
    )
}

/// Establishes the assertions in an original HDL module, including its
/// initial state and assumptions. Clock inputs remain independent symbolic
/// inputs; the transition relation samples their edges explicitly.
pub fn assertions(
    scratch: &Path,
    image: &[u8],
    top: &str,
    cycles: u32,
    mapping: Mapping,
) -> io::Result<Outcome> {
    assertions_in(
        scratch,
        image,
        top,
        cycles,
        mapping,
        &AssertionEnvironment::default(),
    )
}

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub enum SourceMode {
    Verilog,
    SystemVerilog,
    Rtlil,
    #[default]
    Formal,
}

#[derive(Copy, Clone, Debug, Default, clap::ValueEnum)]
pub enum InputDomain {
    #[default]
    Defined,
    FourState,
    Binary,
}

#[derive(Default)]
pub struct AssertionEnvironment<'a> {
    pub source_mode: SourceMode,
    /// Advance every sequential element once per transition and sample
    /// asynchronous controls at that boundary. The default instead samples
    /// independent clock edges and asynchronous controls together.
    pub synchronous: bool,
    /// Initial transitions preceding the assertion's observation interval.
    pub warmup: u32,
    /// Input values restricted to the initial transitions. Induction leaves
    /// these inputs unrestricted after the observation interval begins.
    pub initial_inputs: &'a [(u32, &'a str, u64)],
    /// Interpret explicitly instantiated Yosys internal cells.
    pub internal_cells: bool,
    /// Preserve undefined power-up bits in the initial-state model.
    pub undefined_initial: bool,
    pub zero_initial: bool,
    pub input_domain: InputDomain,
    pub ignore_assumptions: bool,
    pub relations: &'a [SignalRelation<'a>],
    /// Signal equations imposed at every transition. An initial input value
    /// overrides the equation's corresponding left-hand bits at that step.
    pub constraints: &'a [SignalRelation<'a>],
    pub replace_assertions: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct SignalRelation<'a> {
    pub left: &'a str,
    pub right: &'a str,
}

fn frontend(environment: &AssertionEnvironment<'_>) -> &'static str {
    match (environment.source_mode, environment.internal_cells) {
        (SourceMode::Rtlil, _) => "read_rtlil design.v\n",
        (SourceMode::Verilog, false) => "read_verilog design.v\n",
        (SourceMode::Verilog, true) => "read_verilog -icells design.v\n",
        (SourceMode::SystemVerilog, false) => "read_verilog -sv design.v\n",
        (SourceMode::SystemVerilog, true) => {
            "read_verilog -sv -icells design.v\n"
        }
        (SourceMode::Formal, false) => "read_verilog -formal -sv design.v\n",
        (SourceMode::Formal, true) => {
            "read_verilog -formal -sv -icells design.v\n"
        }
    }
}

fn clock_lowering(environment: &AssertionEnvironment<'_>) -> &'static str {
    if environment.synchronous {
        "async2sync\n"
    } else {
        "clk2fflogic\n"
    }
}

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().enumerate().all(|(index, byte)| {
            byte == b'_'
                || byte.is_ascii_alphabetic()
                || (index != 0 && byte.is_ascii_digit())
        })
}

pub fn assertions_in(
    scratch: &Path,
    image: &[u8],
    top: &str,
    cycles: u32,
    mapping: Mapping,
    environment: &AssertionEnvironment<'_>,
) -> io::Result<Outcome> {
    assertions_from(
        scratch,
        image,
        frontend(environment),
        top,
        cycles,
        Some(mapping),
        environment,
    )
}

pub fn netlist_assertions(
    scratch: &Path,
    image: &[u8],
    cycles: u32,
    mapping: Mapping,
    environment: &AssertionEnvironment<'_>,
) -> io::Result<Outcome> {
    assertions_from(
        scratch,
        image,
        "read_rtlil design.v\nselect -assert-mod-count 1 %\nhierarchy -auto-top\nrename -top sigbpf_input\n",
        "sigbpf_input",
        cycles,
        Some(mapping),
        environment,
    )
}

pub fn netlist_bounds(
    scratch: &Path,
    image: &[u8],
    cycles: u32,
    mapping: Mapping,
    environment: &AssertionEnvironment<'_>,
) -> io::Result<BoundedOutcome> {
    let outcome = assertions_with(
        scratch,
        image,
        "read_rtlil design.v\nselect -assert-mod-count 1 %\nhierarchy -auto-top\nrename -top sigbpf_input\n",
        "sigbpf_input",
        cycles,
        Some(mapping),
        environment,
        Horizon::Bounded,
    )?;
    Ok(BoundedOutcome {
        status: outcome.status,
        cycles: outcome.cycles,
        log: outcome.log,
        counterexample: outcome.counterexample,
    })
}

pub struct ModulePair<'a> {
    pub reference: &'a str,
    pub candidate: &'a str,
    /// Also compare named internal signals shared by both modules. These
    /// become outputs while retaining their original drivers and state.
    pub shared_outputs: bool,
    /// Expose flip-flop state and update connections as ports, comparing the
    /// transition functions with corresponding state supplied by the caller.
    pub state_ports: bool,
}

pub fn module_equivalence(
    scratch: &Path,
    image: &[u8],
    modules: ModulePair<'_>,
    cycles: u32,
    mapping: Mapping,
    environment: &AssertionEnvironment<'_>,
) -> io::Result<Outcome> {
    if !environment.relations.is_empty()
        || !environment.constraints.is_empty()
        || environment.replace_assertions
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "module equivalence requires every output relation",
        ));
    }
    let ModulePair {
        reference,
        candidate,
        shared_outputs,
        state_ports,
    } = modules;
    if !identifier(reference)
        || !identifier(candidate)
        || reference == candidate
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HDL equivalence requires two distinct module identifiers",
        ));
    }
    let mut preparation = String::from(frontend(environment));
    preparation.push_str("proc\nopt\n");
    if shared_outputs || state_ports {
        writeln!(
            preparation,
            "expose {}{} {reference} {candidate}",
            if shared_outputs { "-shared " } else { "" },
            if state_ports { "-evert-dff" } else { "" }
        )
        .unwrap();
    }
    writeln!(
        preparation,
        "miter -equiv -make_assert -make_outputs {reference} {candidate} sigbpf_equivalence"
    )
    .unwrap();
    assertions_from(
        scratch,
        image,
        &preparation,
        "sigbpf_equivalence",
        cycles,
        Some(mapping),
        environment,
    )
}

/// Compare every output of the original design with its mapped implementation.
/// The reference is retained before synthesis; both sides share the same input
/// signals, clock interpretation and power-up model.
pub fn mapped_equivalence(
    scratch: &Path,
    image: &[u8],
    top: &str,
    cycles: u32,
    mapping: Mapping,
    environment: &AssertionEnvironment<'_>,
) -> io::Result<Outcome> {
    let mut preparation = mapping_pair(top, mapping, environment)?;
    preparation.push_str(
        "miter -equiv -make_assert -make_outputs sigbpf_reference sigbpf_candidate sigbpf_equivalence\n",
    );
    assertions_from(
        scratch,
        image,
        &preparation,
        "sigbpf_equivalence",
        cycles,
        None,
        environment,
    )
}

fn mapping_pair(
    top: &str,
    mapping: Mapping,
    environment: &AssertionEnvironment<'_>,
) -> io::Result<String> {
    if !identifier(top)
        || !environment.relations.is_empty()
        || !environment.constraints.is_empty()
        || environment.replace_assertions
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HDL mapping requires a module identifier",
        ));
    }
    Ok(format!(
        "{}hierarchy -check -top {top}\nproc\nflatten\ndesign -save sigbpf_original\n{}design -stash sigbpf_mapped\ndesign -import sigbpf_original -as sigbpf_reference\ndesign -import sigbpf_mapped -as sigbpf_candidate\n",
        frontend(environment),
        mapped(mapping, top)
    ))
}

/// Establishes preservation of corresponding state through a mapping. This
/// uses the same conditional relation as Yosys equiv_opt: matched observation
/// points stay matched after an inductive window. Initial-state reachability
/// remains a separate obligation handled by mapped_equivalence.
pub fn mapped_preservation(
    scratch: &Path,
    image: &[u8],
    top: &str,
    cycles: u32,
    mapping: Mapping,
    environment: &AssertionEnvironment<'_>,
) -> io::Result<Outcome> {
    if !(1..=4096).contains(&cycles)
        || environment.warmup != 0
        || !environment.initial_inputs.is_empty()
        || environment.zero_initial
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "state preservation requires an unrestricted inductive interval",
        ));
    }
    let mut preparation = mapping_pair(top, mapping, environment)?;
    preparation.push_str("memory_map\ndffunmap\n");
    preparation.push_str(clock_lowering(environment));
    preparation.push_str(
        "equiv_make sigbpf_reference sigbpf_candidate sigbpf_equivalence\nhierarchy -check -top sigbpf_equivalence\nflatten\nselect -assert-any t:$equiv\n",
    );
    let undefined = if environment.undefined_initial
        || matches!(environment.input_domain, InputDomain::FourState)
    {
        " -undef"
    } else {
        ""
    };
    write!(
        preparation,
        "equiv_induct{undefined} -seq {cycles}\nequiv_status -assert\ntee -q -o preservation.complete log preservation\n"
    )
    .unwrap();
    let workspace = Workspace::create(scratch)?;
    fs::write(workspace.0.join("design.v"), image)?;
    run_analysis(&workspace, "preservation", &preparation, cycles, true)
}

fn assertions_from(
    scratch: &Path,
    image: &[u8],
    preparation: &str,
    top: &str,
    cycles: u32,
    mapping: Option<Mapping>,
    environment: &AssertionEnvironment<'_>,
) -> io::Result<Outcome> {
    assertions_with(
        scratch,
        image,
        preparation,
        top,
        cycles,
        mapping,
        environment,
        Horizon::Inductive,
    )
}

fn assertions_with(
    scratch: &Path,
    image: &[u8],
    preparation: &str,
    top: &str,
    cycles: u32,
    mapping: Option<Mapping>,
    environment: &AssertionEnvironment<'_>,
    horizon: Horizon,
) -> io::Result<Outcome> {
    let inductive = matches!(horizon, Horizon::Inductive);
    if cycles > 4096
        || cycles == 0 && (inductive || environment.warmup != 0)
        || !identifier(top)
        || environment.warmup > 4096
        || environment.initial_inputs.len() > 4096
        || environment.relations.len() > 4096
        || environment.constraints.len() > 4096
        || (environment.replace_assertions && environment.relations.is_empty())
        || (environment.undefined_initial && environment.zero_initial)
        || (environment.undefined_initial
            && matches!(environment.input_domain, InputDomain::Binary))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HDL module, transition bound or initial input count",
        ));
    }
    let mut ports = String::new();
    let mut initial = String::new();
    let mut constraints = String::new();
    let mut assignments = std::collections::BTreeSet::new();
    for &(step, input, value) in environment.initial_inputs {
        if step == 0
            || step > environment.warmup + if inductive { 0 } else { cycles }
            || !identifier(input)
            || !assignments.insert((step, input))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "initial input requires a unique port and initial transition",
            ));
        }
        writeln!(ports, "select -assert-count 1 i:{input}").unwrap();
        write!(initial, " -set-at {step} {input} {value}").unwrap();
    }
    let workspace = Workspace::create(scratch)?;
    fs::write(workspace.0.join("design.v"), image)?;
    let clocks = clock_lowering(environment);
    let guard = if environment.relations.is_empty() {
        "select -assert-any t:$assert t:$check r:FLAVOR=assert %i %u\n"
    } else {
        ""
    };
    let mut prefix = format!(
        "{preparation}hierarchy -check -top {top}\nproc\nflatten\n{guard}{ports}{}dffunmap\n{clocks}opt_clean\n",
        match mapping {
            None | Some(Mapping::Rtl) => String::from("memory_map\n"),
            Some(mapping) => mapped(mapping, top),
        }
    );
    let encoded = !matches!(environment.input_domain, InputDomain::Binary)
        && matches!(mapping, Some(Mapping::Logic | Mapping::Xilinx7));
    let mut normalization_log = String::new();
    if encoded
        || !environment.relations.is_empty()
        || !environment.constraints.is_empty()
    {
        let property_policy = if environment.replace_assertions {
            "chformal -assert -remove\n"
        } else {
            ""
        };
        let normalization = format!(
            "{preparation}hierarchy -check -top {top}\nproc\nflatten\n{guard}{ports}memory_map\ndffunmap\n{clocks}formalff -clk2ff\n{property_policy}write_json normalized.json\ntee -q -o normalize.complete log normalize\n"
        );
        let outcome = run_analysis(
            &workspace,
            "normalize",
            &normalization,
            cycles,
            false,
        )?;
        if outcome.status != 0 {
            return Ok(outcome);
        }
        normalization_log = outcome.log;
        let mut overrides = String::new();
        if !environment.relations.is_empty()
            || !environment.constraints.is_empty()
        {
            (constraints, overrides) = relations::apply(
                &workspace.0.join("normalized.json"),
                top,
                environment,
                encoded,
            )?;
            writeln!(
                normalization_log,
                "signal_relations={:?} signal_constraints={:?} replace_assertions={}",
                environment.relations, environment.constraints, environment.replace_assertions
            )
            .unwrap();
        }
        if encoded {
            let (constraints, description) =
                encode_four_state(&workspace, top, environment)?;
            initial = constraints;
            normalization_log.push_str(&description);
            normalization_log.push('\n');
            let defined =
                if matches!(environment.input_domain, InputDomain::Defined) {
                    " -assume-def-inputs"
                } else {
                    ""
                };
            prefix = format!(
                "read_json encoded.json\nrename -enumerate\nxprop -formal -split-ports{defined}\n{}dffunmap\n{clocks}opt_clean\n",
                mapped(mapping.unwrap(), top)
            );
        } else {
            let mapping = match mapping {
                None | Some(Mapping::Rtl) => String::new(),
                Some(mapping) => mapped(mapping, top),
            };
            prefix = format!(
                "read_json normalized.json\nrename -enumerate\n{mapping}dffunmap\n{clocks}opt_clean\n"
            );
        }
        initial.push_str(&overrides);
    }
    let initial_state = if encoded {
        ""
    } else if environment.undefined_initial {
        " -set-init-undef"
    } else if environment.zero_initial {
        " -set-init-zero"
    } else {
        ""
    };
    let inputs = match if encoded {
        InputDomain::Defined
    } else {
        environment.input_domain
    } {
        InputDomain::Defined => "-set-def-inputs",
        InputDomain::FourState => "-enable_undef",
        InputDomain::Binary => "",
    };
    let assumes = if environment.ignore_assumptions {
        ""
    } else {
        "-set-assumes"
    };
    let interval = environment.warmup
        + cycles
        + if inductive { INDUCTION_STEPS } else { 0 };
    let sequence = if interval == 0 {
        String::new()
    } else {
        format!(" -seq {interval} -prove-skip {}", environment.warmup)
    };
    let base = format!(
        "sat{sequence} {inputs} {assumes} -prove-asserts{constraints}{initial}{initial_state}"
    );
    let induction = format!(
        "sat -tempinduct-inductonly -maxsteps {INDUCTION_STEPS} {inputs} {assumes} -prove-asserts{constraints}"
    );
    let mut steps = vec![("assertions", base, false)];
    if inductive {
        steps.push(("induction", induction, true));
    }
    let mut outcome = analyze_steps(workspace, &prefix, cycles, &steps)?;
    writeln!(
        normalization_log,
        "assertion_scope={} warmup={} cycles={cycles}",
        if inductive { "inductive" } else { "bounded" },
        environment.warmup
    )
    .unwrap();
    normalization_log.push_str(&outcome.log);
    outcome.log = normalization_log;
    Ok(outcome)
}

fn encode_four_state(
    workspace: &Workspace,
    top: &str,
    environment: &AssertionEnvironment<'_>,
) -> io::Result<(String, String)> {
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    fn malformed() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "normalized RTL cell or signal",
        )
    }
    struct Builder<'a> {
        module: &'a mut Value,
        prefix: String,
        bit: u64,
        name: u64,
    }
    impl Builder<'_> {
        fn name(&mut self) -> String {
            let name = format!("{}_{}", self.prefix, self.name);
            self.name += 1;
            name
        }

        fn wire(
            &mut self,
            width: usize,
            initial: bool,
        ) -> io::Result<Vec<Value>> {
            let end =
                self.bit.checked_add(width as u64).ok_or_else(malformed)?;
            let bits = (self.bit..end).map(Value::from).collect::<Vec<_>>();
            self.bit = end;
            let name = self.name();
            self.module["netnames"][&name] = json!({"hide_name":1,"bits":bits,
                "attributes":if initial {json!({"init":"0".repeat(width)})}else{json!({})}});
            Ok(bits)
        }

        fn cell(&mut self, kind: &str, parameters: Value, connections: Value) {
            let name = self.name();
            self.module["cells"][&name] = json!({"hide_name":1,"type":kind,"parameters":parameters,
                "attributes":{},"connections":connections});
        }

        fn unary(&mut self, kind: &str, a: &[Value], y: &[Value]) {
            self.cell(
                kind,
                json!({"A_SIGNED":0,"A_WIDTH":a.len(),"Y_WIDTH":y.len()}),
                json!({"A":a,"Y":y}),
            );
        }

        fn binary(
            &mut self,
            kind: &str,
            a: &[Value],
            b: &[Value],
            y: &[Value],
        ) {
            self.cell(
                kind,
                json!({"A_SIGNED":0,"B_SIGNED":0,"A_WIDTH":a.len(),"B_WIDTH":b.len(),"Y_WIDTH":y.len()}),
                json!({"A":a,"B":b,"Y":y}),
            );
        }

        fn alu(&mut self, cell: &Value) -> io::Result<()> {
            let port = |name: &str| {
                cell["connections"][name]
                    .as_array()
                    .filter(|bits| !bits.is_empty() && bits.len() <= 1 << 20)
                    .ok_or_else(malformed)
            };
            let parameter = |name: &str| {
                cell["parameters"][name]
                    .as_str()
                    .and_then(|bits| u64::from_str_radix(bits, 2).ok())
                    .ok_or_else(malformed)
            };
            let (a, b, ci, bi) =
                (port("A")?, port("B")?, port("CI")?, port("BI")?);
            let (x, y, co) = (port("X")?, port("Y")?, port("CO")?);
            let width = y.len();
            if ci.len() != 1
                || bi.len() != 1
                || x.len() != width
                || co.len() != width
                || parameter("A_WIDTH")? != a.len() as u64
                || parameter("B_WIDTH")? != b.len() as u64
                || parameter("Y_WIDTH")? != width as u64
            {
                return Err(malformed());
            }
            let signed =
                parameter("A_SIGNED")? != 0 && parameter("B_SIGNED")? != 0;
            let extend = |bits: &[Value]| {
                let mut output = bits.to_vec();
                output.resize(
                    width,
                    if signed {
                        bits[bits.len() - 1].clone()
                    } else {
                        json!("0")
                    },
                );
                output
            };
            let aa = extend(a);
            let bb = extend(b);
            let inverted = self.wire(width, false)?;
            self.binary("$xor", &bb, &vec![bi[0].clone(); width], &inverted);
            self.binary("$xor", &aa, &inverted, x);

            // Preserve the native cell's whole-result X rule, including operand
            // bits above Y_WIDTH. X itself retains bitwise propagation.
            let inputs = a
                .iter()
                .chain(b)
                .chain(ci)
                .chain(bi)
                .cloned()
                .collect::<Vec<_>>();
            let parity = self.wire(1, false)?;
            let poison = self.wire(1, false)?;
            self.unary("$reduce_xor", &inputs, &parity);
            self.binary("$xor", &parity, &parity, &poison);
            let poison = vec![poison[0].clone(); width];
            let partial = self.wire(width, false)?;
            let sum = self.wire(width, false)?;
            self.binary("$add", &aa, &inverted, &partial);
            self.binary("$add", &partial, ci, &sum);
            self.binary("$xor", &sum, &poison, y);

            let generate = self.wire(width, false)?;
            let propagate = self.wire(width, false)?;
            let complement = self.wire(width, false)?;
            let carried = self.wire(width, false)?;
            let carry = self.wire(width, false)?;
            self.binary("$and", &aa, &inverted, &generate);
            self.binary("$or", &aa, &inverted, &propagate);
            self.unary("$not", &sum, &complement);
            self.binary("$and", &propagate, &complement, &carried);
            self.binary("$or", &generate, &carried, &carry);
            self.binary("$xor", &carry, &poison, co);
            Ok(())
        }
    }
    let bytes = fs::read(workspace.0.join("normalized.json"))?;
    let mut design: Value =
        serde_json::from_slice(&bytes).map_err(|_| malformed())?;
    let module = design["modules"].get_mut(top).ok_or_else(malformed)?;
    let names = module["netnames"].as_object().ok_or_else(malformed)?;
    let mut maximum = 1u64;
    let mut initial = BTreeMap::new();
    for wire in names.values() {
        let bits = wire["bits"].as_array().ok_or_else(malformed)?;
        let value = wire["attributes"]["init"].as_str();
        if value.is_some_and(|value| value.len() != bits.len()) {
            return Err(malformed());
        }
        for (index, bit) in bits.iter().enumerate() {
            if let Some(bit) = bit.as_u64() {
                maximum = maximum.max(bit);
                if let Some(value) = value {
                    let value = value.as_bytes()[value.len() - index - 1];
                    if matches!(value, b'0' | b'1')
                        && initial
                            .insert(bit, value)
                            .is_some_and(|previous| previous != value)
                    {
                        return Err(malformed());
                    }
                }
            }
        }
    }
    let cells = module["cells"].as_object().ok_or_else(malformed)?.clone();
    for cell in cells.values() {
        for port in cell["connections"]
            .as_object()
            .ok_or_else(malformed)?
            .values()
        {
            for bit in port.as_array().ok_or_else(malformed)? {
                maximum = maximum.max(bit.as_u64().unwrap_or(0));
            }
        }
    }
    let mut serial = 0u64;
    let prefix = loop {
        let prefix = format!("sigbpf_encoding_{serial}");
        if ["netnames", "ports", "cells"].iter().all(|section| {
            module[*section].as_object().is_some_and(|entries| {
                entries.keys().all(|name| !name.starts_with(&prefix))
            })
        }) {
            break prefix;
        }
        serial += 1;
    };
    let mut build = Builder {
        module,
        prefix,
        bit: maximum.checked_add(1).ok_or_else(malformed)?,
        name: 0,
    };
    let mut ports = BTreeMap::new();
    let original_ports = build.module["ports"]
        .as_object()
        .ok_or_else(malformed)?
        .clone();
    for (original, port) in original_ports {
        if port["direction"] != "input" {
            continue;
        }
        let name = build.name();
        build.module["ports"]
            .as_object_mut()
            .ok_or_else(malformed)?
            .remove(&original);
        build.module["ports"][&name] = port.clone();
        build.module["netnames"][&name] =
            json!({"hide_name":0,"bits":port["bits"],"attributes":{}});
        ports.insert(original, name);
    }
    let mut replaced = BTreeSet::new();
    let mut initstate: Option<Vec<Value>> = None;
    for (name, cell) in &cells {
        if cell["type"] == "$alu" {
            build.alu(cell)?;
            build.module["cells"]
                .as_object_mut()
                .ok_or_else(malformed)?
                .remove(name);
        }
        if cell["type"] == "$ff" {
            let q =
                cell["connections"]["Q"].as_array().ok_or_else(malformed)?;
            if q.is_empty() {
                return Err(malformed());
            }
            let width = q.len();
            let state = build.wire(width, true)?;
            build.module["cells"][name]["connections"]["Q"] = json!(state);
            let start = if let Some(start) = &initstate {
                start.clone()
            } else {
                let start = build.wire(1, false)?;
                build.cell("$initstate", json!({}), json!({"Y":start}));
                initstate = Some(start.clone());
                start
            };
            let mut data = Vec::new();
            let mut mask = Vec::new();
            let mut arbitrary: Option<Vec<Value>> = None;
            for bit in q {
                let bit = bit.as_u64().ok_or_else(malformed)?;
                if !replaced.insert(bit) {
                    return Err(malformed());
                }
                if let Some(value) = initial.get(&bit) {
                    data.push(json!(if *value == b'1' { "1" } else { "0" }));
                    mask.push(json!("0"));
                } else if environment.undefined_initial {
                    data.push(json!("0"));
                    mask.push(json!("1"));
                } else if environment.zero_initial {
                    data.push(json!("0"));
                    mask.push(json!("0"));
                } else {
                    if arbitrary.is_none() {
                        let count =
                            width.checked_mul(2).ok_or_else(malformed)?;
                        let bits = build.wire(count, false)?;
                        build.cell(
                            "$anyconst",
                            json!({"WIDTH":format!("{count:032b}")}),
                            json!({"Y":bits}),
                        );
                        arbitrary = Some(bits);
                    }
                    let bits = arbitrary.as_ref().unwrap();
                    data.push(bits[data.len()].clone());
                    mask.push(bits[width + mask.len()].clone());
                }
            }
            let decoded = build.wire(width, false)?;
            let parameters = json!({"WIDTH":format!("{width:032b}")});
            build.cell("$bwmux", parameters.clone(), json!({"A":data,"B":vec![json!("x");width],"S":mask,"Y":decoded}));
            build.cell(
                "$mux",
                parameters,
                json!({"A":state,"B":decoded,"S":start,"Y":q}),
            );
        }
        if matches!(
            cell["type"].as_str(),
            Some("$assert" | "$assume" | "$cover")
        ) {
            for port in ["A", "EN"] {
                let value = cell["connections"][port]
                    .as_array()
                    .ok_or_else(malformed)?;
                if value.len() != 1 {
                    return Err(malformed());
                }
                let output = build.wire(1, false)?;
                build.cell("$eqx",json!({"A_WIDTH":"00000000000000000000000000000001","B_WIDTH":"00000000000000000000000000000001",
                    "Y_WIDTH":"00000000000000000000000000000001","A_SIGNED":"00000000000000000000000000000000","B_SIGNED":"00000000000000000000000000000000"}),
                    json!({"A":value,"B":["1"],"Y":output}));
                build.module["cells"][name]["connections"][port] =
                    json!(output);
            }
        }
    }
    for wire in build.module["netnames"]
        .as_object_mut()
        .ok_or_else(malformed)?
        .values_mut()
    {
        let Some(value) = wire["attributes"]["init"].as_str() else {
            continue;
        };
        let mut value = value.as_bytes().to_vec();
        let width = value.len();
        for (index, bit) in wire["bits"]
            .as_array()
            .ok_or_else(malformed)?
            .iter()
            .enumerate()
        {
            if bit.as_u64().is_some_and(|bit| replaced.contains(&bit)) {
                value[width - index - 1] = b'x';
            }
        }
        if value.iter().all(|&byte| byte == b'x') {
            wire["attributes"]
                .as_object_mut()
                .ok_or_else(malformed)?
                .remove("init");
        } else {
            wire["attributes"]["init"] =
                json!(String::from_utf8(value).map_err(|_| malformed())?);
        }
    }
    let mut constraints = String::new();
    for &(step, input, value) in environment.initial_inputs {
        let name = ports.get(input).ok_or_else(malformed)?;
        if matches!(environment.input_domain, InputDomain::Defined) {
            write!(constraints, " -set-at {step} {name} {value}").unwrap();
        } else {
            write!(
                constraints,
                " -set-at {step} {name}_d {value} -set-at {step} {name}_x 0"
            )
            .unwrap();
        }
    }
    fs::write(
        workspace.0.join("encoded.json"),
        serde_json::to_vec(&design).map_err(|_| malformed())?,
    )?;
    Ok((
        constraints,
        format!(
            "{}",
            json!({"four_state_input_ports":ports,"input_domain":format!("{:?}",environment.input_domain),"split_input_ports":matches!(environment.input_domain, InputDomain::FourState),"value_suffix":"_d","undefined_mask_suffix":"_x"})
        ),
    ))
}

fn terminate(child: &mut Child) -> io::Result<ExitStatus> {
    #[cfg(unix)]
    if let Ok(group) = i32::try_from(child.id()) {
        // SAFETY: This live child leads the process group created below.
        // The negative identifier also selects its synthesis subprocesses.
        unsafe { libc::kill(-group, libc::SIGKILL) };
    }
    let _ = child.kill();
    child.wait()
}

fn analyze(
    workspace: Workspace,
    input: &str,
    cycles: u32,
    mapping: Mapping,
) -> io::Result<Outcome> {
    let prefix = format!(
        "{input}{}dffunmap\nopt_clean\n",
        mapped(mapping, "sigbpf_relation")
    );
    let correct = format!(
        "sat -seq {cycles} -set rst 0 -set-at 1 rst 1 -set-def-inputs -prove-skip 1 -prove correct 1"
    );
    let settled = format!(
        "sat -seq {} -set rst 0 -set-at 1 rst 1 -set-def-inputs -prove-skip {} -prove settled 1",
        cycles + INDUCTION_STEPS,
        cycles - 1
    );
    let induction = format!(
        "sat -tempinduct-inductonly -maxsteps {INDUCTION_STEPS} -set rst 0 -set-def-inputs -prove settled 1"
    );
    analyze_steps(
        workspace,
        &prefix,
        cycles,
        &[
            ("correct", correct, false),
            ("settled", settled, false),
            ("induction", induction, true),
        ],
    )
}

fn mapped(mapping: Mapping, top: &str) -> String {
    match mapping {
        Mapping::Rtl => {
            format!("prep -top {top} -flatten\nmemory_map\nopt -full\n")
        }
        Mapping::Logic => format!("synth -top {top} -flatten\n"),
        Mapping::Xilinx7 => {
            format!(
                "synth_xilinx -family xc7 -top {top} -flatten -noiopad -noclkbuf\ntechmap -autoproc -map +/xilinx/cells_sim.v\nflatten\nproc\nmemory_map\nopt -full\ntechmap\nopt -full\nabc -g simple\nopt -full\n"
            )
        }
    }
}

fn analyze_steps(
    workspace: Workspace,
    prefix: &str,
    cycles: u32,
    steps: &[(&str, String, bool)],
) -> io::Result<Outcome> {
    let mut log = String::new();
    for (name, invocation, inductive) in steps {
        let completion = format!("{name}.complete");
        let model = format!("{name}.json");
        let script = format!(
            "{prefix}{invocation} -verify -timeout 60 -show-inputs -show-outputs -dump_json {model}\ntee -q -o {completion} log {name}\n"
        );
        let mut outcome =
            run_analysis(&workspace, name, &script, cycles, *inductive)?;
        log.push_str(&outcome.log);
        if outcome.status != 0 {
            outcome.log = log;
            return Ok(outcome);
        }
    }
    Ok(Outcome {
        status: 0,
        cycles,
        log,
        counterexample: None,
    })
}

fn run_analysis(
    workspace: &Workspace,
    name: &str,
    script: &str,
    cycles: u32,
    inductive: bool,
) -> io::Result<Outcome> {
    fs::write(workspace.0.join("admit.ys"), script)?;
    let engine =
        std::env::var_os("SIGBPF_YOSYS").unwrap_or_else(|| "yosys".into());
    let mut command = Command::new(engine);
    command
        .args(["-Q", "-T", "admit.ys"])
        .current_dir(&workspace.0)
        .stdin(Stdio::null())
        .stdout(fs::File::create(workspace.0.join("stdout"))?)
        .stderr(fs::File::create(workspace.0.join("stderr"))?);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command.spawn()?;
    let started = Instant::now();
    let (exit, expired) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status, false),
            Ok(None) => {}
            Err(error) => {
                let _ = terminate(&mut child);
                return Err(error);
            }
        }
        if started.elapsed() >= Duration::from_secs(180) {
            break (terminate(&mut child)?, true);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let bytes = fs::read(workspace.0.join("stdout"))?;
    let stdout = String::from_utf8_lossy(&bytes);
    let mut log = stdout.into_owned();
    log.push_str(&String::from_utf8_lossy(&fs::read(
        workspace.0.join("stderr"),
    )?));
    let model =
        fs::read_to_string(workspace.0.join(format!("{name}.json"))).ok();
    let completed = fs::read(workspace.0.join(format!("{name}.complete")))
        .is_ok_and(|bytes| bytes == format!("{name}\n").as_bytes());
    let status = if expired {
        3
    } else if exit.success() && completed {
        0
    } else if model.is_some() && inductive {
        3
    } else if model.is_some() {
        1
    } else {
        4
    };
    Ok(Outcome {
        status,
        cycles,
        log,
        counterexample: if inductive { None } else { model },
    })
}
