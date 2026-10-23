//! Signal admission for the emitted scalar RTL invocation.

use crate::Rule;
use std::{
    env, format, fs, io,
    path::{Path, PathBuf},
    process::Command,
    string::String,
    sync::atomic::{AtomicU64, Ordering},
    vec,
    vec::Vec,
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug)]
pub enum Mapping {
    Rtl,
    Logic,
    Xilinx7,
}

#[derive(Debug)]
pub struct Outcome {
    /// 0 established within the invocation bound, 1 counterexample,
    /// 3 analysis limit, 4 tool or input error.
    pub status: u32,
    pub cycles: u32,
    pub log: String,
    pub counterexample: Option<String>,
}

struct Workspace(PathBuf);

impl Workspace {
    fn create() -> io::Result<Self> {
        loop {
            let serial = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir()
                .join(format!("sigbpf-rtl-{}-{serial}", std::process::id()));
            match fs::create_dir(&path) {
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

/// Establishes the holding relation and completion for all defined scalar
/// inputs within `cycles` transitions following reset. The scope is one
/// invocation of the emitted `polytime_top` ABI. Memory and host requests
/// cause rejection in this scalar profile. Mapping preserves this same
/// observation boundary; physical clock and process closure are separate.
pub fn hold(
    image: &Path,
    cycles: u32,
    mapping: Mapping,
) -> io::Result<Outcome> {
    admit(&fs::read(image)?, 0, &[Rule::hold()], cycles, mapping)
}

/// Applies the same masked conditions and XOR projections as the eBPF
/// signal engine to one selected RTL record following reset.
pub fn admit(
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
        if rule.condition_count > 4 || !(1..=4).contains(&rule.projection_count)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "signal term count exceeds its declaration",
            ));
        }
        let mut conditions = vec![String::from("1'b1")];
        for condition in &rule.conditions[..rule.condition_count as usize] {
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
        let mut projections =
            Vec::with_capacity(rule.projection_count as usize);
        for projection in &rule.projections[..rule.projection_count as usize] {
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
    let workspace = Workspace::create()?;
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
    let mapping = match mapping {
        Mapping::Rtl => {
            "prep -top sigbpf_relation -flatten\nmemory_map\nopt -full\n"
        }
        Mapping::Logic => "synth -top sigbpf_relation -flatten\n",
        Mapping::Xilinx7 => {
            "synth_xilinx -family xc7 -top sigbpf_relation -flatten -noiopad -noclkbuf\ntechmap -autoproc -map +/xilinx/cells_sim.v\nflatten\nproc\nmemory_map\nopt -full\ntechmap\nopt -full\nabc -g simple\nopt -full\n"
        }
    };
    let prefix = format!(
        "read_verilog -sv design.v relation.v\n{mapping}dffunmap\nopt_clean\n"
    );
    let mut log = String::new();
    for (name, skip) in [("correct", 1), ("settled", cycles - 1)] {
        let script = format!(
            "{prefix}sat -seq {cycles} -set rst 0 -set-at 1 rst 1 -set-def-inputs -prove-skip {skip} -prove {name} 1 -timeout 60 -show-inputs -show-outputs -dump_json counterexample.json\n"
        );
        fs::write(workspace.0.join("admit.ys"), script)?;
        let output = Command::new("yosys")
            .args(["-Q", "-T", "admit.ys"])
            .current_dir(&workspace.0)
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        log.push_str(&stdout);
        log.push_str(&String::from_utf8_lossy(&output.stderr));
        let status = if !output.status.success() {
            4
        } else if stdout.contains("SAT proof finished - model found: FAIL!") {
            1
        } else if stdout
            .contains("SAT proof finished - no model found: SUCCESS!")
        {
            0
        } else {
            3
        };
        if status != 0 {
            return Ok(Outcome {
                status,
                cycles,
                log,
                counterexample: fs::read_to_string(
                    workspace.0.join("counterexample.json"),
                )
                .ok(),
            });
        }
    }
    Ok(Outcome {
        status: 0,
        cycles,
        log,
        counterexample: None,
    })
}
