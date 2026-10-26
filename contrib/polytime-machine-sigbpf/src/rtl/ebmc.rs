// SPDX-License-Identifier: GPL-2.0-or-later

use super::{Outcome, Workspace, identifier, terminate};
use serde_json::Value;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{
    format, fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    string::{String, ToString},
    time::{Duration, Instant},
    vec::Vec,
};

#[derive(Clone, Copy)]
pub enum Engine {
    Induction,
    Bdd,
    Ic3,
}

pub struct Configuration {
    pub executable: PathBuf,
    pub engine: Engine,
    pub depth: u32,
    pub timeout: Duration,
    /// An external SVA property for an unchanged source module.
    pub property: Option<String>,
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            executable: std::env::var_os("SIGBPF_EBMC")
                .unwrap_or_else(|| "ebmc".into())
                .into(),
            engine: Engine::Induction,
            depth: 16,
            timeout: Duration::from_secs(180),
            property: None,
        }
    }
}

/// Runs an independent HDL frontend and unbounded property engine on the
/// original files. Relative includes resolve beside each source file.
pub fn assertions(
    scratch: &Path,
    sources: &[&Path],
    top: &str,
    configuration: &Configuration,
) -> io::Result<Outcome> {
    if sources.is_empty()
        || !identifier(top)
        || !(1..=4096).contains(&configuration.depth)
        || configuration.timeout.is_zero()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HDL invocation",
        ));
    }
    let workspace = Workspace::create(scratch)?;
    let sources = sources
        .iter()
        .map(|path| path.canonicalize())
        .collect::<io::Result<Vec<_>>>()?;
    run(&workspace, &sources, top, configuration, &[])
}

pub fn admit(
    scratch: &Path,
    image: &[u8],
    record: u32,
    rules: &[crate::Rule],
    completion: u32,
    configuration: &Configuration,
) -> io::Result<Outcome> {
    if !(2..=4094).contains(&completion) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HDL completion",
        ));
    }
    let relation = super::signal_relation(record, rules)?;
    let workspace = Workspace::create(scratch)?;
    fs::write(workspace.0.join("design.sv"), image)?;
    fs::write(workspace.0.join("relation.sv"), relation)?;
    fs::write(
        workspace.0.join("driver.sv"),
        format!(
            r#"
module sigbpf_driver(input clk, input [319:0] arguments);
    reg [31:0] phase = 0;
    wire correct, settled;
    always @(posedge clk)
        if (phase < 32'd{completion}) phase <= phase + 1;
    sigbpf_relation relation(.clk(clk), .rst(phase == 0),
        .arguments(arguments), .correct(correct), .settled(settled));
    invariant: assert property ((phase <= 32'd{completion}) &&
        (phase == 0 || correct) && (phase < 32'd{completion} || settled));
endmodule
"#
        ),
    )?;
    let sources = ["design.sv", "relation.sv", "driver.sv"]
        .map(|name| workspace.0.join(name).canonicalize())
        .into_iter()
        .collect::<io::Result<Vec<_>>>()?;
    run(
        &workspace,
        &sources,
        "sigbpf_driver",
        configuration,
        &["invariant"],
    )
}

/// Compares the complete 64-bit result and side-effect ports of the two
/// independently emitted scalar implementations, including completion.
pub fn equivalent(
    scratch: &Path,
    reference: &[u8],
    reference_record: u32,
    candidate: &[u8],
    completion: u32,
    configuration: &Configuration,
) -> io::Result<Outcome> {
    if !(2..=4094).contains(&completion) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HDL completion",
        ));
    }
    fn renamed(source: &[u8], name: &str) -> io::Result<String> {
        let source = std::str::from_utf8(source).map_err(|error| {
            io::Error::new(io::ErrorKind::InvalidInput, error)
        })?;
        let declaration = "module polytime_top";
        let Some(position) = source.find(declaration) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "scalar top module",
            ));
        };
        let suffix = &source[position + declaration.len()..];
        if !suffix.starts_with(|c: char| {
            c.is_ascii_whitespace() || c == '(' || c == '#'
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "scalar top identifier",
            ));
        }
        Ok(source.replacen(declaration, &format!("module {name}"), 1))
    }
    let workspace = Workspace::create(scratch)?;
    fs::write(
        workspace.0.join("reference.sv"),
        renamed(reference, "sigbpf_reference")?,
    )?;
    fs::write(
        workspace.0.join("candidate.sv"),
        renamed(candidate, "sigbpf_candidate")?,
    )?;
    let harness = format!(
        r#"
module sigbpf_relation(input clk, input [319:0] arguments);
    reg [31:0] phase = 0;
    reg [319:0] captured;
    wire rst = phase == 0;
    always @(posedge clk) begin
        if (phase < 32'd{completion}) phase <= phase + 1;
        if (rst) captured <= arguments;
    end
    wire left_done, right_done, left_trapped, right_trapped;
    wire left_read, left_write, left_host, right_read, right_write, right_host;
    wire [63:0] left_status, right_status;
    wire [319:0] invocation = rst ? arguments : captured;
    sigbpf_reference left(.clk(clk), .rst(rst), .start(1'b1),
        .record(32'd{reference_record}), .arguments({{1728'b0, invocation}}),
        .done(left_done), .trapped(left_trapped), .status(left_status),
        .mem_read(left_read), .mem_write(left_write), .host_request(left_host),
        .mem_rdata(64'b0), .host_ready(1'b0), .host_answer(64'b0));
    sigbpf_candidate right(.clk(clk), .rst(rst), .start(1'b1),
        .record(32'd0), .arguments({{1728'b0, invocation}}),
        .done(right_done), .trapped(right_trapped), .status(right_status),
        .mem_read(right_read), .mem_write(right_write), .host_request(right_host),
        .mem_rdata(64'b0), .host_ready(1'b0), .host_answer(64'b0));
    invariant: assert property ((phase <= 32'd{completion}) &&
        (phase == 0 ||
        !(left_trapped || right_trapped || left_read || left_write ||
          left_host || right_read || right_write || right_host)) &&
        (phase == 0 || !(left_done && right_done) || left_status == right_status) &&
        (phase < 32'd{completion} || (left_done && right_done)));
endmodule
"#
    );
    fs::write(workspace.0.join("relation.sv"), harness)?;
    let sources = ["reference.sv", "candidate.sv", "relation.sv"]
        .map(|name| workspace.0.join(name).canonicalize())
        .into_iter()
        .collect::<io::Result<Vec<_>>>()?;
    run(
        &workspace,
        &sources,
        "sigbpf_relation",
        configuration,
        &["invariant"],
    )
}

fn run(
    workspace: &Workspace,
    sources: &[PathBuf],
    top: &str,
    configuration: &Configuration,
    required: &[&str],
) -> io::Result<Outcome> {
    if !(1..=4096).contains(&configuration.depth)
        || configuration.timeout.is_zero()
        || (!required.is_empty() && configuration.property.is_some())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HDL engine configuration",
        ));
    }
    let mut command = Command::new(&configuration.executable);
    command
        .args(sources)
        .args(["--top", top, "--systemverilog", "--trace"])
        .arg("--coi")
        .args(["--json-result", "result.json", "--bound"])
        .arg(configuration.depth.to_string())
        .arg(match configuration.engine {
            Engine::Induction => "--k-induction",
            Engine::Bdd => "--bdd",
            Engine::Ic3 => "--ic3",
        });
    if let Some(property) = &configuration.property {
        command.arg("-p").arg(property);
    }
    for source in sources {
        if let Some(parent) = source.parent() {
            command.arg("-I").arg(parent);
        }
    }
    command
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
            Ok(Some(exit)) => break (exit, false),
            Ok(None) => {}
            Err(error) => {
                let _ = terminate(&mut child);
                return Err(error);
            }
        }
        if started.elapsed() >= configuration.timeout {
            break (terminate(&mut child)?, true);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut log =
        String::from_utf8_lossy(&fs::read(workspace.0.join("stdout"))?)
            .into_owned();
    log.push_str(&String::from_utf8_lossy(&fs::read(
        workspace.0.join("stderr"),
    )?));
    let result = fs::read_to_string(workspace.0.join("result.json")).ok();
    let decoded: Option<Value> = result
        .as_ref()
        .and_then(|value| serde_json::from_str(value).ok());
    let properties = decoded
        .as_ref()
        .and_then(|value| value["properties"].as_array());
    let mut status = 4;
    if expired {
        status = 3;
    } else if let Some(properties) =
        properties.filter(|properties| !properties.is_empty())
    {
        let supported = properties.iter().all(|property| {
            matches!(
                property["status"].as_str(),
                Some(
                    "PROVED"
                        | "ASSUMED"
                        | "REFUTED"
                        | "INCONCLUSIVE"
                        | "UNKNOWN"
                )
            ) && (required.is_empty() || property["status"] != "ASSUMED")
        });
        let complete = required.iter().all(|name| {
            properties.iter().any(|property| {
                property["identifier"].as_str().is_some_and(|identifier| {
                    identifier.ends_with(&format!(".{top}.{name}"))
                }) && property["status"] == "PROVED"
            })
        });
        let proved = properties
            .iter()
            .filter(|property| property["status"] == "PROVED")
            .count();
        if !supported {
            status = 4;
        } else if exit.success()
            && proved != 0
            && complete
            && properties.iter().all(|property| {
                property["status"] == "PROVED"
                    || property["status"] == "ASSUMED"
            })
        {
            status = 0;
        } else if properties.iter().any(|property| {
            property["status"] == "REFUTED" && property["trace"].is_object()
        }) {
            status = 1;
        } else if properties.iter().any(|property| {
            property["status"] == "INCONCLUSIVE"
                || property["status"] == "UNKNOWN"
        }) {
            status = 3;
        }
    }
    if let Some(result) = &result {
        log.push('\n');
        log.push_str(result);
    }
    Ok(Outcome {
        status,
        cycles: configuration.depth,
        log,
        counterexample: if status == 1 { result } else { None },
    })
}
