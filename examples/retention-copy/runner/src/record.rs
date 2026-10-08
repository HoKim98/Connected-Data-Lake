//! Steps every retention copy measurement shares: the recorded
//! `wasm-direct bench` process and the summary statistics.

use std::{
    fmt::Write as _,
    fs,
    io::Write as _,
    path::PathBuf,
    process::{Command, Stdio},
};

/// Error of one command.
pub type E = Box<dyn std::error::Error>;

/// Stops with `message` unless `holds`.
pub fn ensure(holds: bool, message: impl Into<String>) -> Result<(), E> {
    if holds {
        Ok(())
    } else {
        Err(message.into().into())
    }
}

/// The processes one measurement records: the executable, the guest it runs
/// and the new output root of their files.
#[derive(Debug, ::clap::Args)]
pub struct Target {
    /// wasm-direct executable whose `bench` command runs the guest.
    pub executable: PathBuf,

    /// Native guest library.
    pub guest: PathBuf,

    /// New output root.
    pub output: PathBuf,
}

impl Target {
    /// Creates the output root every recorded process writes into.
    pub fn create(&self) -> Result<(), E> {
        Ok(fs::create_dir(&self.output)?)
    }

    /// Runs the `entry` measurement of the guest once under the executable's
    /// `bench` command with `settings`, in the new result directory
    /// `output/name`.
    ///
    /// The guest reads the result directory and `settings` from its standard
    /// input, one `name=value` line each. The process's standard output,
    /// standard error and exit status land in the output root as
    /// `<name>.stdout`, `<name>.stderr` and `<name>.exit`, and a process that
    /// fails to start leaves `<name>.failure`.
    pub fn record(
        &self,
        entry: &str,
        name: &str,
        settings: impl IntoIterator<Item = (&'static str, String)>,
    ) -> Result<(), E> {
        let root = &self.output;
        let mut request = format!("output={}\n", root.join(name).display());
        for (setting, value) in settings {
            writeln!(request, "{setting}={value}")?;
        }
        let output = Command::new(&self.executable)
            .arg("bench")
            .arg(&self.guest)
            .args(["--namespace", "retention", "--name", entry, "--oneshot"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                if let Some(mut input) = child.stdin.take() {
                    input.write_all(request.as_bytes())?;
                }
                child.wait_with_output()
            });
        match output {
            Ok(output) => {
                fs::write(root.join(format!("{name}.stdout")), output.stdout)?;
                fs::write(root.join(format!("{name}.stderr")), output.stderr)?;
                fs::write(
                    root.join(format!("{name}.exit")),
                    output.status.to_string(),
                )?;
                ensure(output.status.success(), format!("failed {name}"))?;
            }
            Err(error) => {
                fs::write(
                    root.join(format!("{name}.failure")),
                    error.to_string(),
                )?;
                return Err(error.into());
            }
        }
        ::wasm_direct_core::tracing::info!("recorded {name}");
        Ok(())
    }
}

/// Converts a nanosecond count into milliseconds.
#[allow(
    clippy::as_conversions,
    reason = "a nanosecond count stays far below the 2^53 an f64 holds exactly"
)]
pub fn millis(nanoseconds: usize) -> f64 {
    nanoseconds as f64 / 1e6
}

/// Formats the mean and the sample standard deviation of `samples` with six
/// decimals, `NA` for an empty sample and a deviation of zero for a single
/// one.
#[allow(
    clippy::as_conversions,
    reason = "a sample count stays far below the 2^53 an f64 holds exactly"
)]
pub fn summary(samples: &[f64]) -> (String, String) {
    if samples.is_empty() {
        return ("NA".into(), "NA".into());
    }
    let n = samples.len() as f64;
    let mean = samples.iter().sum::<f64>() / n;
    let sd = if samples.len() > 1 {
        (samples.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1.0))
            .sqrt()
    } else {
        0.0
    };
    (format!("{mean:.6}"), format!("{sd:.6}"))
}
