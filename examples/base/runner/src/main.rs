//! Shared example utilities on the command line.

use std::{io, path::PathBuf};

use clap::{Args as ClapArgs, Parser, Subcommand};
use wasm_direct_example_base::{ARCH, FAMILY, OS};

/// Command-line arguments of the shared example utilities.
#[derive(Parser)]
#[command(about = "Shared example utilities")]
struct Args {
    /// Utility to run; its absence reports the host facts.
    #[command(subcommand)]
    command: Option<Action>,

    /// Log level and export of every event the utilities record.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// One shared example utility.
#[derive(Subcommand)]
enum Action {
    /// Render @ENV{NAME}@ placeholders from the template values below.
    Render {
        /// Template whose placeholders the utility renders.
        file: PathBuf,
        /// File receiving the rendered template.
        output: PathBuf,
        /// Values the placeholders name.
        #[command(flatten)]
        values: Values,
    },
}

/// Values of the `@ENV{NAME}@` placeholders the repository templates name,
/// each one a clap option with the placeholder name as its `env` name.
#[derive(ClapArgs)]
struct Values {
    /// Node that hosts the Q6 analytical client.
    #[arg(long, env = "Q6_CLIENT_NODE", hide_env_values = true)]
    q6_client_node: Option<String>,
    /// Node that hosts the Q6 storage.
    #[arg(long, env = "Q6_STORAGE_NODE", hide_env_values = true)]
    q6_storage_node: Option<String>,
    /// Deployment value 3.
    #[arg(long, env = "DEPLOY_VALUE_3", hide_env_values = true)]
    deploy_value_3: Option<String>,
    /// Deployment value 4.
    #[arg(long, env = "DEPLOY_VALUE_4", hide_env_values = true)]
    deploy_value_4: Option<String>,
    /// Deployment value 5.
    #[arg(long, env = "DEPLOY_VALUE_5", hide_env_values = true)]
    deploy_value_5: Option<String>,
    /// Deployment value 6.
    #[arg(long, env = "DEPLOY_VALUE_6", hide_env_values = true)]
    deploy_value_6: Option<String>,
    /// Deployment value 7.
    #[arg(long, env = "DEPLOY_VALUE_7", hide_env_values = true)]
    deploy_value_7: Option<String>,
    /// Deployment value 8.
    #[arg(long, env = "DEPLOY_VALUE_8", hide_env_values = true)]
    deploy_value_8: Option<String>,
    /// Deployment value 9.
    #[arg(long, env = "DEPLOY_VALUE_9", hide_env_values = true)]
    deploy_value_9: Option<String>,
    /// Deployment value 10.
    #[arg(long, env = "DEPLOY_VALUE_10", hide_env_values = true)]
    deploy_value_10: Option<String>,
    /// Deployment value 11.
    #[arg(long, env = "DEPLOY_VALUE_11", hide_env_values = true)]
    deploy_value_11: Option<String>,
    /// Deployment value 12.
    #[arg(long, env = "DEPLOY_VALUE_12", hide_env_values = true)]
    deploy_value_12: Option<String>,
    /// Deployment value 13.
    #[arg(long, env = "DEPLOY_VALUE_13", hide_env_values = true)]
    deploy_value_13: Option<String>,
    /// Deployment value 14.
    #[arg(long, env = "DEPLOY_VALUE_14", hide_env_values = true)]
    deploy_value_14: Option<String>,
    /// TPC-H lineitem table of the placement-cost queries.
    #[arg(long, env = "PLACEMENT_LINEITEM", hide_env_values = true)]
    placement_lineitem: Option<String>,
    /// TPC-H orders table of the placement-cost queries.
    #[arg(long, env = "PLACEMENT_ORDERS", hide_env_values = true)]
    placement_orders: Option<String>,
    /// Result table of the placement-cost queries.
    #[arg(long, env = "PLACEMENT_RESULT", hide_env_values = true)]
    placement_result: Option<String>,
}

impl Values {
    /// Answers the value of the placeholder `key`.
    fn get(&self, key: &str) -> io::Result<&str> {
        let value = match key {
            "Q6_CLIENT_NODE" => &self.q6_client_node,
            "Q6_STORAGE_NODE" => &self.q6_storage_node,
            "DEPLOY_VALUE_3" => &self.deploy_value_3,
            "DEPLOY_VALUE_4" => &self.deploy_value_4,
            "DEPLOY_VALUE_5" => &self.deploy_value_5,
            "DEPLOY_VALUE_6" => &self.deploy_value_6,
            "DEPLOY_VALUE_7" => &self.deploy_value_7,
            "DEPLOY_VALUE_8" => &self.deploy_value_8,
            "DEPLOY_VALUE_9" => &self.deploy_value_9,
            "DEPLOY_VALUE_10" => &self.deploy_value_10,
            "DEPLOY_VALUE_11" => &self.deploy_value_11,
            "DEPLOY_VALUE_12" => &self.deploy_value_12,
            "DEPLOY_VALUE_13" => &self.deploy_value_13,
            "DEPLOY_VALUE_14" => &self.deploy_value_14,
            "PLACEMENT_LINEITEM" => &self.placement_lineitem,
            "PLACEMENT_ORDERS" => &self.placement_orders,
            "PLACEMENT_RESULT" => &self.placement_result,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("add a render option for the placeholder {key}"),
                ));
            }
        };
        value.as_deref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("set {key} in .env"),
            )
        })
    }
}

/// Answers `template` with every `@ENV{NAME}@` placeholder replaced by its
/// value from `values`, quoted for SQL when `sql` holds.
fn render(
    template: &str,
    values: &Values,
    sql: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut remaining = template;
    let mut result = String::new();
    while let Some(start) = remaining.find("@ENV{") {
        result.push_str(&remaining[..start]);
        let rest = &remaining[start + 5..];
        let end = rest
            .find("}@")
            .ok_or("an environment placeholder ends with }@")?;
        let key = &rest[..end];
        if key.is_empty()
            || !key.bytes().all(|b| {
                b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
            })
        {
            return Err("invalid environment placeholder".into());
        }
        let value = values.get(key)?;
        // SQL placeholders stand inside string literals.
        if sql {
            result.push_str(&value.replace('\'', "''"));
        } else {
            result.push_str(value);
        }
        remaining = &rest[end + 2..];
    }
    result.push_str(remaining);
    Ok(result)
}

/// Runs the selected utility and reports its result through tracing.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    match args.command {
        None => ::wasm_direct_core::tracing::info!(
            arch = ARCH,
            family = FAMILY,
            os = OS,
            "the shared example utilities stand ready; --help lists them"
        ),
        Some(Action::Render {
            file,
            output,
            values,
        }) => {
            let template = std::fs::read_to_string(&file)?;
            let sql = file.extension().is_some_and(|ext| ext == "sql");
            std::fs::write(&output, render(&template, &values, sql)?)?;
            ::wasm_direct_core::tracing::info!(
                template = %file.display(),
                output = %output.display(),
                "the template rendered"
            );
        }
    }
    Ok(())
}
