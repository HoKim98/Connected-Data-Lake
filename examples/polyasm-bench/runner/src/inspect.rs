//! Reads one PolyASM container through a `polytime::Runtime` of the PolyASM
//! frontend, which decodes the container into the program every PolyASM lane
//! receives.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use polytime::{
    Runtime,
    core::{frontend::Frontend, ir::Program},
    frontend_polyasm::PolyasmFrontend,
};

use crate::{consts::OUTPUT, output};

/// List the records of a PolyASM container with their steps
#[derive(Debug, Args)]
pub(crate) struct InspectArgs {
    /// The `.poly` container to read
    #[arg(long, value_name = "PATH")]
    artifact: PathBuf,

    /// Substrings of the record names to list, every record by default
    #[arg(long, value_name = "SUBSTRING", value_delimiter = ',')]
    record: Vec<String>,

    /// List every step of each listed record with its callee
    #[arg(long)]
    steps: bool,

    /// Where the listing is written
    #[arg(long, value_name = "PATH", default_value = OUTPUT)]
    output: PathBuf,
}

/// One record of a container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listed {
    /// The record's ordinal.
    pub(crate) record: u32,
    /// The record's name.
    pub(crate) name: String,
    /// The steps the record's body holds.
    pub(crate) steps: u32,
}

/// One container, decoded.
pub(crate) struct Survey {
    /// The program the frontend answers.
    pub(crate) image: Program,
    /// Every record, in ordinal order.
    pub(crate) records: Vec<Listed>,
}

impl Survey {
    /// Reads the container at `path` through the runtime.
    pub(crate) fn read(path: &Path) -> io::Result<Self> {
        let source = fs::read(path)?;
        let runtime: Runtime<PolyasmFrontend> = Runtime::default();
        let image = runtime
            .frontend
            .translate(&source)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let records = (0..)
            .zip(&image.records)
            .map(|(record, each)| Listed {
                record,
                name: each.name.clone(),
                steps: u32::try_from(each.body.len()).unwrap_or(u32::MAX),
            })
            .collect();
        Ok(Self { image, records })
    }

    /// Answers the steps every record holds together.
    pub(crate) fn steps(&self) -> u64 {
        self.records
            .iter()
            .map(|listed| u64::from(listed.steps))
            .sum()
    }
}

/// Lists the records `args` selects.
pub(crate) fn inspect(args: &InspectArgs) -> io::Result<()> {
    let survey = Survey::read(&args.artifact)?;
    let mut sink = output::open(&args.output)?;
    let listed = survey.records.iter().zip(&survey.image.records);
    let selected = listed.filter(|(listed, _)| {
        args.record.is_empty()
            || args.record.iter().any(|part| listed.name.contains(part))
    });
    for (listed, each) in selected {
        let Listed {
            record,
            ref name,
            steps,
        } = *listed;
        writeln!(sink, "record={record}\tsteps={steps}\tname={name}")?;
        if args.steps {
            for (index, step) in each.body.iter().enumerate() {
                writeln!(sink, "{index}\t{step:?}")?;
            }
        }
    }
    sink.flush()
}
