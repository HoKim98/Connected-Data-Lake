//! Reads one PolyASM container through a `polytime::Runtime` of the PolyASM
//! frontend, which decodes and links the container into the image every
//! PolyASM lane receives.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use polyasm_format::ir::{Program, Site};
use polytime::{
    Runtime,
    core::{geometry::stack_base_for, ir::Image},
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

/// One container, decoded and linked.
pub(crate) struct Survey {
    /// The linked image the frontend answers.
    pub(crate) image: Image,
    /// Every record, in ordinal order.
    pub(crate) records: Vec<Listed>,
}

impl Survey {
    /// Reads the container at `path` through the runtime; the heap ends at
    /// the private stack of the container's own width, the extent a PolyASM
    /// lane links the container against.
    pub(crate) fn read(path: &Path) -> io::Result<Self> {
        let source = fs::read(path)?;
        let width = polytime::pointer_width(&source)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let runtime: Runtime<PolyasmFrontend> =
            Runtime::polyasm(stack_base_for(width));
        let image = runtime
            .translate(&source)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let records = (0..image.records())
            .map(|record| Listed {
                record,
                name: image.record_name(record).into(),
                steps: image.length(record),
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
    let selected = survey.records.iter().filter(|listed| {
        args.record.is_empty()
            || args.record.iter().any(|part| listed.name.contains(part))
    });
    for listed in selected {
        let Listed {
            record,
            ref name,
            steps,
        } = *listed;
        writeln!(sink, "record={record}\tsteps={steps}\tname={name}")?;
        if args.steps {
            for index in 0..steps {
                let site = Site { record, index };
                writeln!(
                    sink,
                    "{index}\t{:?}\tcallee={:?}",
                    survey.image.at(site),
                    survey.image.callee(site),
                )?;
            }
        }
    }
    sink.flush()
}
