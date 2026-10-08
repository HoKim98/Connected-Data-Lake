//! Reads one PolyASM container through a `polytime` runtime and prices each
//! record with the cost plugin.
//!
//! The runtime composes the PolyASM frontend, which decodes and links the
//! container into an image, with the cost plugin, which charges every record
//! for being entered and every step at the price of its class. The answer is
//! the program exactly as the measured lanes receive it, read and priced
//! ahead of every lane.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use polyasm_format::ir::{Program, Site};
use polytime::Runtime;
use polytime_core::{geometry::stack_base, ir::Image};
use polytime_frontend_polyasm::{PolyasmFrontend, PolyasmFrontendOptions};
use polytime_plugin_cost::{CostOptions, CostPlugin, Guard};

use crate::{consts::OUTPUT, output};

/// List the records of a PolyASM container with their steps and prices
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

    #[command(flatten)]
    frontend: PolyasmFrontendOptions,

    #[command(flatten)]
    cost: CostOptions,

    /// Where the listing is written
    #[arg(long, value_name = "PATH", default_value = OUTPUT)]
    output: PathBuf,
}

/// One record of a container, as the cost plugin prices it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Priced {
    /// The record's ordinal.
    pub(crate) record: u32,

    /// The record's name.
    pub(crate) name: String,

    /// The steps the record's body holds.
    pub(crate) steps: u32,

    /// What the cost plugin charges for entering the record and retiring
    /// each of its steps once.
    pub(crate) price: u64,
}

/// One container, read and priced.
pub(crate) struct Survey {
    /// The linked image the frontend answers.
    pub(crate) image: Image,

    /// Every record, in ordinal order.
    pub(crate) records: Vec<Priced>,
}

impl Survey {
    /// Reads the container at `path` through the runtime and prices every
    /// record.
    ///
    /// Frontend options that leave the heap end open place the heap against
    /// the 32-bit private stack, the extent a measured lane links the
    /// container against.
    pub(crate) fn read(
        path: &Path,
        frontend: PolyasmFrontendOptions,
        cost: CostOptions,
    ) -> io::Result<Self> {
        let options = PolyasmFrontendOptions {
            heap_end: frontend.heap_end.or_else(stack_base),
        };
        let runtime = Runtime::new(
            PolyasmFrontend::new(options),
            CostPlugin::new(cost),
            (),
            (),
        );
        let bytes = fs::read(path)?;
        let image = runtime
            .translate(&bytes)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let plugin = runtime.plugin();
        let records = (0..image.records())
            .map(|record| {
                let steps = image.length(record);
                plugin.admits_record(record);
                for index in 0..steps {
                    if let Some(opcode) = image.at(Site { record, index }) {
                        plugin.admits_opcode(opcode.opcode());
                    }
                }
                Priced {
                    record,
                    name: image.record_name(record).into(),
                    steps,
                    price: plugin.spent(),
                }
            })
            .collect();
        Ok(Self { image, records })
    }

    /// Answers the steps every record holds together.
    pub(crate) fn steps(&self) -> u64 {
        self.records
            .iter()
            .map(|priced| u64::from(priced.steps))
            .sum()
    }

    /// Answers what every record costs together.
    pub(crate) fn price(&self) -> u64 {
        self.records.iter().map(|priced| priced.price).sum()
    }
}

/// Lists the records `args` selects.
pub(crate) fn inspect(args: &InspectArgs) -> io::Result<()> {
    let survey = Survey::read(&args.artifact, args.frontend, args.cost)?;
    let mut sink = output::open(&args.output)?;
    let selected = survey.records.iter().filter(|priced| {
        args.record.is_empty()
            || args.record.iter().any(|part| priced.name.contains(part))
    });
    for priced in selected {
        let Priced {
            record,
            ref name,
            steps,
            price,
        } = *priced;
        writeln!(
            sink,
            "record={record}\tsteps={steps}\tprice={price}\tname={name}"
        )?;
        if !args.steps {
            continue;
        }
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
    sink.flush()
}
