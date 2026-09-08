//! Link a real Rust-produced PolyASM container for a machine's record ABI.

use super::*;
use polyasm_format::ir::{Program as _, Site};
use polyasm_format::plugin::Role;
use polytime_backend_jit::{
    analysis::Bodies,
    walk::{self, Directing},
};
use polytime_core::{
    machine::Machine,
    plugin::{Guard, Refused},
    portable::{container, link},
};

pub(super) struct Opening<'a> {
    pub source: &'a Path,
    pub entry: Option<u32>,
    pub memory: Option<&'a Path>,
}
pub(super) struct Program {
    bodies: Bodies,
    pub code: Vec<u8>,
    pub entry: u32,
    pub memory: Vec<u8>,
    pub records: Vec<polytime_machine_verilog::machine::Body>,
}
struct Required<'a> {
    bodies: &'a Bodies,
}
impl Guard for Required<'_> {
    #[inline]
    fn name(&self) -> Role {
        Role::Noop
    }

    #[inline]
    fn refuse(&self, refused: Refused) -> Result<()> {
        let step = self
            .bodies
            .bodies()
            .iter()
            .find(|body| body.record == refused.site.function)
            .and_then(|body| {
                self.bodies
                    .window(body)
                    .iter()
                    .find(|step| step.pc == refused.site.pc)
            });
        bail!(
            Unsupported,
            "machine refused record {} at pc {}: {:?}; step {step:?}",
            refused.site.function,
            refused.site.pc,
            refused.refusal
        )
    }
}
impl Program {
    pub(super) fn open(opening: Opening<'_>) -> Result<Self> {
        let Opening {
            source,
            entry,
            memory,
        } = opening;
        if source
            .extension()
            .is_none_or(|extension| extension != "poly")
        {
            bail!(
                InvalidInput,
                "this machine needs a .poly container: {}",
                source.display()
            )
        }
        let bytes = std::fs::read(source)?;
        let opened = match container::decode(&bytes) {
            Ok(opened) => opened,
            Err(error) => {
                bail!(InvalidData, "invalid PolyASM container: {error}")
            }
        };
        let linked = match link::link(link::Linkable {
            sections: &opened.sections,
            header: opened.header,
            heap_end: polytime_core::geometry::stack_base(),
        }) {
            Ok(linked) => linked,
            Err(error) => bail!(InvalidData, "PolyASM link failed: {error}"),
        };
        if linked.lifecycle.is_some() {
            bail!(
                InvalidInput,
                "this container declares runtime works; the selected machine requires a record ABI"
            )
        }
        let Some(entry) = entry.or(opened.header.entry) else {
            bail!(
                InvalidInput,
                "the container declares no machine entry; use --machine-record"
            )
        };
        if !linked
            .functions
            .iter()
            .any(|function| function.record == entry)
        {
            bail!(InvalidInput, "the container has no record {entry}")
        }
        let Ok(memory_bytes) = usize::try_from(opened.header.memory_bytes)
        else {
            bail!(OutOfMemory, "machine memory does not fit this process")
        };
        let initial = memory.map(std::fs::read).transpose()?;
        // A record may borrow caller-owned memory without declaring a guest
        // allocation. The explicit input file supplies that invocation's
        // extent before execution begins.
        let memory_bytes =
            memory_bytes.max(initial.as_ref().map_or(0, Vec::len));
        let mut linear = Vec::new();
        linear
            .try_reserve_exact(memory_bytes)
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        linear.resize(memory_bytes, 0);
        let Some(data) = linear.get_mut(..linked.data.len()) else {
            bail!(InvalidData, "linked data exceeds declared linear memory")
        };
        data.copy_from_slice(&linked.data);
        if let Some(initial) = initial {
            linear[..initial.len()].copy_from_slice(&initial);
        }
        let mut code = Vec::new();
        let mut records = Vec::new();
        for function in &linked.functions {
            if usize::try_from(function.record).ok() != Some(records.len()) {
                bail!(
                    Unsupported,
                    "machine execution requires contiguous defined record ordinals"
                )
            }
            let (Ok(offset), Ok(length)) = (
                u32::try_from(code.len()),
                u32::try_from(function.code.len()),
            ) else {
                bail!(OutOfMemory, "instruction image exceeds 32-bit offsets")
            };
            records.push([offset, length, function.code_size]);
            code.extend_from_slice(&function.code);
        }
        let mut bodies = Bodies::open(&bytes)?;
        bodies.mark_landings();
        Ok(Self {
            bodies,
            code,
            entry,
            memory: linear,
            records,
        })
    }

    #[inline]
    pub(super) fn emit(&self, machine: &mut impl Machine) -> Result<()> {
        let mut scratch = Vec::new();
        let mut reachable = vec![self.entry];
        let mut next = 0;
        while let Some(&record) = reachable.get(next) {
            next += 1;
            let Some(body) = self
                .bodies
                .bodies()
                .iter()
                .find(|body| body.record == record)
            else {
                bail!(
                    Unsupported,
                    "record {record} has no defined machine body; host imports require a host service"
                )
            };
            for index in 0..body.count {
                if let Some(callee) = self.bodies.callee(Site { record, index })
                    && !reachable.contains(&callee)
                {
                    reachable.push(callee);
                }
            }
            if let Err(error) = walk::direct(Directing {
                bodies: &self.bodies,
                body,
                plugin: &Required {
                    bodies: &self.bodies,
                },
                machine,
                scratch: &mut scratch,
                placed: &[],
                here: 0,
                forwarding: false,
                widening: false,
                turning: false,
                ending: false,
            }) {
                bail!(
                    Unsupported,
                    "machine could not lower record {record} ({}): {error}",
                    String::from_utf8_lossy(self.bodies.name(body))
                )
            }
        }
        Ok(())
    }
}
