use alloc::{
    collections::{BTreeMap, VecDeque},
    format,
    string::String,
    vec::Vec,
};
use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

use io_uring::{IoUring, opcode, types};
use polylogy_graph::graph::Graph;
use wasm_direct_core::primitive::{
    Primitive, ShortPrimitive, SplitPrimitive, U64Primitive,
};

use crate::consts;
use crate::{
    subring::{DeviceBuffer, Entry},
    subring_device::{FILE_ALIGN, FILE_DEVICE, FILE_READ, FileEndpoint},
};

fn fault(message: impl core::fmt::Display) -> io::Error {
    io::Error::other(format!("{message}"))
}

#[derive(Copy, Clone)]
pub struct Configuration<'a> {
    pub name: &'a str,
    pub path: &'a Path,
}

struct Source {
    file: File,
    endpoint: FileEndpoint,
    admitted: u64,
}
struct Operation {
    entry: Entry,
    buffer: DeviceBuffer,
}

pub(crate) struct Storage {
    queue: IoUring,
    sources: Vec<Source>,
    pending: BTreeMap<u64, Operation>,
    ready: VecDeque<Entry>,
    peak: usize,
    peak_reserved: usize,
    submitted: u64,
    completed: u64,
}

impl Storage {
    pub(crate) fn open(
        configurations: &[Configuration<'_>],
        nodes: &[u16],
        spaces: usize,
        capacity: usize,
        graph: Option<&Graph>,
    ) -> io::Result<Self> {
        let mut sources = Vec::<Source>::with_capacity(configurations.len());
        for (index, configuration) in configurations.iter().enumerate() {
            if configuration.name.is_empty()
                || configuration.name.len() >= 32
                || configuration.name.as_bytes().contains(&0)
                || sources
                    .iter()
                    .any(|source| source.endpoint.name == configuration.name)
            {
                return Err(fault(
                    "Storage endpoints require distinct names of 1 through 31 bytes",
                ));
            }
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(consts::O_DIRECT | consts::O_CLOEXEC)
                .open(configuration.path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(fault("Storage source requires a regular file"));
            }
            let device_path = std::fs::canonicalize(format!(
                "/sys/dev/block/{}:{}",
                libc::major(metadata.dev()),
                libc::minor(metadata.dev())
            ))?;
            let bdf: String = device_path
                .components()
                .rev()
                .filter_map(|part| part.as_os_str().to_str())
                .find(|part| {
                    part.len() == 12
                        && part.as_bytes()[4] == b':'
                        && part.as_bytes()[7] == b':'
                        && part.as_bytes()[10] == b'.'
                })
                .ok_or_else(|| {
                    fault("Storage source requires a PCI-backed filesystem")
                })?
                .into();
            let (node, order) = if let Some(graph) = graph {
                if nodes.is_empty() {
                    return Err(fault(
                        "Storage topology requires explicit arena NUMA nodes",
                    ));
                }
                let (node, arenas) =
                    crate::subring_topology::place_pci(graph, &bdf, nodes)?;
                (
                    Some(node),
                    arenas
                        .into_iter()
                        .map(|arena| arena.arena)
                        .collect::<Vec<_>>(),
                )
            } else {
                (None, (0..spaces).collect())
            };
            let endpoint = FileEndpoint {
                device: FILE_DEVICE + index.to_u64(),
                name: configuration.name.into(),
                length: metadata.len(),
                order,
            };
            ::wasm_direct_core::tracing::info!(
                "STORAGE_SOURCE {}",
                serde_json::json!({"device":endpoint.device,"name":endpoint.name,
                "file":configuration.path,"bytes":endpoint.length,"pci":bdf,"numa_node":node,
                "block_path":device_path,"arena_order":endpoint.order,"direct":true})
            );
            sources.push(Source {
                file,
                endpoint,
                admitted: (1u64 << spaces) - 1,
            });
        }
        let queue = IoUring::new(u32::from_usize_or_max(capacity))?;
        ::wasm_direct_core::tracing::info!(
            "STORAGE_QUEUE {}",
            serde_json::json!({"sq_entries":queue.params().sq_entries(),
            "cq_entries":queue.params().cq_entries(),"source_count":sources.len()})
        );
        Ok(Self {
            queue,
            sources,
            pending: BTreeMap::new(),
            ready: VecDeque::new(),
            peak: 0,
            peak_reserved: 0,
            submitted: 0,
            completed: 0,
        })
    }

    pub(crate) fn endpoints(&self) -> impl Iterator<Item = &FileEndpoint> {
        self.sources.iter().map(|source| &source.endpoint)
    }

    pub(crate) fn credit(&self) -> bool {
        self.pending.len() < self.queue.params().sq_entries().to_usize()
    }

    pub(crate) fn busy(&self) -> bool {
        !self.pending.is_empty() || !self.ready.is_empty()
    }

    pub(crate) fn admitted(&self, device: u64, arena: usize) -> bool {
        device
            .checked_sub(FILE_DEVICE)
            .and_then(|index| self.sources.get(index.to_usize_or_max()))
            .is_some_and(|source| {
                arena < 64 && source.admitted & (1u64 << arena) != 0
            })
    }

    fn completion(entry: Entry, bytes: u64, status: u64) -> Entry {
        Entry {
            arguments: [entry.arguments[2] >> 32, bytes, status, 0],
            ..entry
        }
    }

    pub(crate) fn reject(&mut self, entry: Entry, error: io::Error) {
        ::wasm_direct_core::tracing::warn!("Storage request: {error}");
        self.ready.push_back(Self::completion(
            entry,
            0,
            u64::from(
                error.raw_os_error().unwrap_or(consts::EIO).unsigned_abs(),
            ),
        ));
    }

    pub(crate) fn submit(
        &mut self,
        entry: Entry,
        buffer: DeviceBuffer,
    ) -> io::Result<()> {
        let preparation = (|| {
            let source = entry
                .device
                .checked_sub(FILE_DEVICE)
                .and_then(|index| self.sources.get(index.to_usize_or_max()))
                .ok_or_else(|| {
                    fault("Storage request requires its opened file identity")
                })?;
            let offset = entry.arguments[2].low_half().to_usize();
            let length = buffer.len().checked_sub(offset).ok_or_else(|| {
                fault("Storage destination requires its bounded range")
            })?;
            let address = unsafe { buffer.pointer().add(offset) };
            if entry.command != FILE_READ
                || address.addr() % FILE_ALIGN != 0
                || length == 0
                || length % FILE_ALIGN != 0
                || length > u32::MAX.to_usize()
                || !entry.arguments[3].is_multiple_of(FILE_ALIGN.to_u64())
                || entry.arguments[3] >= source.endpoint.length
                || self.pending.contains_key(&entry.request)
            {
                return Err(fault(
                    "Storage read requires its aligned range and unique request",
                ));
            }
            Ok(opcode::Read::new(
                types::Fd(source.file.as_raw_fd()),
                address,
                u32::from_usize_or_max(length),
            )
            .offset(entry.arguments[3])
            .build()
            .user_data(entry.request))
        })();
        let command = match preparation {
            Ok(command) => command,
            Err(error) => {
                self.reject(entry, error);
                return Ok(());
            }
        };
        unsafe { self.queue.submission().push(&command) }
            .map_err(|_| fault("Storage queue requires submission credit"))?;
        self.pending
            .insert(entry.request, Operation { entry, buffer });
        self.peak = self.peak.max(self.pending.len());
        self.peak_reserved = self.peak_reserved.max(
            self.pending
                .values()
                .map(|operation| operation.buffer.reserved_bytes())
                .sum(),
        );
        self.submitted += 1;
        match self.queue.submit() {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn poll(&mut self) -> io::Result<Option<Entry>> {
        if let Some(entry) = self.ready.pop_front() {
            return Ok(Some(entry));
        }
        if self.pending.is_empty() {
            return Ok(None);
        }
        match self.queue.submit() {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
        let Some(completion) = self.queue.completion().next() else {
            return Ok(None);
        };
        let operation = self
            .pending
            .remove(&completion.user_data())
            .ok_or_else(|| {
                fault("Storage completion requires its retained destination")
            })?;
        self.completed += 1;
        let result = completion.result();
        // The kernel's CQE retires destination writes before the root returns.
        Ok(Some(Self::completion(
            operation.entry,
            u64::try_from(result).unwrap_or(0),
            if result < 0 {
                u64::from(result.unsigned_abs())
            } else {
                0
            },
        )))
    }
}

impl Drop for Storage {
    fn drop(&mut self) {
        while !self.pending.is_empty() {
            match self.queue.submit_and_wait(1) {
                Ok(_) => {
                    while let Some(completion) = self.queue.completion().next()
                    {
                        self.pending.remove(&completion.user_data());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => std::process::abort(),
            }
        }
        ::wasm_direct_core::tracing::info!(
            "STORAGE_RESOURCES {}",
            serde_json::json!({"submitted":self.submitted,"completed":self.completed,
            "peak_pending":self.peak,"peak_pending_reserved_bytes":self.peak_reserved,"pending":self.pending.len()})
        );
    }
}
