use std::{io, path::Path};

use io_uring::cqueue;

use crate::{dma::poll::DMAPoll, fs, ops};

#[derive(Debug)]
pub(super) struct Context<'a> {
    entries: &'a mut Vec<fs::DirEntry>,
    path: &'a Path,
    ret: &'a mut Option<io::Result<u32>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(_: &mut super::Queue, op: ops::opcode::ReadDir<'a>) -> Option<Self> {
        let ops::opcode::ReadDir { entries, path, ret } = op;

        let ctx = Self { entries, path, ret };
        let path = ctx.path;

        {
            *ctx.ret = Some(match ::std::fs::read_dir(path) {
                Ok(dir) => {
                    let mut len = 0;
                    for entry in
                        dir.into_iter()
                            .filter_map(|result| result.ok())
                            .filter_map(|entry| {
                                Some(fs::DirEntry {
                                    metadata: entry.metadata().ok()?.into(),
                                    path: entry.path(),
                                })
                            })
                    {
                        ctx.entries.push(entry);
                        len += 1;
                    }
                    Ok(len)
                }
                Err(error) => Err(error),
            });
        }
        None
    }

    // pub(super) fn poll(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
    //     let entries = poll_io_uring!(self, &entry);

    //     // Store the return data
    //     let result = Ok(entries as _);
    //     *self.ret = Some(result);

    //     DMAPoll::Ready
    // }

    pub(super) fn poll(&mut self, _: &mut super::Queue, _: cqueue::Entry) -> DMAPoll {
        DMAPoll::Ready
    }
}
