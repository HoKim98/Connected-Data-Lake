// SPDX-License-Identifier: GPL-2.0-or-later
use alloc::{format, vec};
use super::attach;
use crate::subring::{Event, Frame, Instrument};
use polytime::sigbpf::prelude::*;
use polytime::sigbpf::{Options, SigBpfImage};
use std::{
    collections::VecDeque,
    io,
    os::fd::{AsFd, OwnedFd},
    sync::{Arc, Mutex},
};

#[derive(Copy, Clone, Debug)]
pub struct Sample {
    pub arguments: [u64; 5],
    pub output: u64,
}

#[derive(Default)]
pub struct Trace {
    pub calls: u64,
    pub samples: VecDeque<Sample>,
}

pub struct Observer {
    device: Arc<attach::Device>,
    descriptor: OwnedFd,
    member: u32,
    channel: u32,
    capacity: usize,
    trace: Arc<Mutex<Trace>>,
}

impl Observer {
    pub fn attach(
        device: Arc<attach::Device>,
        image: &SigBpfImage,
        member: u32,
        channel: u32,
        capacity: usize,
    ) -> io::Result<(Self, Arc<Mutex<Trace>>)> {
        let circuit = image.circuit(Options::default())
            .map_err(|outcome| io::Error::new(io::ErrorKind::InvalidInput, format!("signal circuit status {}", outcome.status)))?;
        let mut log = vec![0; 65536];
        let descriptor = attach::attach_circuit(&device, image.bytes(), &circuit, member, channel, image.rules(), &mut log)?;
        let trace = Arc::new(Mutex::new(Trace::default()));
        Ok((Self { device, descriptor, member, channel, capacity, trace: trace.clone() }, trace))
    }
}

impl Instrument for Observer {
    fn observe(&mut self, event: Event, request: u64, frame: &Frame) -> io::Result<()> {
        let command = frame.command();
        let (phase, result) = match event {
            Event::Submission => (0, 0),
            Event::Completion { status, result } => (1 | (u64::from(status as u32) << 32), result),
        };
        let arguments = [
            request,
            phase,
            u64::from(command[0]) | (u64::from(command[1]) << 32),
            frame.payload().len() as u64,
            result,
        ];
        let output = attach::invoke(&self.device, self.member, self.channel, arguments)?;
        let mut trace = self.trace.lock().map_err(|_| io::Error::other("instrument owner"))?;
        trace.calls += 1;
        if self.capacity != 0 {
            if trace.samples.len() == self.capacity {
                trace.samples.pop_front();
            }
            trace.samples.push_back(Sample { arguments, output });
        }
        Ok(())
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        let _ = attach::detach(self.descriptor.as_fd());
    }
}
