//! Loaned extents carried through storage, transport, and completion queues.

use alloc::vec::Vec;
use std::io;

use super::{Activity, Arena, Client, Driver, Frame, Reply};

#[derive(Clone, Copy)]
pub struct Extent {
    pub target: u32,
    pub offset: u64,
    pub bytes: u32,
}

/// One transfer retains its allocation through both DMA owners and the peer
/// acknowledgement. The caller publishes the snapshot after synchronizing
/// every destination file and the containing directory.
pub struct Pump {
    client: Client,
    driver: Driver,
    extents: Vec<Extent>,
    lanes: Vec<Lane>,
    sending: bool,
    completed: usize,
    transitions: u64,
    generation: u64,
}

struct Lane {
    next: usize,
    index: u64,
    pointer: usize,
    offset: u32,
    frame: Option<Frame>,
}

impl Pump {
    pub fn new(
        arena: &Arena,
        client: Client,
        driver: Driver,
        extents: Vec<Extent>,
        lanes: usize,
        sending: bool,
    ) -> io::Result<Self> {
        if lanes == 0 || extents.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let maximum = extents.iter().map(|e| e.bytes).max().unwrap() as usize;
        if extents.iter().any(|e| {
            e.bytes == 0 || e.bytes % 4096 != 0 || e.offset % 4096 != 0
        }) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let capacity = maximum
            .checked_add(4095)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut frames = Vec::with_capacity(lanes);
        for next in 0..lanes {
            let frame =
                Frame::new(arena, &[0; 16], capacity).map_err(|error| {
                    io::Error::other(alloc::format!("{error:?}"))
                })?;
            let offset = frame.payload().as_ptr().align_offset(4096);
            frames.push(Lane {
                next,
                index: frame.index(),
                pointer: frame.payload().as_ptr() as usize,
                offset: offset as u32,
                frame: Some(frame),
            });
        }
        Ok(Self {
            client,
            driver,
            extents,
            lanes: frames,
            sending,
            completed: 0,
            transitions: 0,
            generation: 0,
        })
    }

    fn command(&self, lane: usize, phase: u64) -> [u32; 16] {
        let extent = self.extents[self.lanes[lane].next];
        let file = if self.sending { phase == 1 } else { phase == 3 };
        let mut words = [0; 16];
        words[0] = if self.sending {
            if phase == 3 { 1 } else { 2 }
        } else if phase == 1 {
            2
        } else {
            1
        };
        words[1] = if file {
            extent.target
        } else {
            100 + lane as u32
        };
        words[2] = self.lanes[lane].offset;
        words[3] = if phase == 5 { 8 } else { extent.bytes };
        if file {
            words[10] = extent.offset as u32;
            words[11] = (extent.offset >> 32) as u32;
        }
        words
    }

    fn submit(&self, lane: usize, phase: u64, reply: Reply) -> io::Result<()> {
        self.client
            .forward(
                reply,
                &self.command(lane, phase),
                (phase << 32) | lane as u64,
            )
            .map_err(|_| io::Error::other("snapshot submission capacity"))
    }

    pub fn start(&mut self) -> io::Result<()> {
        if self.completed != 0 && self.completed != self.extents.len() {
            return Err(io::Error::other("snapshot active"));
        }
        if self.generation >= 0x7f_ffff
            || self.extents.len() >= u32::MAX as usize
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.generation += 1;
        self.completed = 0;
        self.transitions = 0;
        for (index, lane) in self.lanes.iter_mut().enumerate() {
            lane.next = index;
        }
        for lane in 0..self.lanes.len().min(self.extents.len()) {
            let frame = self.lanes[lane]
                .frame
                .take()
                .ok_or_else(|| io::Error::other("snapshot already started"))?;
            self.submit(
                lane,
                1,
                Reply {
                    request: 0,
                    status: 0,
                    result: 0,
                    frame,
                },
            )?;
        }
        self.driver.progress(false)?;
        Ok(())
    }

    /// The transition receives only descriptor state. Payload bytes stay in
    /// the registered allocation throughout file and transport operations.
    pub fn run(
        &mut self,
        mut transition: impl FnMut([u64; 5]) -> io::Result<u64>,
    ) -> io::Result<Activity> {
        while self.completed < self.extents.len() {
            self.driver.progress(false)?;
            while let Some(mut reply) =
                self.client.completion().map_err(|error| {
                    io::Error::other(alloc::format!("{error:?}"))
                })?
            {
                let lane = reply.request as u32 as usize;
                let phase = reply.request >> 32;
                let owner = self
                    .lanes
                    .get(lane)
                    .ok_or_else(|| io::Error::other("snapshot lane"))?;
                if reply.status != 0 {
                    return Err(io::Error::from_raw_os_error(-reply.status));
                }
                if reply.frame.index() != owner.index
                    || reply.frame.payload().as_ptr() as usize != owner.pointer
                {
                    return Err(io::Error::other("snapshot allocation owner"));
                }
                let expected = u64::from(self.command(lane, phase)[3]);
                let ticket = (self.generation << 32) | (owner.next as u64 + 1);
                let state = (ticket << 8) | phase;
                let next = transition([
                    state,
                    1,
                    reply.result,
                    expected,
                    ticket << 8,
                ])?;
                self.transitions += 1;
                let successor = match phase {
                    1 => 3,
                    3 => 5,
                    5 => 1,
                    _ => 7,
                };
                if next != ((ticket << 8) | successor) {
                    return Err(io::Error::other(
                        "snapshot transition rejected",
                    ));
                }
                let offset = owner.offset as usize;
                if phase == 5 {
                    if self.sending
                        && u64::from_le_bytes(
                            reply.frame.payload()[offset..offset + 8]
                                .try_into()
                                .unwrap(),
                        ) != ticket
                    {
                        return Err(io::Error::other(
                            "snapshot acknowledgement",
                        ));
                    }
                    self.completed += 1;
                    self.lanes[lane].next += self.lanes.len();
                    if self.lanes[lane].next >= self.extents.len() {
                        self.lanes[lane].frame = Some(reply.frame);
                        continue;
                    }
                } else if phase == 3 && !self.sending {
                    reply.frame.payload_mut()[offset..offset + 8]
                        .copy_from_slice(&ticket.to_le_bytes());
                }
                self.submit(lane, successor, reply)?;
            }
        }
        Ok(self.driver.activity())
    }

    pub fn transitions(&self) -> u64 {
        self.transitions
    }
}
