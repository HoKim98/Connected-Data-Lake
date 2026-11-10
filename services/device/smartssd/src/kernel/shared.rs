// SPDX-License-Identifier: GPL-2.0-or-later
use alloc::vec;
use std::{
    fs::{File, OpenOptions},
    io,
    os::fd::AsRawFd,
    path::Path,
    ptr,
    sync::{
        Arc,
        atomic::{
            AtomicU64,
            Ordering::{AcqRel, Acquire, Relaxed, Release},
        },
    },
    time::{Duration, Instant},
};

use crate::consts;

use super::{attach, frame, offload::StreamPort};

const HEADER: usize = 8;
const MAGIC: u64 = 0x5349_4746_504f_4f4c;
pub(crate) const HOST_QUEUES: u64 = 0x5349_4746_484f_5354;

pub struct Image {
    mapping: *mut u8,
    mapping_bytes: usize,
    words: *const AtomicU64,
    layout: frame::Layout,
    stride: usize,
    count: u32,
    _file: File,
}

// Every mutable cell uses atomics. A shared bitmap assigns each request queue
// to one session across all processes that retain this mapping.
unsafe impl Send for Image {}
unsafe impl Sync for Image {}

impl Image {
    pub fn prepare(
        storage: &mut [u64],
        layout: frame::Layout,
        count: u32,
    ) -> io::Result<&mut [u64]> {
        let stride =
            layout.stream_stride().ok_or(io::ErrorKind::InvalidInput)?;
        let span = layout
            .stream_span(count, stride as u32)
            .ok_or(io::ErrorKind::InvalidInput)?
            / 8;
        if storage.len() < HEADER + span || storage.as_ptr().addr() & 63 != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        storage[..HEADER].copy_from_slice(&[
            MAGIC,
            layout.words as u64,
            layout.carried as u64,
            count as u64,
            if count == 64 {
                u64::MAX
            } else {
                (1_u64 << count) - 1
            },
            0,
            0,
            0,
        ]);
        storage[HEADER..HEADER + 8].fill(0);
        Ok(&mut storage[HEADER..HEADER + span])
    }

    /// The file owner retains its size and the admitted worker through all
    /// mapped sessions; offset addresses the pool prepared by that owner.
    pub unsafe fn open(
        path: &Path,
        offset: u64,
        layout: frame::Layout,
        count: u32,
    ) -> io::Result<Arc<Self>> {
        let stride =
            layout.stream_stride().ok_or(io::ErrorKind::InvalidInput)?;
        let bytes = layout
            .stream_span(count, stride as u32)
            .ok_or(io::ErrorKind::InvalidInput)?
            .checked_add(HEADER * 8)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let page = unsafe { libc::sysconf(consts::_SC_PAGESIZE) };
        if page <= 0
            || offset & 63 != 0
            || offset
                .checked_add(bytes as u64)
                .is_none_or(|end| end > file.metadata().map_or(0, |m| m.len()))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let base = offset / page as u64 * page as u64;
        let leading = (offset - base) as usize;
        let mapping_bytes = leading + bytes;
        let mapping = unsafe {
            libc::mmap(
                ptr::null_mut(),
                mapping_bytes,
                consts::PROT_READ | consts::PROT_WRITE,
                consts::MAP_SHARED,
                file.as_raw_fd(),
                base.try_into().map_err(|_| io::ErrorKind::InvalidInput)?,
            )
        };
        if mapping == consts::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let image = Arc::new(Self {
            mapping: mapping.cast(),
            mapping_bytes,
            words: unsafe { mapping.cast::<u8>().add(leading).cast() },
            layout,
            stride: stride / 8,
            count,
            _file: file,
        });
        for (index, expected) in [
            MAGIC,
            layout.words as u64,
            layout.carried as u64,
            count as u64,
        ]
        .into_iter()
        .enumerate()
        {
            if image.word(index).load(Acquire) != expected {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(image)
    }

    fn word(&self, index: usize) -> &AtomicU64 {
        // All indices derive from the mapped layout or the fixed header.
        unsafe { &*self.words.add(index) }
    }

    pub fn session(self: &Arc<Self>) -> io::Result<Session> {
        if self.word(HEADER).load(Acquire) != 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mask = self.word(4);
        let mut available = mask.load(Acquire);
        let index = loop {
            let index = available.trailing_zeros();
            if index >= self.count {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            match mask.compare_exchange_weak(
                available,
                available & !(1_u64 << index),
                AcqRel,
                Acquire,
            ) {
                Ok(_) => break index,
                Err(current) => available = current,
            }
        };
        let start = HEADER + 8 + index as usize * self.stride;
        // The session's Arc owns these cells. Its reserved bit grants exclusive
        // publication through the synchronous invocation and its completion.
        let storage = unsafe {
            std::slice::from_raw_parts(self.words.add(start), self.stride)
        };
        let header =
            unsafe { std::slice::from_raw_parts(self.words.add(HEADER), 8) };
        let port =
            match StreamPort::retained(storage, header, self.layout, index) {
                Ok(port) => port,
                Err(error) => {
                    mask.fetch_or(1_u64 << index, Release);
                    return Err(error);
                }
            };
        Ok(Session {
            image: self.clone(),
            index,
            port,
        })
    }

    pub fn stop(&self) -> io::Result<()> {
        let full = if self.count == 64 {
            u64::MAX
        } else {
            (1_u64 << self.count) - 1
        };
        self.word(4)
            .compare_exchange(full, 0, AcqRel, Acquire)
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        self.word(HEADER)
            .compare_exchange(0, 1, AcqRel, Acquire)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        let header =
            unsafe { std::slice::from_raw_parts(self.words.add(HEADER), 8) };
        signal(header);
        Ok(())
    }
}

fn signal(header: &[AtomicU64]) {
    header[2].fetch_add(1, AcqRel);
    if header[4].load(Acquire) != 0 {
        // The mapped file supplies the same shared futex key in both processes.
        unsafe {
            libc::syscall(
                consts::SYS_FUTEX,
                header[2].as_ptr().cast::<u32>(),
                consts::FUTEX_WAKE,
                1,
            );
        }
    }
}

pub(crate) fn publish(header: &[AtomicU64], index: u32) {
    header[1].fetch_or(1_u64 << index, Release);
    signal(header);
}

pub(crate) fn serve(
    image: &attach::FrameImage,
    cells: &[AtomicU64],
    count: u32,
    stride: u32,
    layout: frame::Layout,
) -> io::Result<u64> {
    let span = layout
        .stream_span(count, stride)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if cells.len() * 8 != span || cells[3].load(Acquire) != HOST_QUEUES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut session = image.session()?;
    let mut frames = vec![0_u64; layout.words * 8];
    let mut original = frames.clone();
    let half = layout.words.next_multiple_of(8);
    let stride = stride as usize / 8;
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut active = Instant::now();
    let mut completed = 0;
    while cells[0].load(Acquire) == 0 && Instant::now() < deadline {
        let mut pending = cells[1].swap(0, AcqRel);
        if count < 64 && pending >> count != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if pending == 0 {
            if active.elapsed() < Duration::from_micros(10) {
                std::hint::spin_loop();
                continue;
            }
            let notification = cells[2].load(Acquire) as u32;
            cells[4].store(1, Release);
            if cells[1].load(Acquire) == 0 && cells[0].load(Acquire) == 0 {
                let remaining =
                    deadline.saturating_duration_since(Instant::now());
                let timeout = libc::timespec {
                    tv_sec: remaining.as_secs() as _,
                    tv_nsec: remaining.subsec_nanos() as _,
                };
                // The timeout bounds each device command and handles owner
                // loss.
                unsafe {
                    libc::syscall(
                        consts::SYS_FUTEX,
                        cells[2].as_ptr().cast::<u32>(),
                        consts::FUTEX_WAIT,
                        notification,
                        &timeout,
                    );
                }
            }
            cells[4].store(0, Release);
            continue;
        }
        active = Instant::now();
        while pending != 0 {
            let index = pending.trailing_zeros() as usize;
            pending &= pending - 1;
            let slot = &cells[8 + index * stride..8 + (index + 1) * stride];
            let sequence = u64::from_le(slot[0].load(Acquire));
            if sequence == u64::from_le(slot[frame::STREAM_DONE].load(Acquire))
            {
                continue;
            }
            let rows = u64::from_le(slot[1].load(Relaxed)) as usize;
            let mut changed = [0_u64; 2];
            let outcome = if (1..=8).contains(&rows) {
                for (row, input) in frames[..rows * layout.words]
                    .chunks_mut(layout.words)
                    .enumerate()
                {
                    let start = frame::STREAM_HEADER_WORDS + row * half * 2;
                    for (word, value) in input.iter_mut().enumerate() {
                        *value = u64::from_le(slot[start + word].load(Relaxed));
                    }
                }
                original[..rows * layout.words]
                    .copy_from_slice(&frames[..rows * layout.words]);
                session.invoke_words(
                    &mut frames[..rows * layout.words],
                    layout.carried,
                )
            } else {
                Err(io::ErrorKind::InvalidInput.into())
            };
            if outcome.is_ok() {
                for row in 0..rows {
                    if row > 0 {
                        original[row * layout.words
                            ..row * layout.words + layout.carried]
                            .copy_from_slice(
                                &frames[(row - 1) * layout.words
                                    ..(row - 1) * layout.words
                                        + layout.carried],
                            );
                    }
                    let output =
                        &frames[row * layout.words..(row + 1) * layout.words];
                    let before =
                        &original[row * layout.words..(row + 1) * layout.words];
                    for (line, values) in output.chunks(8).enumerate() {
                        if values == &before[line * 8..line * 8 + values.len()]
                        {
                            continue;
                        }
                        changed[row / 4] |= 1_u64 << ((row % 4) * 16 + line);
                        let start = frame::STREAM_HEADER_WORDS
                            + row * half * 2
                            + half
                            + line * 8;
                        for (word, value) in values.iter().enumerate() {
                            slot[start + word].store(value.to_le(), Relaxed);
                        }
                    }
                }
                completed += rows as u64;
            }
            slot[frame::STREAM_STATUS].store(
                outcome
                    .err()
                    .map_or(0, |e| {
                        e.raw_os_error().unwrap_or(consts::EINVAL) as u64
                    })
                    .to_le(),
                Relaxed,
            );
            slot[frame::STREAM_CHANGED].store(changed[0].to_le(), Relaxed);
            slot[frame::STREAM_CHANGED + 1].store(changed[1].to_le(), Relaxed);
            slot[frame::STREAM_OUTPUT].store(2_u64.to_le(), Relaxed);
            slot[frame::STREAM_DONE].store(sequence.to_le(), Release);
            // The completion value is the futex predicate. Publishing before
            // waking also covers a caller that begins waiting at this boundary.
            unsafe {
                libc::syscall(
                    consts::SYS_FUTEX,
                    slot[frame::STREAM_DONE].as_ptr().cast::<u32>(),
                    consts::FUTEX_WAKE,
                    1,
                );
            }
        }
    }
    cells[4].store(0, Release);
    cells[6].fetch_add(completed, Release);
    cells[7].fetch_add(1, Release);
    Ok(completed)
}

impl Drop for Image {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.mapping.cast(), self.mapping_bytes);
        }
    }
}

pub struct Session {
    image: Arc<Image>,
    index: u32,
    port: StreamPort<'static>,
}

impl Session {
    pub fn invoke<const WORDS: usize>(
        &mut self,
        frames: &mut [[u64; WORDS]],
        carried: usize,
    ) -> io::Result<()> {
        if carried != self.image.layout.carried {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.port.invoke(frames)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.image.word(4).fetch_or(1_u64 << self.index, Release);
    }
}
