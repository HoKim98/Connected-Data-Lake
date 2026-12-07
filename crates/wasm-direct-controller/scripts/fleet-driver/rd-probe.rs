#![no_std]
#![no_main]

// The caller supplies a connected controller stream on stdin/stdout and
// collects the sample on fd 3. Frame tags match the desktop bridge.
use core::ffi::{CStr, c_char, c_int, c_long};
use core::panic::PanicInfo;

#[repr(C)]
struct Timespec {
    seconds: c_long,
    nanos: c_long,
}
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}
#[link(name = "c")]
unsafe extern "C" {
    fn clock_gettime(clock: c_int, time: *mut Timespec) -> c_int;
    fn poll(fds: *mut PollFd, count: usize, millis: c_int) -> c_int;
    fn read(fd: c_int, buffer: *mut u8, count: usize) -> isize;
    fn write(fd: c_int, buffer: *const u8, count: usize) -> isize;
    fn getrandom(buffer: *mut u8, count: usize, flags: u32) -> isize;
    fn dprintf(fd: c_int, format: *const c_char, ...) -> c_int;
    fn _exit(status: c_int) -> !;
}
#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    fail(c"probe panic");
}

fn fail(reason: &CStr) -> ! {
    unsafe {
        dprintf(2, c"desktop probe: %s\n".as_ptr(), reason.as_ptr());
        _exit(1)
    }
}

fn now() -> u64 {
    let mut time = Timespec {
        seconds: 0,
        nanos: 0,
    };
    if unsafe { clock_gettime(1, &mut time) } != 0 {
        fail(c"monotonic clock");
    }
    time.seconds as u64 * 1_000_000_000 + time.nanos as u64
}

fn send(mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let count = unsafe { write(1, bytes.as_ptr(), bytes.len()) };
        if count <= 0 {
            fail(c"write");
        }
        bytes = &bytes[count as usize..];
    }
}

struct Reader {
    bytes: [u8; 65536],
    start: usize,
    end: usize,
}

impl Reader {
    fn fill(&mut self, deadline: u64) -> bool {
        let left = deadline.saturating_sub(now());
        if left == 0 {
            return false;
        }
        if self.start != self.end {
            return true;
        }
        let mut fd = PollFd {
            fd: 0,
            events: 1,
            revents: 0,
        };
        match unsafe { poll(&mut fd, 1, left.div_ceil(1_000_000) as c_int) } {
            0 => return false,
            1 => {}
            _ => fail(c"poll"),
        }
        let count =
            unsafe { read(0, self.bytes.as_mut_ptr(), self.bytes.len()) };
        if count <= 0 {
            fail(c"unexpected end of stream");
        }
        self.start = 0;
        self.end = count as usize;
        true
    }

    fn take(&mut self, deadline: u64) -> Option<u8> {
        if !self.fill(deadline) {
            return None;
        }
        let byte = self.bytes[self.start];
        self.start += 1;
        Some(byte)
    }

    fn frame(&mut self, deadline: u64) -> Option<(u8, bool, [u8; 125], usize)> {
        let head = self.take(deadline)?;
        let length = self.take(deadline)?;
        if head & 0x70 != 0 || length & 0x80 != 0 {
            fail(c"invalid frame header");
        }
        let mut size = usize::from(length);
        if size >= 126 {
            let width = if size == 126 { 2 } else { 8 };
            size = 0;
            for _ in 0..width {
                size =
                    size.checked_mul(256)? + usize::from(self.take(deadline)?);
            }
        }
        if size > 64 * 1024 * 1024 || (head & 8 != 0 && size > 125) {
            fail(c"invalid frame size");
        }
        let mut prefix = [0; 125];
        for byte in prefix.iter_mut().take(size) {
            *byte = self.take(deadline)?;
        }
        let mut remaining = size.saturating_sub(prefix.len());
        while remaining > 0 {
            if !self.fill(deadline) {
                return None;
            }
            let count = remaining.min(self.end - self.start);
            self.start += count;
            remaining -= count;
        }
        Some((head & 15, head & 128 != 0, prefix, size))
    }
}

fn record(opcode: u8, payload: &[u8]) {
    let mut frame = [0; 131];
    frame[0] = 128 | opcode;
    frame[1] = 128 | payload.len() as u8;
    if unsafe { getrandom(frame[2..6].as_mut_ptr(), 4, 0) } != 4 {
        fail(c"mask entropy");
    }
    for (index, byte) in payload.iter().enumerate() {
        frame[index + 6] = byte ^ frame[2 + index % 4];
    }
    send(&frame[..payload.len() + 6]);
}

#[unsafe(no_mangle)]
extern "C" fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    if argc != 2 && argc != 4 {
        fail(c"usage: rd-probe request-path [x y]");
    }
    let arg = |index| unsafe { CStr::from_ptr(*argv.add(index)) };
    let coordinate = |index| {
        arg(index)
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or_else(|| fail(c"invalid coordinate"))
            .to_be_bytes()
    };
    send(b"GET ");
    send(arg(1).to_bytes());
    send(b" HTTP/1.1\r\nHost: 127.0.0.1:17832\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let mut reader = Reader {
        bytes: [0; 65536],
        start: 0,
        end: 0,
    };
    let mut header = [0; 8192];
    let deadline = now() + 20_000_000_000;
    for index in 0..header.len() {
        header[index] = reader
            .take(deadline)
            .unwrap_or_else(|| fail(c"upgrade timeout"));
        if header[..=index].ends_with(b"\r\n\r\n") {
            if !(header.starts_with(b"HTTP/1.1 101\r\n")
                || header.starts_with(b"HTTP/1.1 101 "))
                || !header[..index]
                    .windows(28)
                    .any(|value| value == b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
            {
                fail(c"controller did not upgrade");
            }
            break;
        }
        if index + 1 == header.len() {
            fail(c"upgrade header too long");
        }
    }

    // A cold controller can try several capture and encoder combinations
    // before the first video frame. Measure steady state separately below.
    const SAMPLE_NS: u64 = 10_000_000_000;
    let mut deadline = now() + 90_000_000_000;
    let mut intervals = [0_u64; 16384];
    let mut frames = 0;
    let mut previous = 0;
    let mut video = false;
    let mut sequence = None;
    let mut previous_sequence: Option<u32> = None;
    let mut keyframe = false;
    while let Some((opcode, final_frame, data, size)) = reader.frame(deadline) {
        match opcode {
            1 => video = false,
            2 => {
                video = (size > 7 && data[0] == 1)
                    || (size > 2 && data[..2] == [255, 216]);
                sequence = (size > 7 && data[0] == 1).then(|| {
                    u32::from_le_bytes([data[3], data[4], data[5], data[6]])
                });
                keyframe = sequence.is_some() && data[2] != 0;
            }
            0 => {}
            8 => fail(c"controller closed the stream early"),
            9 => {
                record(10, &data[..size]);
                continue;
            }
            _ => continue,
        }
        if !final_frame || !video {
            continue;
        }
        let time = now();
        if frames == 0 {
            if argc == 4 {
                let [xh, xl] = coordinate(2);
                let [yh, yl] = coordinate(3);
                record(2, &[0, xh, xl, yh, yl]);
                record(2, &[1, 1, 1]);
                record(2, &[1, 1, 0]);
                deadline = time + 750_000_000;
            } else {
                // Time ten seconds of video after the encoder starts.
                deadline = time + SAMPLE_NS;
            }
        }
        if frames > 0 {
            if frames >= intervals.len() {
                fail(c"too many video frames");
            }
            intervals[frames - 1] = time - previous;
            if argc == 2 {
                let skipped = sequence
                    .zip(previous_sequence)
                    .map_or(0, |(next, last)| {
                        next.wrapping_sub(last).saturating_sub(1)
                    });
                unsafe {
                    dprintf(
                        3,
                        c"gap\t%zu\t%llu\t%u\t%u\n".as_ptr(),
                        frames,
                        time - previous,
                        u32::from(keyframe),
                        skipped,
                    );
                }
            }
        }
        previous = time;
        previous_sequence = sequence;
        frames += 1;
    }
    if frames < 2 && (argc == 2 || frames == 0) {
        fail(c"insufficient video frames");
    }
    record(8, &[]);
    if argc == 2 {
        // Count the whole observation window and include any stall that
        // persisted through its end.
        intervals[frames - 1] = deadline.saturating_sub(previous);
        let intervals = &mut intervals[..frames];
        intervals.sort_unstable();
        let slow =
            &intervals[intervals.len() - intervals.len().div_ceil(100)..];
        let mean_ns = slow.iter().sum::<u64>() / slow.len() as u64;
        if mean_ns == 0 {
            fail(c"invalid frame timing");
        }
        unsafe {
            let average = (frames - 1) as f64 * 1e9 / SAMPLE_NS as f64;
            dprintf(
                3,
                c"%zu\t%.3f\t%.3f\n".as_ptr(),
                frames,
                1e9 / mean_ns as f64,
                average,
            );
        }
    }
    0
}
