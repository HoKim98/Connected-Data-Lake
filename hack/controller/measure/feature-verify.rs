#![no_std]
#![no_main]

// Build with rustc --edition=2024 -C panic=abort -O feature-verify.rs -o
// feature-verify. Feed the original Markdown on stdin. Stdout is the
// device-ordered review queue.
use core::ffi::{c_char, c_int, c_void};
use core::fmt::{self, Write};
use core::panic::PanicInfo;

#[link(name = "c")]
unsafe extern "C" {
    static stdin: *mut c_void;
    fn fgets(
        buffer: *mut c_char,
        size: c_int,
        stream: *mut c_void,
    ) -> *mut c_char;
    fn ferror(stream: *mut c_void) -> c_int;
    fn write(fd: c_int, buffer: *const u8, length: usize) -> isize;
    fn _exit(status: c_int) -> !;
}

struct Output(c_int);

impl Write for Output {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        write_bytes(self.0, value.as_bytes())
    }
}

fn write_bytes(fd: c_int, mut bytes: &[u8]) -> fmt::Result {
    while !bytes.is_empty() {
        let count = unsafe { write(fd, bytes.as_ptr(), bytes.len()) };
        if count <= 0 {
            return Err(fmt::Error);
        }
        bytes = &bytes[count as usize..];
    }
    Ok(())
}

fn field(line: &str) -> impl Iterator<Item = &str> {
    line.trim_matches('|').split('|').map(str::trim)
}

fn classify(status: &str) -> Option<usize> {
    if status.starts_with("통과:") {
        Some(0)
    } else if ["미검증", "1080p 미검증", "캡처 미확인", "접속 실패"]
        .iter()
        .any(|prefix| status.starts_with(prefix))
    {
        Some(1)
    } else if status.starts_with("화면 확인:") {
        Some(2)
    } else if status.starts_with("실패:") || status.starts_with("미판정:")
    {
        Some(3)
    } else {
        None
    }
}

const DEVICES: usize = 6;
const ROWS: usize = 386;
const WIDTH: usize = 16_384;
static mut SOURCE: [[u8; WIDTH]; ROWS] = [[0; WIDTH]; ROWS];

fn queue(source: &mut [[u8; WIDTH]; ROWS]) -> Result<(), fmt::Error> {
    let mut buffer = [0u8; WIDTH];
    let mut devices = [""; DEVICES];
    let mut header = [0u8; WIDTH];
    let mut rows = 0;
    let mut active = false;
    loop {
        let input = unsafe { stdin };
        if unsafe { fgets(buffer.as_mut_ptr().cast(), WIDTH as c_int, input) }
            .is_null()
        {
            if unsafe { ferror(input) } != 0 {
                return Err(fmt::Error);
            }
            break;
        }
        let end = buffer
            .iter()
            .position(|&byte| byte == 0)
            .ok_or(fmt::Error)?;
        let line = core::str::from_utf8(&buffer[..end])
            .map_err(|_| fmt::Error)?
            .trim();
        if line.starts_with("| 범위 | 기능 |") {
            if active || field(line).count() != DEVICES + 2 {
                return Err(fmt::Error);
            }
            header[..end].copy_from_slice(&buffer[..end]);
            active = true;
            continue;
        }
        if !active || line.is_empty() || line.starts_with("|---|") {
            continue;
        }
        if !line.starts_with('|') {
            break;
        }
        if field(line).count() != DEVICES + 2
            || rows == ROWS
            || end == WIDTH - 1
        {
            return Err(fmt::Error);
        }
        source[rows][..end].copy_from_slice(&buffer[..end]);
        rows += 1;
    }
    if rows != ROWS {
        return Err(fmt::Error);
    }

    let decode = |bytes: &'_ [u8]| bytes.iter().position(|&byte| byte == 0);
    let names =
        core::str::from_utf8(&header[..decode(&header).ok_or(fmt::Error)?])
            .map_err(|_| fmt::Error)?;
    for (device, name) in devices.iter_mut().zip(field(names.trim()).skip(2)) {
        *device = name;
    }
    let mut counts = [0; 4];
    let mut out = Output(1);
    writeln!(out, "기기\t행\t범위\t기능\t분류\t원본 판정")?;
    for (col, device) in devices.iter().enumerate() {
        for (index, bytes) in source.iter().enumerate() {
            let line = core::str::from_utf8(
                &bytes[..decode(bytes).ok_or(fmt::Error)?],
            )
            .map_err(|_| fmt::Error)?;
            let mut columns = field(line.trim());
            let scope = columns.next().ok_or(fmt::Error)?;
            let feature = columns.next().ok_or(fmt::Error)?;
            let status = columns.nth(col).ok_or(fmt::Error)?;
            let class = classify(status).ok_or_else(|| {
                let _ = writeln!(
                    Output(2),
                    "행 {} · {}: {}",
                    index + 1,
                    device,
                    status
                );
                fmt::Error
            })?;
            counts[class] += 1;
            if class == 1 || class == 2 {
                let label = if class == 1 {
                    "미검증"
                } else {
                    "부분 확인"
                };
                writeln!(
                    out,
                    "{device}\t{}\t{scope}\t{feature}\t{label}\t{status}",
                    index + 1
                )?;
            }
        }
    }
    writeln!(
        Output(2),
        "행 {ROWS}, 통과 {}, 미검증 표식 {}, 부분 확인 {}, 실패·미판정 {}",
        counts[0],
        counts[1],
        counts[2],
        counts[3]
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> c_int {
    let source = unsafe { &mut *(&raw mut SOURCE) };
    match queue(source) {
        Ok(()) => 0,
        Err(_) => {
            let _ = writeln!(Output(2), "기능표 입력 또는 출력 오류");
            2
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    unsafe { _exit(2) }
}
