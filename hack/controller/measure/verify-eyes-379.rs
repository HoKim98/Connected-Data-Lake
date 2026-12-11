#![no_std]
#![no_main]

use core::{panic::PanicInfo, ptr};

const WIDTH: i32 = 1920;
const HEIGHT: i32 = 1080;
const PIXELS: u32 = WIDTH as u32 * HEIGHT as u32 * 4;
type Handle = isize;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetCommandLineW() -> *const u16;
    fn WTSGetActiveConsoleSessionId() -> u32;
    fn GetCurrentProcessId() -> u32;
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        attrs: Handle,
        how: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn WriteFile(
        file: Handle,
        data: *const u8,
        size: u32,
        written: *mut u32,
        overlapped: Handle,
    ) -> i32;
    fn ReadFile(
        file: Handle,
        data: *mut u8,
        size: u32,
        read: *mut u32,
        overlapped: Handle,
    ) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn Sleep(ms: u32);
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SetProcessDPIAware() -> i32;
    fn GetSystemMetrics(metric: i32) -> i32;
    fn GetForegroundWindow() -> Handle;
    fn GetWindowTextW(window: Handle, out: *mut u16, length: i32) -> i32;
    fn EnumWindows(
        callback: extern "system" fn(Handle, isize) -> i32,
        data: isize,
    ) -> i32;
    fn IsWindowVisible(window: Handle) -> i32;
    fn GetWindowRect(window: Handle, bounds: *mut [i32; 4]) -> i32;
    fn SetWindowPos(
        window: Handle,
        after: Handle,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        flags: u32,
    ) -> i32;
    fn SetForegroundWindow(window: Handle) -> i32;
    fn GetDC(window: Handle) -> Handle;
    fn ReleaseDC(window: Handle, dc: Handle) -> i32;
    fn SetCursorPos(x: i32, y: i32) -> i32;
    fn mouse_event(flags: u32, x: u32, y: u32, data: u32, extra: usize);
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateCompatibleDC(dc: Handle) -> Handle;
    fn CreateDIBSection(
        dc: Handle,
        info: *const u8,
        usage: u32,
        bits: *mut *mut u8,
        section: Handle,
        offset: u32,
    ) -> Handle;
    fn SelectObject(dc: Handle, object: Handle) -> Handle;
    fn BitBlt(
        dc: Handle,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        source: Handle,
        sx: i32,
        sy: i32,
        op: u32,
    ) -> i32;
    fn DeleteObject(object: Handle) -> i32;
    fn DeleteDC(dc: Handle) -> i32;
}

fn write(file: Handle, bytes: *const u8, size: u32) -> bool {
    let mut written = 0;
    unsafe {
        WriteFile(file, bytes, size, &mut written, 0) != 0 && written == size
    }
}

fn capture(path: &[u16], diagnostic: bool) -> bool {
    let mut bmp = [0u8; 54];
    bmp[..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&(PIXELS + 54).to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&WIDTH.to_le_bytes());
    bmp[22..26].copy_from_slice(&HEIGHT.to_le_bytes());
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp[28..30].copy_from_slice(&32u16.to_le_bytes());
    bmp[34..38].copy_from_slice(&PIXELS.to_le_bytes());

    unsafe {
        let screen = GetDC(0);
        let memory = CreateCompatibleDC(screen);
        let mut pixels = ptr::null_mut();
        let bitmap =
            CreateDIBSection(screen, bmp[14..].as_ptr(), 0, &mut pixels, 0, 0);
        let old = SelectObject(memory, bitmap);
        let copied = bitmap != 0
            && old != 0
            && !pixels.is_null()
            && BitBlt(memory, 0, 0, WIDTH, HEIGHT, screen, 0, 0, 0x00cc_0020)
                != 0;
        let mut saved = false;
        if copied && (diagnostic || console_is_foreground()) {
            let file =
                CreateFileW(path.as_ptr(), 0x4000_0000, 0, 0, 2, 0x80, 0);
            if file != -1 {
                saved = write(file, bmp.as_ptr(), bmp.len() as u32)
                    && write(file, pixels, PIXELS);
                CloseHandle(file);
            }
        }
        SelectObject(memory, old);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(0, screen);
        saved
    }
}

fn console_is_foreground() -> bool {
    is_console(unsafe { GetForegroundWindow() })
}

fn is_console(window: Handle) -> bool {
    let mut title = [0u16; 160];
    unsafe { GetWindowTextW(window, title.as_mut_ptr(), title.len() as i32) };
    let title = title.split(|c| *c == 0).next().unwrap_or_default();
    let expected = "Connected Data Lake: Console";
    title.len() >= expected.len()
        && title[..expected.len()]
            .iter()
            .copied()
            .eq(expected.encode_utf16())
}

extern "system" fn find_console(window: Handle, data: isize) -> i32 {
    let mut bounds = [0; 4];
    unsafe {
        if IsWindowVisible(window) != 0
            && GetWindowRect(window, &mut bounds) != 0
            && bounds[0] <= 0
            && bounds[1] <= 0
            && bounds[2] >= WIDTH
            && bounds[3] >= HEIGHT - 48
            && is_console(window)
        {
            let candidates = &mut *(data as *mut (Handle, usize));
            candidates.0 = window;
            candidates.1 += 1;
        }
    }
    1
}

fn focus_console() -> bool {
    if console_is_foreground() {
        return true;
    }
    let mut candidates = (0isize, 0usize);
    unsafe {
        EnumWindows(
            find_console,
            &mut candidates as *mut (Handle, usize) as isize,
        );
        let (window, count) = candidates;
        if count != 1 || SetWindowPos(window, -1, 0, 0, 0, 0, 3) == 0 {
            return false;
        }
        SetForegroundWindow(window);
        if !console_is_foreground() {
            SetCursorPos(1840, 92);
            mouse_event(2, 0, 0, 0, 0);
            Sleep(80);
            mouse_event(4, 0, 0, 0, 0);
        }
        SetWindowPos(window, -2, 0, 0, 0, 0, 3);
        Sleep(250);
        console_is_foreground()
    }
}

fn number(word: &[u16], limit: i32) -> Option<i32> {
    let mut value = 0i32;
    if word.is_empty() || word.len() > 4 {
        return None;
    }
    for &unit in word {
        if !(48..=57).contains(&unit) {
            return None;
        }
        value = value * 10 + i32::from(unit - 48);
    }
    (value < limit).then_some(value)
}

fn run() -> Option<()> {
    let mut session = 0;
    unsafe {
        SetProcessDPIAware();
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut session) == 0
            || session != WTSGetActiveConsoleSessionId()
            || GetSystemMetrics(0) != WIDTH
            || GetSystemMetrics(1) != HEIGHT
        {
            return None;
        }
    }
    // The scheduled task supplies the unquoted directory path for ASCII steps
    // and images.
    let line = unsafe {
        let start = GetCommandLineW();
        let mut length = 0;
        while *start.add(length) != 0 {
            length += 1;
        }
        core::slice::from_raw_parts(start, length)
    };
    let directory =
        line.split(|c| *c == 32).filter(|w| !w.is_empty()).nth(1)?;
    let mut path = [0u16; 260];
    let mut input = [0u8; 512];
    if directory.len() + 11 > path.len() {
        return None;
    }
    path[..directory.len()].copy_from_slice(directory);
    for (target, unit) in path[directory.len()..]
        .iter_mut()
        .zip("\\steps.txt\0".encode_utf16())
    {
        *target = unit;
    }
    let mut size = 0;
    unsafe {
        let file = CreateFileW(path.as_ptr(), 0x8000_0000, 1, 0, 3, 0x80, 0);
        if file == -1 {
            return None;
        }
        let read = ReadFile(
            file,
            input.as_mut_ptr(),
            input.len() as u32,
            &mut size,
            0,
        );
        CloseHandle(file);
        if read == 0 || size == input.len() as u32 {
            return None;
        }
    }
    let mut steps = [0u16; 512];
    for (target, &unit) in steps.iter_mut().zip(&input[..size as usize]) {
        *target = u16::from(unit);
    }
    let mut count = 0;
    for word in steps[..size as usize]
        .split(|c| *c <= 32)
        .filter(|w| !w.is_empty())
    {
        let mut parts = word.split(|c| *c == 58);
        let label = parts.next()?;
        let permission_prompt =
            label.iter().copied().eq("allow-local".encode_utf16());
        let home = label.iter().copied().eq("home".encode_utf16());
        let diagnostic = permission_prompt
            || home
            || label.iter().copied().eq("initial".encode_utf16());
        if label.is_empty()
            || directory.len() + label.len() + 6 > path.len()
            || (!diagnostic && !focus_console())
        {
            return None;
        }
        if let Some(x) = parts.next() {
            let x = number(x, WIDTH)?;
            let y = number(parts.next()?, HEIGHT)?;
            if parts.next().is_some() {
                return None;
            }
            if (permission_prompt && (x, y) != (234, 142))
                || (home && (x, y) != (110, 42))
            {
                return None;
            }
            unsafe {
                if SetCursorPos(x, y) == 0 {
                    return None;
                }
                mouse_event(2, 0, 0, 0, 0);
                Sleep(60);
                mouse_event(4, 0, 0, 0, 0);
                Sleep(2200);
            }
        }
        let end = directory.len() + 1 + label.len();
        path[..directory.len()].copy_from_slice(directory);
        path[directory.len()] = 92;
        path[directory.len() + 1..end].copy_from_slice(label);
        for (target, unit) in
            path[end..].iter_mut().zip(".bmp\0".encode_utf16())
        {
            *target = unit;
        }
        if !capture(&path, diagnostic) {
            return None;
        }
        count += 1;
    }
    (count > 0).then_some(())
}

#[unsafe(no_mangle)]
extern "system" fn WinMainCRTStartup() -> ! {
    unsafe { ExitProcess(if run().is_some() { 0 } else { 1 }) }
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    unsafe { ExitProcess(2) }
}
