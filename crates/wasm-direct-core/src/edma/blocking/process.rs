use crate::{
    dylib::abi::CURRENT_GUEST, edma::link::LinkOptions, error::bail,
    result::Result,
};

#[cfg(feature = "std")]
use self::host::spawn_host;

impl crate::builtins::process::Process for super::Blocking {
    const __RELEASE_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __SPAWN_RAW_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __STATUS_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __TERMINATE_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __WAIT_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;

    #[inline]
    async unsafe fn spawn_raw(
        &self,
        program_ptr: *const u8,
        program_len: u64,
        argv_ptr: *const u8,
        argv_len: u64,
        cwd_ptr: *const u8,
        cwd_len: u64,
        stdout_ptr: *const u8,
        stdout_len: u64,
        stderr_ptr: *const u8,
        stderr_len: u64,
    ) -> Result<u64> {
        unsafe {
            self::spawn_raw(
                program_ptr,
                program_len,
                argv_ptr,
                argv_len,
                cwd_ptr,
                cwd_len,
                stdout_ptr,
                stdout_len,
                stderr_ptr,
                stderr_len,
            )
        }
    }

    #[inline]
    async fn status(&self, id: u64) -> Result<i32> {
        self::status(id)
    }

    #[inline]
    async fn wait(&self, id: u64, timeout_ms: u32) -> Result<i32> {
        self::wait(id, timeout_ms)
    }

    #[inline]
    async fn terminate(&self, id: u64) -> Result<()> {
        self::terminate(id)
    }

    #[inline]
    async fn release(&self, id: u64) -> Result<()> {
        self::release(id)
    }
}

#[inline]
unsafe fn guest_bytes<'a>(
    ptr: *const u8,
    len: u64,
    max: u64,
) -> Result<&'a [u8]> {
    if len > max {
        bail!(InvalidInput, "process input exceeds its limit");
    }
    if len == 0 {
        return Ok(&[]);
    }
    unsafe { CURRENT_GUEST.map_slice_with_ptr(ptr, len) }
}

#[inline]
unsafe fn guest_string<'a>(ptr: *const u8, len: u64) -> Result<&'a str> {
    let bytes = unsafe { guest_bytes(ptr, len, 4096)? };
    if bytes.contains(&0) {
        bail!(InvalidInput, "process path contains a NUL byte");
    }
    core::str::from_utf8(bytes).map_err(Into::into)
}

#[inline]
pub(crate) unsafe fn spawn_raw(
    program_ptr: *const u8,
    program_len: u64,
    argv_ptr: *const u8,
    argv_len: u64,
    cwd_ptr: *const u8,
    cwd_len: u64,
    stdout_ptr: *const u8,
    stdout_len: u64,
    stderr_ptr: *const u8,
    stderr_len: u64,
) -> Result<u64> {
    let program = unsafe { guest_string(program_ptr, program_len)? };
    let argv = unsafe { guest_bytes(argv_ptr, argv_len, 65_536)? };
    let cwd = unsafe { guest_string(cwd_ptr, cwd_len)? };
    let stdout = unsafe { guest_string(stdout_ptr, stdout_len)? };
    let stderr = unsafe { guest_string(stderr_ptr, stderr_len)? };
    if program.is_empty() || cwd.is_empty() {
        bail!(InvalidInput, "process program or directory is empty");
    }
    if !argv.is_empty() && argv.last() != Some(&0) {
        bail!(InvalidInput, "process argument vector is malformed");
    }
    cfg_select! {
        feature = "std" => spawn_host(program, argv, cwd, stdout, stderr),
        _ => {
            let _ = (program, argv, cwd, stdout, stderr);
            bail!(Unsupported, "process eDMA needs host std support")
        }
    }
}

#[cfg(feature = "std")]
mod host {
    #[cfg(windows)]
    use std::os::windows::process::CommandExt;
    use std::{
        collections::BTreeMap,
        fs::File,
        process::{Child, Command, ExitStatus, Stdio},
        str,
        sync::{
            Mutex, OnceLock,
            atomic::{AtomicU64, Ordering},
        },
        thread,
        time::{Duration, Instant},
        vec::Vec,
    };

    #[cfg(windows)]
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    use crate::{
        error::{ErrorKind, bail},
        result::Result,
    };

    enum Entry {
        Running(Child),
        Completed(i32),
    }

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    static PROCESSES: OnceLock<Mutex<BTreeMap<u64, Entry>>> = OnceLock::new();

    fn processes() -> &'static Mutex<BTreeMap<u64, Entry>> {
        PROCESSES.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    fn exit_code(status: ExitStatus) -> i32 {
        status.code().unwrap_or(-2)
    }

    fn lock() -> Result<std::sync::MutexGuard<'static, BTreeMap<u64, Entry>>> {
        processes()
            .lock()
            .map_err(|_| ErrorKind::InvalidData.into())
    }

    pub(super) fn spawn_host(
        program: &str,
        argv: &[u8],
        cwd: &str,
        stdout: &str,
        stderr: &str,
    ) -> Result<u64> {
        let mut args = Vec::new();
        if !argv.is_empty() {
            for arg in argv[..argv.len() - 1].split(|byte| *byte == 0) {
                if args.len() >= 128 || arg.len() > 16_384 {
                    bail!(
                        InvalidInput,
                        "process argument vector exceeds its limit"
                    );
                }
                args.push(str::from_utf8(arg)?);
            }
        }
        let mut entries = lock()?;
        if entries.len() >= 128 {
            bail!(ResourceBusy, "process eDMA handle table is full");
        }
        let mut command = Command::new(program);
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        command.args(args).current_dir(cwd).stdin(Stdio::null());
        if stdout.is_empty() {
            command.stdout(Stdio::null());
        } else {
            command.stdout(Stdio::from(File::create(stdout)?));
        }
        if stderr.is_empty() {
            command.stderr(Stdio::null());
        } else {
            command.stderr(Stdio::from(File::create(stderr)?));
        }
        let child = command.spawn()?;
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        entries.insert(id, Entry::Running(child));
        Ok(id)
    }

    pub(super) fn status(id: u64) -> Result<i32> {
        let mut entries = lock()?;
        let entry = entries.get_mut(&id).ok_or(ErrorKind::NotFound)?;
        match entry {
            Entry::Running(child) => match child.try_wait()? {
                Some(exit) => {
                    let code = exit_code(exit);
                    *entry = Entry::Completed(code);
                    Ok(code)
                }
                None => Ok(-1),
            },
            Entry::Completed(code) => Ok(*code),
        }
    }

    pub(super) fn wait(id: u64, timeout_ms: u32) -> Result<i32> {
        if timeout_ms > 120_000 {
            bail!(InvalidInput, "process wait deadline exceeds its limit");
        }
        let deadline =
            Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        loop {
            let code = status(id)?;
            if code != -1 {
                return Ok(code);
            }
            if Instant::now() >= deadline {
                bail!(TimedOut, "process wait deadline reached");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub(super) fn terminate(id: u64) -> Result<()> {
        let mut entries = lock()?;
        let entry = entries.get_mut(&id).ok_or(ErrorKind::NotFound)?;
        if let Entry::Running(child) = entry {
            if let Err(error) = child.kill() {
                crate::tracing::warn!(
                    "failed to kill a child process: {error}"
                );
            }
            let exit = child.wait()?;
            *entry = Entry::Completed(exit_code(exit));
        }
        Ok(())
    }

    pub(super) fn release(id: u64) -> Result<()> {
        if status(id)? == -1 {
            bail!(ResourceBusy, "process is still running");
        }
        let mut entries = lock()?;
        entries.remove(&id).ok_or(ErrorKind::NotFound)?;
        Ok(())
    }
}

#[inline]
pub(crate) fn status(id: u64) -> Result<i32> {
    cfg_select! {
        feature = "std" => host::status(id),
        _ => {
            let _ = id;
            bail!(Unsupported, "process eDMA needs host std support")
        }
    }
}

#[inline]
pub(crate) fn wait(id: u64, timeout_ms: u32) -> Result<i32> {
    cfg_select! {
        feature = "std" => host::wait(id, timeout_ms),
        _ => {
            let _ = (id, timeout_ms);
            bail!(Unsupported, "process eDMA needs host std support")
        }
    }
}

#[inline]
pub(crate) fn terminate(id: u64) -> Result<()> {
    cfg_select! {
        feature = "std" => host::terminate(id),
        _ => {
            let _ = id;
            bail!(Unsupported, "process eDMA needs host std support")
        }
    }
}

#[inline]
pub(crate) fn release(id: u64) -> Result<()> {
    cfg_select! {
        feature = "std" => host::release(id),
        _ => {
            let _ = id;
            bail!(Unsupported, "process eDMA needs host std support")
        }
    }
}
