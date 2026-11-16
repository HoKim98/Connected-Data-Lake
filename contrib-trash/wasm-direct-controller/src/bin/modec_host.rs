#![no_std]
#![cfg_attr(windows, windows_subsystem = "windows")]
#![cfg_attr(all(windows, target_env = "msvc"), feature(link_arg_attribute))]
extern crate alloc;

// Keep the existing runtime linked on targets without a native adapter.
#[cfg(not(any(windows, target_os = "linux")))]
use wasm_direct_core as _;

#[cfg(all(windows, target_env = "msvc"))]
#[link(kind = "link-arg", name = "/MANIFEST:EMBED")]
#[link(
    kind = "link-arg",
    name = "/MANIFESTINPUT:crates/wasm-direct-controller/windows.manifest"
)]
unsafe extern "C" {}

#[cfg(windows)]
mod host {
    use alloc::{format, string::String, vec::Vec};
    use anyhow::Context;
    use serde_json::{Value, json};
    use wasm_direct_core::{RuntimeBuilder, builtins, default::TryDefault};
    use windows_sys::Win32::System::Threading::ExitProcess;

    // Desktop/modec/hack/wslc-host.cs::Visible: report this adapter's actual
    // visible windows. The HTTP adapter creates no descendant processes.
    fn visible_windows() -> anyhow::Result<Vec<u32>> {
        use windows_sys::Win32::{
            Foundation::{FreeLibrary, HWND, LPARAM},
            System::{
                LibraryLoader::{
                    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32,
                    LoadLibraryExW,
                },
                Threading::GetCurrentProcessId,
            },
        };
        type Process = unsafe extern "system" fn(HWND, *mut u32) -> u32;
        type Visible = unsafe extern "system" fn(HWND) -> i32;
        type Enumerate = unsafe extern "system" fn(
            Option<unsafe extern "system" fn(HWND, LPARAM) -> i32>,
            LPARAM,
        ) -> i32;
        struct Windows {
            process: u32,
            visible: Vec<u32>,
            process_id: Process,
            is_visible: Visible,
        }
        unsafe extern "system" fn visit(window: HWND, data: LPARAM) -> i32 {
            let windows = unsafe { &mut *(data as *mut Windows) };
            let mut process = 0;
            unsafe { (windows.process_id)(window, &mut process) };
            if process == windows.process
                && unsafe { (windows.is_visible)(window) } != 0
            {
                windows.visible.push(process);
            }
            1
        }
        // process/windows/sandbox.rs::spawn: own the system library for every
        // symbol use. File tools run with Win32k disabled and never load it.
        let name: Vec<u16> = "user32.dll".encode_utf16().chain([0]).collect();
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                core::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        anyhow::ensure!(
            !module.is_null(),
            "Window inspection library unavailable"
        );
        let result = (|| {
            let enumerate: Enumerate = unsafe {
                core::mem::transmute(
                    GetProcAddress(module, c"EnumWindows".as_ptr().cast())
                        .context("Window enumeration unavailable")?,
                )
            };
            let process_id: Process = unsafe {
                core::mem::transmute(
                    GetProcAddress(
                        module,
                        c"GetWindowThreadProcessId".as_ptr().cast(),
                    )
                    .context("Window process lookup unavailable")?,
                )
            };
            let is_visible: Visible = unsafe {
                core::mem::transmute(
                    GetProcAddress(module, c"IsWindowVisible".as_ptr().cast())
                        .context("Window visibility unavailable")?,
                )
            };
            let mut windows = Windows {
                process: unsafe { GetCurrentProcessId() },
                visible: Vec::new(),
                process_id,
                is_visible,
            };
            anyhow::ensure!(
                unsafe {
                    enumerate(
                        Some(visit),
                        &mut windows as *mut Windows as LPARAM,
                    )
                } != 0,
                "Window inspection unavailable"
            );
            Ok(windows.visible)
        })();
        unsafe { FreeLibrary(module) };
        result
    }

    // The configured GUI adapter's original JSON envelope, using the model
    // Request implementation already used by the direct eDMA transport.
    async fn http() -> anyhow::Result<i32> {
        let result: anyhow::Result<Value> = async {
            let mut bytes = Vec::new();
            loop {
                // Match safe_tools::Frames and preserve the final pipe read.
                match builtins::pipe::read(0, &mut bytes, 65_536, true).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error)
                        if *error.kind()
                            == wasm_direct_core::error::ErrorKind::BrokenPipe =>
                    {
                        break;
                    }
                    Err(error) => return Err(error.into()),
                }
                anyhow::ensure!(
                    bytes.len() <= 16 * 1024 * 1024,
                    "Protocol input exceeds the frame limit"
                );
            }
            let input: Value = serde_json::from_slice(&bytes)?;
            let url = input["url"].as_str().context("Adapter URL absent")?;
            let rest = url.strip_prefix("http://").context("Adapter scheme")?;
            let tail =
                &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..];
            let path = if tail.starts_with('/') {
                String::from(tail)
            } else {
                format!("/{tail}")
            };
            Ok(modec::model::Request {
                endpoint: url,
                method: input["method"]
                    .as_str()
                    .context("Adapter method absent")?,
                path: &path,
                body: input.get("body"),
                stream_json: input["stream_json"] == true,
            }
            .send(
                modec::model::Budget::after(
                    input["timeout_ms"]
                        .as_u64()
                        .context("Adapter deadline absent")?,
                )
                .await?,
            )
            .await?)
        }
        .await;
        let windows = visible_windows()?;
        let (code, value) = match result {
            Ok(body) => (
                i32::from(!windows.is_empty()),
                json!({"body":body,"visible_windows":windows}),
            ),
            Err(error) => (
                1,
                json!({"error":format!("{error:#}"),"visible_windows":windows}),
            ),
        };
        let bytes = serde_json::to_vec(&value)?;
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            let count =
                builtins::pipe::write(rest, 1, rest.len() as u64, false)
                    .await?;
            anyhow::ensure!(count > 0, "Adapter output closed");
            rest = &rest[count as usize..];
        }
        Ok(code)
    }

    fn arguments() -> anyhow::Result<Vec<String>> {
        // The CRT parses the same literal argv used by process::windows.
        // Shell32 initializes UI libraries before a sandboxed tool can start.
        unsafe extern "C" {
            fn _configure_wide_argv(mode: i32) -> i32;
            fn __p___argc() -> *const i32;
            fn __p___wargv() -> *const *const *const u16;
        }
        // corecrt_startup.h: _crt_argv_unexpanded_arguments is 1.
        anyhow::ensure!(
            unsafe { _configure_wide_argv(1) } == 0,
            "Unable to parse modec Host arguments"
        );
        let count = unsafe { *__p___argc() };
        let values = unsafe { *__p___wargv() };
        anyhow::ensure!(
            !values.is_null() && count > 0,
            "Unable to read modec Host arguments"
        );
        let values = unsafe {
            core::slice::from_raw_parts(values, usize::try_from(count)?)
        };
        let mut arguments = Vec::new();
        for value in values {
            let mut length = 0;
            while unsafe { *value.add(length) } != 0 {
                length += 1;
            }
            arguments.push(String::from_utf16(unsafe {
                core::slice::from_raw_parts(*value, length)
            })?);
        }
        Ok(arguments)
    }
    pub fn main() {
        let result =
            RuntimeBuilder::try_default().unwrap().try_block_on(async {
                let work = async {
                    let args = arguments()?;
                    if args.len() == 1 {
                        return http().await;
                    }
                    if args.len() >= 3 && args[1] == "modec" {
                        let files = match args.len() {
                            3 => None,
                            7 if args[3] == "--session-file"
                                && args[5] == "--binding-file" =>
                            {
                                Some((args[4].as_str(), args[6].as_str()))
                            }
                            _ => anyhow::bail!("Invalid modec Host arguments"),
                        };
                        modec::commands::run(&args[2], files).await?;
                        return Ok(0);
                    }
                    if args.get(2).is_some_and(|operation| {
                        matches!(
                            operation.as_str(),
                            "validate"
                                | "registry"
                                | "probe"
                                | "files"
                                | "file-read"
                                | "safe-tool"
                                | "safe-server"
                                | "mail"
                                | "discord"
                                | "route"
                                | "route-verify"
                                | "route-update"
                                | "retry"
                                | "events"
                        )
                    }) {
                        let (directory, scratch) = directories()?;
                        modec::commands::configured(
                            &args[1..],
                            &directory,
                            &scratch,
                            core::time::Duration::from_millis(25),
                        )
                        .await?;
                        return Ok(0);
                    }
                    anyhow::ensure!(
                        args.len() == 4,
                        "Invalid modec Host arguments"
                    );
                    match (args[1].as_str(), args[2].as_str()) {
                        ("modec-process", "--launch") => {
                            modec::process::windows::bridge(&args[3]).await
                        }
                        ("modec-sandbox-cleanup", "--root") => {
                            modec::process::windows::cleanup(&args[3]).await
                        }
                        _ => {
                            Err(anyhow::anyhow!("Invalid modec Host arguments"))
                        }
                    }
                };
                work.await.map_err(|error| {
                    wasm_direct_core::error::error!(Other, "{error:#}")
                })
            });
        let code = match result {
            Ok(code) => code.cast_unsigned(),
            Err(error) => {
                let text = format!("{error:#}\n");
                let _ = RuntimeBuilder::try_default().unwrap().try_block_on(async {
                    let mut bytes = text.as_bytes();
                    while !bytes.is_empty() {
                        let count = builtins::pipe::write(bytes, 2, bytes.len() as u64, false).await?;
                        if count == 0 { return Err(wasm_direct_core::error::ErrorKind::WriteZero.into()); }
                        bytes = &bytes[count as usize..];
                    }
                    Ok(())
                });
                1
            }
        };
        unsafe { ExitProcess(code) }
    }

    fn directories() -> anyhow::Result<(String, String)> {
        use windows_sys::Win32::{
            Storage::FileSystem::GetTempPathW,
            System::Environment::GetCurrentDirectoryW,
        };
        let mut current = [0; 32768];
        let mut temporary = [0; 32768];
        let current_length = unsafe {
            GetCurrentDirectoryW(current.len() as u32, current.as_mut_ptr())
        } as usize;
        let temporary_length = unsafe {
            GetTempPathW(temporary.len() as u32, temporary.as_mut_ptr())
        } as usize;
        anyhow::ensure!(
            current_length > 0
                && current_length < current.len()
                && temporary_length > 0
                && temporary_length < temporary.len(),
            "Native working and temporary directories required"
        );
        Ok((
            String::from_utf16(&current[..current_length])?,
            String::from_utf16(&temporary[..temporary_length])?,
        ))
    }
}

cfg_select! {
    windows => {
        fn main() {
            host::main();
        }
    }
    target_os = "linux" => {
        fn main() {
            use alloc::{
                format,
                string::{String, ToString},
                vec::Vec,
            };
            use wasm_direct_core::{
                RuntimeBuilder, builtins, default::TryDefault, fd::IntoRawFd,
                fs::FileOptions, path::PathBuf,
            };

            let result =
                RuntimeBuilder::try_default().unwrap().try_block_on(async {
                    let work = async {
                        // Config::load: /proc files have no declared length.
                        // Read until EOF and close the descriptor before any
                        // child is launched.
                        let fd = builtins::fs::open_file(
                            &PathBuf::try_from("/proc/self/cmdline")?,
                            FileOptions::default().read_only(),
                        )
                        .await?
                        .into_raw_fd();
                        let read: anyhow::Result<Vec<String>> = async {
                            let mut bytes = Vec::new();
                            loop {
                                let offset = i64::try_from(bytes.len())?;
                                if builtins::pipe::pread(
                                    fd, offset, &mut bytes, 65_536, false,
                                )
                                .await?
                                    == 0
                                {
                                    break;
                                }
                            }
                            anyhow::ensure!(
                                bytes.last() == Some(&0),
                                "Invalid native arguments"
                            );
                            bytes.pop();
                            bytes
                                .split(|byte| *byte == 0)
                                .map(|bytes| {
                                    Ok(String::from_utf8(bytes.to_vec())?)
                                })
                                .collect()
                        }
                        .await;
                        let closed = builtins::pipe::close(fd).await;
                        let arguments = read?;
                        closed?;
                        // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
                        if arguments.len() == 3
                            && arguments[1] == "modec-channel"
                        {
                            wasm_direct_controller::modec::worker(
                                &arguments[2],
                            )
                            .await?;
                        } else if arguments.len() == 3
                            && arguments[1] == "modec-channel-command"
                        {
                            wasm_direct_controller::modec::channel_command(
                                &arguments[2],
                            )
                            .await?;
                        } else if arguments.len() == 3
                            && arguments[1] == "modec"
                        {
                            modec::commands::run(&arguments[2], None).await?;
                        } else {
                            let directory = builtins::fs::read_link(
                                &PathBuf::try_from("/proc/self/cwd")?,
                            )
                            .await?;
                            // This is the same status interval used by
                            // Settings::tools. Scratch::create owns an
                            // unpredictable 0700 child of /tmp.
                            modec::commands::configured(
                                &arguments[1..],
                                &directory.to_string(),
                                "/tmp",
                                core::time::Duration::from_millis(25),
                            )
                            .await?;
                        }
                        Ok::<_, anyhow::Error>(())
                    }
                    .await;
                    work.map_err(|error| {
                        wasm_direct_core::error::error!(Other, "{error:#}")
                    })
                });
            if let Err(error) = result {
                let text = format!("{error:#}\n");
                let _ = RuntimeBuilder::try_default().unwrap().try_block_on(async {
                    let mut bytes = text.as_bytes();
                    while !bytes.is_empty() {
                        let count =
                            builtins::pipe::write(bytes, 2, bytes.len() as u64, false)
                                .await?;
                        if count == 0 {
                            return Err(
                                wasm_direct_core::error::ErrorKind::WriteZero.into()
                            );
                        }
                        bytes = &bytes[count as usize..];
                    }
                    Ok(())
                });
                unsafe { libc::exit(1) }
            }
        }
    }
    _ => {
        fn main() {
            panic!("The modec Windows Host requires a Windows target");
        }
    }
}
