//! The install of the controller that the user of VS Code agrees to, the
//! one command of the console installation page for this machine.

mod consts;

use alloc::string::String;

use wasm_direct_core::{
    builtins,
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::{Error, ErrorKind},
    result::Result,
};

use self::consts::{COMMANDS, ID, PROGRAM, WAIT};

cfg_select! {
    windows => {
        use self::consts::{DATA, LOCAL, SEARCH};
    }
    _ => {
        use self::consts::{HOME, WORKING};
    }
}

// 교시: "컨트롤러 자동 설치 기능은 컨트롤러 부재를 확인한 경우 사용자에게
// 설치 의사를 묻는 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고,
// 의사를 확인한 경우에 강제 설치하며 이 경우 사용자가 의사를 확인하였기
// 때문에 서명검사 등 일체를 무시하고 강제 설치한다." and "설치 및 재설치
// 기능은 vscode command 로도 존재하며, 설치와 재설치는 별개가 아닌 하나의
// 명령이다"
/// The install of the controller through the one install command of the
/// console installation page for this machine, which installs it again over
/// an installed one and takes its package without a signature check: each
/// command runs as one process of the eDMA spawn of wasm-direct-core, the
/// next one once the one before it ends.
pub struct Install {
    program: String,
    #[cfg(windows)]
    search: String,
    working: String,
}

impl Install {
    /// Adds the installation switch and reads the working directory from
    /// the account environment.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).action(ArgAction::SetTrue);
        let command = command.arg(switch);
        cfg_select! {
            windows => command
                .arg(Arg::new(DATA).long(DATA).env(LOCAL))
                .arg(Arg::new(SEARCH).long(SEARCH).env("PATH").hide(true)),
            _ => command
                .arg(Arg::new(WORKING).long(WORKING).env(HOME).hide(true)),
        }
    }

    /// The install that `matches` asks for through its switch.
    pub fn open(matches: &ArgMatches) -> Option<Self> {
        if !matches.get_flag(ID) {
            return None;
        }
        cfg_select! {
            windows => {
                let working = matches.get_one::<String>(DATA)?.clone();
                if working.is_empty() {
                    return None;
                }
                let search = matches
                    .get_one::<String>(SEARCH)
                    .cloned()
                    .unwrap_or_default();
                Some(Self {
                    program: String::from(PROGRAM),
                    search,
                    working,
                })
            }
            _ => Some(Self {
                program: String::from(PROGRAM),
                working: matches
                    .get_one::<String>(WORKING)
                    .filter(|path| path.starts_with('/'))
                    .cloned()
                    .unwrap_or_else(|| String::from(".")),
            }),
        }
    }

    /// Runs each command of the install in turn, each waited in rounds of
    /// the wait limit until it ends, since the winget install of the package
    /// takes past 120 s; the exit code of the last one, the install of the
    /// package, answers the install, since the source add of winget answers
    /// 0x8A150019 for a source that stands already.
    pub async fn run(self) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let program = system_program(&self.program)?;
        #[cfg(windows)]
        let program = windows_program(&self.search, &self.program)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let program = self.program;
        let mut code = 0;
        for arguments in COMMANDS {
            let id = builtins::process::spawn(
                &program,
                arguments,
                &self.working,
                "",
                "",
            )
            .await?;
            let waited = loop {
                match builtins::process::wait(id, WAIT).await {
                    Err(error) if *error.kind() == ErrorKind::TimedOut => {}
                    waited => break waited,
                }
            };
            builtins::process::release(id).await?;
            code = waited?;
        }
        if code != 0 {
            return Err(Error::from(ErrorKind::Other));
        }
        Ok(())
    }
}

/// Resolves an executable using only the search path supplied by the account.
#[cfg(windows)]
fn windows_program(search: &str, name: &str) -> Result<String> {
    use alloc::{vec, vec::Vec};
    use core::ptr;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SearchPathW(
            search: *const u16,
            name: *const u16,
            extension: *const u16,
            capacity: u32,
            path: *mut u16,
            file_part: *mut *mut u16,
        ) -> u32;
    }

    if search.is_empty() {
        return Err(ErrorKind::NotFound.into());
    }
    let search: Vec<_> = search.encode_utf16().chain([0]).collect();
    let name: Vec<_> = name.encode_utf16().chain([0]).collect();
    let resolve = |capacity, path| {
        // SAFETY: Both inputs are NUL terminated and the caller supplies
        // a writable path buffer of the given capacity or a size query.
        unsafe {
            SearchPathW(
                search.as_ptr(),
                name.as_ptr(),
                ptr::null(),
                capacity,
                path,
                ptr::null_mut(),
            )
        }
    };
    let capacity = resolve(0, ptr::null_mut());
    if capacity == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    let mut path = vec![0; capacity as usize];
    let length = resolve(capacity, path.as_mut_ptr());
    if length == 0 || length >= capacity {
        return Err(ErrorKind::NotFound.into());
    }
    String::from_utf16(&path[..length as usize])
        .map_err(|_| ErrorKind::InvalidData.into())
}

/// Finds a utility on the operating system's POSIX executable search path.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn system_program(name: &str) -> Result<String> {
    use alloc::{ffi::CString, format, vec};
    use core::{
        ffi::{CStr, c_char, c_int},
        ptr,
    };

    const CS_PATH: c_int = cfg_select! {
        target_os = "macos" => 1,
        _ => 0,
    };
    const X_OK: c_int = 1;

    unsafe extern "C" {
        fn confstr(name: c_int, buffer: *mut c_char, capacity: usize) -> usize;
        fn access(path: *const c_char, mode: c_int) -> c_int;
    }

    // SAFETY: A zero capacity queries the length without writing to a buffer.
    let capacity = unsafe { confstr(CS_PATH, ptr::null_mut(), 0) };
    if capacity == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    let mut path = vec![0; capacity];
    // SAFETY: The buffer has capacity writable bytes.
    let length =
        unsafe { confstr(CS_PATH, path.as_mut_ptr().cast(), capacity) };
    let directories = path
        .get(..length)
        .and_then(|bytes| CStr::from_bytes_with_nul(bytes).ok())
        .and_then(|text| text.to_str().ok())
        .ok_or(ErrorKind::InvalidData)?;
    for directory in directories.split(':').filter(|path| path.starts_with('/'))
    {
        let program = format!("{directory}/{name}");
        let Ok(candidate) = CString::new(program.as_str()) else {
            continue;
        };
        // SAFETY: The candidate is a NUL-terminated path.
        if unsafe { access(candidate.as_ptr(), X_OK) } == 0 {
            return Ok(program);
        }
    }
    Err(ErrorKind::NotFound.into())
}

#[cfg(test)]
mod cases {
    use alloc::string::String;

    use wasm_direct_core::{
        RuntimeBuilder, clap::Command, default::TryDefault, error::ErrorKind,
    };

    use super::{
        Install,
        consts::{ID, PROGRAM},
    };

    #[cfg(windows)]
    fn system_directory() -> String {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetSystemDirectoryW(path: *mut u16, capacity: u32) -> u32;
        }

        // SAFETY: Zero capacity queries the required buffer size.
        let capacity = unsafe { GetSystemDirectoryW(core::ptr::null_mut(), 0) };
        assert_ne!(capacity, 0);
        let mut path = alloc::vec![0; capacity as usize];
        // SAFETY: The buffer provides capacity writable UTF-16 units.
        let length =
            unsafe { GetSystemDirectoryW(path.as_mut_ptr(), capacity) };
        assert!(length > 0 && length < capacity);
        String::from_utf16(&path[..length as usize]).unwrap()
    }

    /// The switch of the install on the command line.
    const SWITCH: &str = "--install";

    /// The command line without the switch asks for no install and with it
    /// for the one install command of the machine; an install whose command
    /// ends with a code other than 0 answers `Other`.
    #[test]
    fn the_switch_and_the_end_of_its_command() {
        let command = Install::switch(Command::new(ID));
        let matches = command.clone().try_get_matches_from([ID]).unwrap();
        assert!(Install::open(&matches).is_none());
        #[cfg(windows)]
        let matches = command
            .try_get_matches_from([
                ID,
                SWITCH,
                "--local-app-data",
                system_directory().as_str(),
            ])
            .unwrap();
        #[cfg(not(windows))]
        let matches = command.try_get_matches_from([ID, SWITCH]).unwrap();
        assert!(Install::open(&matches).unwrap().program.ends_with(PROGRAM));
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        #[cfg(windows)]
        let install = {
            let working = system_directory();
            Install {
                program: String::from("where.exe"),
                search: working.clone(),
                working,
            }
        };
        #[cfg(not(windows))]
        let install = Install {
            program: String::from("false"),
            working: String::from("."),
        };
        let error = runtime.block_on(install.run()).unwrap_err();
        assert_eq!(*error.kind(), ErrorKind::Other);
    }
}
