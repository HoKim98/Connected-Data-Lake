//! The mount owns its Explorer verb and submits ejection through WinFsp.
// 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
// 언마운트가능한 상태로 하라. 즉, 이동식 장치와 같은 상태여야 한다."
use super::consts::*;
use core::ptr::{null, null_mut};
use wasm_direct_core::{error::Error, result::Result};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::{
        IO::DeviceIoControl,
        LibraryLoader::GetModuleFileNameW,
        Registry::{
            HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY,
            REG_OPTION_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW,
            RegDeleteKeyExW, RegSetValueExW,
        },
    },
    UI::Shell::{
        SHCNE_ASSOCCHANGED, SHCNF_FLUSHNOWAIT, SHCNF_IDLIST, SHChangeNotify,
    },
};

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

pub fn unmount(target: &str) -> Result<()> {
    let target = wide(&format!("{}\\", target.trim_end_matches(['\\', '/'])));
    // SAFETY: the terminated path and byte buffers live through both calls.
    unsafe {
        let handle = CreateFileW(
            target.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(Error::last_os_error());
        }
        let input = [0u8; EJECT_BYTES];
        let mut output = [0u8; EJECT_BYTES];
        let mut returned = 0;
        let status = DeviceIoControl(
            handle,
            EJECT_CONTROL,
            input.as_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut returned,
            null_mut(),
        );
        let error = Error::last_os_error();
        CloseHandle(handle);
        if status == 0 {
            return Err(error);
        }
    }
    Ok(())
}

fn write(key: &[u16], name: &str, value: &str) -> Result<()> {
    let mut handle = null_mut();
    let name = wide(name);
    let value = wide(value);
    // SAFETY: all buffers are terminated and this scope owns the key handle.
    unsafe {
        let status = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            0,
            null(),
            REG_OPTION_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            null(),
            &mut handle,
            null_mut(),
        );
        if status != 0 {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let status = RegSetValueExW(
            handle,
            name.as_ptr(),
            0,
            REG_SZ,
            value.as_ptr().cast(),
            (value.len() * size_of::<u16>()) as u32,
        );
        RegCloseKey(handle);
        if status != 0 {
            return Err(Error::from_raw_os_error(status as i32));
        }
    }
    Ok(())
}

pub(super) struct Registration {
    key: Vec<u16>,
    command: Vec<u16>,
}

impl Registration {
    pub(super) fn install(mount: &str) -> Result<Option<Self>> {
        let [drive, b':'] = mount.as_bytes() else {
            return Ok(None);
        };
        let name = format!("{EJECT_KEY}-{}", char::from(*drive));
        let registration = Self {
            key: wide(&name),
            command: wide(&format!("{name}\\command")),
        };
        let mut executable = vec![0u16; REGISTRY_PATH_UNITS];
        let count = unsafe {
            GetModuleFileNameW(
                null_mut(),
                executable.as_mut_ptr(),
                executable.len() as u32,
            )
        };
        if count == 0 {
            return Err(Error::last_os_error());
        }
        let executable =
            String::from_utf16_lossy(&executable[..count as usize]);
        write(&registration.key, "", EJECT_LABEL)?;
        write(
            &registration.key,
            "AppliesTo",
            &format!("System.ItemPathDisplay:=\"{mount}\\\""),
        )?;
        write(
            &registration.command,
            "",
            &format!("\"{executable}\" --unmount {mount}"),
        )?;
        registration.notify();
        Ok(Some(registration))
    }

    fn notify(&self) {
        unsafe {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED as i32,
                SHCNF_IDLIST | SHCNF_FLUSHNOWAIT,
                null(),
                null(),
            );
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        unsafe {
            for key in [&self.command, &self.key] {
                RegDeleteKeyExW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    KEY_WOW64_64KEY,
                    0,
                );
            }
        }
        self.notify();
    }
}
