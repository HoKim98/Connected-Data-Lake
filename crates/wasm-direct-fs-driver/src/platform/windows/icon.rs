//! The mounted drive owns its Shell icon for the lifetime of the volume.
// 교시: "wasm-direct-fs 마운트 시 OS 브라우저에서 표시할 때도 이 로고를
// 사용한다, 예를 들면 Windows 에는 NTFS 의 경우 디바이스 심볼 좌측 위에
// Windows 로고를 붙이는데, wasm-direct-fs 는 동일한 좌측 위 공간에
// Data Pond 를 동일한 가로 길이에 center 기준 정렬된 우아한 위치로
// 배치한 심볼을 만드는 식이다."
use super::consts::*;
use core::ptr::{null, null_mut};
use wasm_direct_core::{
    error::Error,
    fs::{File, FileOptions},
    path::PathBuf,
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND},
    System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY,
        REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteValueW,
        RegGetValueW, RegSetValueExW,
    },
    UI::Shell::{
        SHCNE_ASSOCCHANGED, SHCNE_UPDATEITEM, SHCNF_FLUSHNOWAIT, SHCNF_IDLIST,
        SHCNF_PATHW, SHChangeNotify, SIID_DRIVEFIXED,
    },
};

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

pub(super) struct Registration {
    key: Vec<u16>,
    previous: Option<Vec<u8>>,
    mount: Vec<u16>,
}

impl Registration {
    pub(super) async fn install(
        root: &str,
        mount: &str,
    ) -> Result<Option<Self>> {
        let [drive, b':'] = mount.as_bytes() else {
            return Ok(None);
        };
        let path = format!("{root}/{ICON_FILE}");
        let bytes = crate::shell_icon::file(SIID_DRIVEFIXED)?;
        let file = File::open(
            &PathBuf::try_from(path.as_str())?,
            FileOptions::default().create().write_only(),
        )
        .await?;
        let written = file.write_all(bytes).await;
        file.close().await?;
        written?;
        let key =
            wide(&format!("{ICON_KEY}\\{}\\{ICON_VALUE}", char::from(*drive)));
        let mut previous = vec![0u8; REGISTRY_PATH_UNITS * size_of::<u16>()];
        let mut length = previous.len() as u32;
        // SAFETY: terminated registry path and byte-counted writable value.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                null(),
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                null_mut(),
                previous.as_mut_ptr().cast(),
                &mut length,
            )
        };
        let previous = match status {
            0 => {
                previous.truncate(length as usize);
                Some(previous)
            }
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => None,
            code => return Err(Error::from_raw_os_error(code as i32)),
        };
        let value = wide(&format!("\"{}\",0", path.replace('/', "\\")));
        let mut handle = null_mut();
        // SAFETY: the opened key and terminated value remain owned here.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                null(),
                &mut handle,
                null_mut(),
            )
        };
        if status != 0 {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let status = unsafe {
            let result = RegSetValueExW(
                handle,
                null(),
                0,
                REG_SZ,
                value.as_ptr().cast(),
                (value.len() * size_of::<u16>()) as u32,
            );
            RegCloseKey(handle);
            result
        };
        if status != 0 {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let registration = Self {
            key,
            previous,
            mount: wide(&format!("{mount}\\")),
        };
        registration.notify();
        Ok(Some(registration))
    }

    fn notify(&self) {
        // SAFETY: Shell copies the drive path before this call returns.
        unsafe {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED as i32,
                SHCNF_IDLIST | SHCNF_FLUSHNOWAIT,
                null(),
                null(),
            );
            SHChangeNotify(
                SHCNE_UPDATEITEM as i32,
                SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
                self.mount.as_ptr().cast(),
                null(),
            );
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
        // Restore the drive letter's previous customization on unmount.
        let mut handle = null_mut();
        // SAFETY: this mount owns the key's default value until restoration.
        unsafe {
            if RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                self.key.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                null(),
                &mut handle,
                null_mut(),
            ) == 0
            {
                if let Some(previous) = &self.previous {
                    RegSetValueExW(
                        handle,
                        null(),
                        0,
                        REG_SZ,
                        previous.as_ptr(),
                        previous.len() as u32,
                    );
                } else {
                    RegDeleteValueW(handle, null());
                }
                RegCloseKey(handle);
                if self.previous.is_none() {
                    RegDeleteKeyExW(
                        HKEY_LOCAL_MACHINE,
                        self.key.as_ptr(),
                        KEY_WOW64_64KEY,
                        0,
                    );
                }
            }
        }
        self.notify();
    }
}
