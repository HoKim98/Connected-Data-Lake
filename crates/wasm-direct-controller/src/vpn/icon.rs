//! The VPN owner installs its own native device artwork.
// 교시: "VPN 장치 아이콘에도 드라이브와 같은 조치를 한다. 즉,
// 아이콘이 있는 모든 것에 이러한 조치를 수행하라."
use super::consts::*;
use crate::{Settings, platform::native_path};
use alloc::{format, vec::Vec};
use core::{
    ffi::c_void,
    ptr::{null, null_mut},
};
use wasm_direct_core::{
    builtins,
    error::Error,
    fs::{File, FileOptions},
    result::Result,
};
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::{
        HDEVINFO, INF_STYLE_WIN4, SP_DEVINFO_DATA, SPINST_PROPERTIES,
        SetupCloseInfFile, SetupDiCreateDeviceInfoList,
        SetupDiDestroyDeviceInfoList, SetupDiOpenDeviceInfoW,
        SetupInstallFromInfSectionW, SetupOpenInfFileW,
    },
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::DeleteFileW,
    UI::Shell::{
        SHCNE_ASSOCCHANGED, SHCNF_FLUSHNOWAIT, SHCNF_IDLIST, SHChangeNotify,
        SIID_NETWORKCONNECT,
    },
};

pub(super) struct Registration {
    path: Vec<u16>,
}

// 교시: "VPN 장치 아이콘에도 드라이브와 같은 조치를 한다."
// Only the owned adapter receives the INF's DeviceIcon property.
struct Installation {
    path: Vec<u16>,
    inf: *mut c_void,
    devices: HDEVINFO,
}

impl Registration {
    pub(super) async fn install(settings: &Settings, id: &str) -> Result<Self> {
        let directory = settings.state.join(ICON_DIRECTORY);
        builtins::fs::mkdir(&native_path(&directory)?, 0o755, true).await?;
        let path = directory.join(format!("{id}.{ICON_EXTENSION}"));
        let registration = Self {
            path: path
                .to_string_lossy()
                .encode_utf16()
                .chain(Some(0))
                .collect(),
        };
        let bytes =
            wasm_direct_fs_driver::shell_icon::file(SIID_NETWORKCONNECT)?;
        let file = File::open(
            &native_path(&path)?,
            FileOptions::default().create().write_only(),
        )
        .await?;
        let written = file.write_all(bytes).await;
        file.close().await?;
        written?;
        let inf_path = path.with_extension(ICON_INF_EXTENSION);
        let mut installation = Installation {
            path: inf_path
                .to_string_lossy()
                .encode_utf16()
                .chain(Some(0))
                .collect(),
            inf: INVALID_HANDLE_VALUE,
            devices: INVALID_HANDLE_VALUE as HDEVINFO,
        };
        let value =
            path.to_string_lossy().replace('/', "\\").replace('%', "%%");
        let contents = format!("{ICON_INF_HEADER}{value}{ICON_INF_END}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let file = File::open(
            &native_path(&inf_path)?,
            FileOptions::default().create().write_only(),
        )
        .await?;
        let written = file.write_all(contents).await;
        file.close().await?;
        written?;
        installation.apply(id)?;
        drop(installation);
        // SAFETY: Shell receives a notification with no borrowed pointers.
        unsafe {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED as i32,
                SHCNF_IDLIST | SHCNF_FLUSHNOWAIT,
                null(),
                null(),
            );
        }
        Ok(registration)
    }
}

impl Installation {
    fn apply(&mut self, id: &str) -> Result<()> {
        let device: Vec<u16> = format!(r"{DEVICE_PREFIX}\{{{id}}}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let section: Vec<u16> =
            ICON_INF_SECTION.encode_utf16().chain(Some(0)).collect();
        // SAFETY: terminated paths and a correctly sized device record stay
        // alive throughout setup. No class-wide or file-copy action runs.
        unsafe {
            self.inf = SetupOpenInfFileW(
                self.path.as_ptr(),
                null(),
                INF_STYLE_WIN4,
                null_mut(),
            );
            if self.inf == INVALID_HANDLE_VALUE {
                return Err(Error::last_os_error());
            }
            self.devices = SetupDiCreateDeviceInfoList(null(), null_mut());
            if self.devices == INVALID_HANDLE_VALUE as HDEVINFO {
                return Err(Error::last_os_error());
            }
            let mut data = SP_DEVINFO_DATA {
                cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            if SetupDiOpenDeviceInfoW(
                self.devices,
                device.as_ptr(),
                null_mut(),
                0,
                &mut data,
            ) == 0
            {
                return Err(Error::last_os_error());
            }
            // 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를
            // 띄우는 일이 없어야 한다."
            // Property-only setup needs no UI, file queue, or callback.
            if SetupInstallFromInfSectionW(
                null_mut(),
                self.inf,
                section.as_ptr(),
                SPINST_PROPERTIES,
                null_mut(),
                null(),
                0,
                None,
                null(),
                self.devices,
                &data,
            ) == 0
            {
                return Err(Error::last_os_error());
            }
        }
        Ok(())
    }
}

impl Drop for Installation {
    fn drop(&mut self) {
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        // The property installation has no retained setup file or handle.
        // SAFETY: release only handles and the file owned by this setup.
        unsafe {
            if self.devices != INVALID_HANDLE_VALUE as HDEVINFO {
                SetupDiDestroyDeviceInfoList(self.devices);
            }
            if self.inf != INVALID_HANDLE_VALUE {
                SetupCloseInfFile(self.inf);
            }
            DeleteFileW(self.path.as_ptr());
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        // SAFETY: the tunnel is removed before its owner drops this artwork.
        unsafe { DeleteFileW(self.path.as_ptr()) };
    }
}
