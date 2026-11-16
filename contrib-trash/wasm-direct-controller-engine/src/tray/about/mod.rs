//! The Windows dialog manager owns the About layout, font and controls.
//!
//! 교시: "어떤 또라이 새끼가 About 창 좆도 형편없이 만들었지?"
//! 교시: "About 창 등 트레이 일체를 영어로 작성한다."

mod consts;

use alloc::{vec, vec::Vec};
use core::ptr;
use windows_sys::Win32::{
    Foundation::{
        ERROR_INSUFFICIENT_BUFFER, GetLastError, HWND, LPARAM, LRESULT, WPARAM,
    },
    Storage::Packaging::Appx::GetCurrentPackageFamilyName,
    System::{
        Com::{
            COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree,
            CoUninitialize,
        },
        Threading::GetCurrentThreadId,
    },
    UI::{
        Shell::{
            SHFILEINFOW, SHGFI_ICON, SHGFI_PIDL, SHGFI_SMALLICON,
            SHGetFileInfoW, SHParseDisplayName,
        },
        WindowsAndMessaging::{
            CallNextHookEx, DestroyIcon, GW_OWNER, GetPropW, GetWindow,
            HCBT_ACTIVATE, HHOOK, HICON, ICON_BIG, ICON_SMALL,
            MB_ICONINFORMATION, MB_OK, MessageBoxExW, RemovePropW,
            SendMessageW, SetPropW, SetWindowsHookExW, UnhookWindowsHookEx,
            WH_CBT, WM_SETICON,
        },
    },
};

// 교시: "컨트롤러 단축 아이콘도, 컨트롤러 아이콘도, 앱 아이콘도,
// 기타 모든 종류의 아이콘은 투명이어야 한다."
// The installed application's unplated shell icons also identify its dialog.
// This owner releases the shell allocations after the modal window closes.
struct Icons {
    large: HICON,
    small: HICON,
    com: bool,
}

impl Icons {
    fn open() -> Result<Self, u32> {
        let initialized = unsafe {
            CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32)
        };
        let mut icons = Self {
            large: ptr::null_mut(),
            small: ptr::null_mut(),
            com: initialized >= 0,
        };
        let mut length = 0;
        let code = unsafe {
            GetCurrentPackageFamilyName(&mut length, ptr::null_mut())
        };
        if code != ERROR_INSUFFICIENT_BUFFER {
            return Err(code);
        }
        let mut family = vec![0u16; length as usize];
        let code = unsafe {
            GetCurrentPackageFamilyName(&mut length, family.as_mut_ptr())
        };
        if code != 0 {
            return Err(code);
        }
        let path: Vec<u16> = consts::APPLICATIONS
            .encode_utf16()
            .chain(family.into_iter().take(length as usize - 1))
            .chain(consts::APPLICATION.encode_utf16())
            .chain(Some(0))
            .collect();
        let mut item = ptr::null_mut();
        let code = unsafe {
            SHParseDisplayName(
                path.as_ptr(),
                ptr::null_mut(),
                &mut item,
                0,
                ptr::null_mut(),
            )
        };
        if code < 0 {
            return Err(code as u32);
        }
        let mut failure = 0;
        for (slot, flags) in
            [(&mut icons.large, 0), (&mut icons.small, SHGFI_SMALLICON)]
        {
            let mut information = SHFILEINFOW::default();
            if unsafe {
                SHGetFileInfoW(
                    item.cast(),
                    0,
                    &mut information,
                    size_of::<SHFILEINFOW>() as u32,
                    SHGFI_PIDL | SHGFI_ICON | flags,
                )
            } == 0
            {
                failure = unsafe { GetLastError() };
                break;
            }
            *slot = information.hIcon;
        }
        unsafe { CoTaskMemFree(item.cast()) };
        if failure != 0 {
            return Err(failure);
        }
        Ok(icons)
    }
}

impl Drop for Icons {
    fn drop(&mut self) {
        unsafe {
            DestroyIcon(self.small);
            DestroyIcon(self.large);
            if self.com {
                CoUninitialize();
            }
        }
    }
}

// 교시: "About 창 등 트레이 일체를 영어로 작성한다."
// The native dialog keeps its standard layout. Its owning tray thread sets
// both shell sizes before activation, including the Alt-Tab representation.
unsafe extern "system" fn activate(
    code: i32,
    word: WPARAM,
    parameter: LPARAM,
) -> LRESULT {
    if code == HCBT_ACTIVATE as i32 {
        let window = word as HWND;
        let owner = unsafe { GetWindow(window, GW_OWNER) };
        let icons = unsafe { GetPropW(owner, consts::ICONS) };
        if !icons.is_null() {
            let icons = unsafe { &*icons.cast::<Icons>() };
            unsafe {
                SendMessageW(
                    window,
                    WM_SETICON,
                    ICON_BIG as usize,
                    icons.large as isize,
                );
                SendMessageW(
                    window,
                    WM_SETICON,
                    ICON_SMALL as usize,
                    icons.small as isize,
                );
            }
        }
    }
    unsafe { CallNextHookEx(ptr::null_mut(), code, word, parameter) }
}

struct Dialog {
    owner: HWND,
    hook: HHOOK,
}

impl Drop for Dialog {
    fn drop(&mut self) {
        unsafe {
            UnhookWindowsHookEx(self.hook);
            RemovePropW(self.owner, consts::ICONS);
        }
    }
}

pub(super) fn open(owner: HWND) -> Result<(), u32> {
    let icons = Icons::open()?;
    if unsafe {
        SetPropW(
            owner,
            consts::ICONS,
            ptr::from_ref(&icons).cast_mut().cast(),
        )
    } == 0
    {
        return Err(unsafe { GetLastError() });
    }
    let dialog = Dialog {
        owner,
        hook: unsafe {
            SetWindowsHookExW(
                WH_CBT,
                Some(activate),
                ptr::null_mut(),
                GetCurrentThreadId(),
            )
        },
    };
    if dialog.hook.is_null() {
        return Err(unsafe { GetLastError() });
    }
    let title: Vec<u16> = consts::TITLE.encode_utf16().chain(Some(0)).collect();
    let content: Vec<u16> =
        consts::CONTENT.encode_utf16().chain(Some(0)).collect();
    unsafe {
        if MessageBoxExW(
            owner,
            content.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
            consts::LANGUAGE,
        ) == 0
        {
            return Err(GetLastError());
        }
    }
    Ok(())
}
