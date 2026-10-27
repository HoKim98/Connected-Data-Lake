//! The Windows dialog manager owns the About layout, font and controls.
//!
//! 교시: "어떤 또라이 새끼가 About 창 좆도 형편없이 만들었지?"
//! 교시: "About 창 등 트레이 일체를 영어로 작성한다."

mod consts;

use alloc::vec::Vec;
use windows_sys::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxExW},
};

pub(super) fn open(owner: HWND) {
    let title: Vec<u16> = consts::TITLE.encode_utf16().chain(Some(0)).collect();
    let content: Vec<u16> =
        consts::CONTENT.encode_utf16().chain(Some(0)).collect();
    unsafe {
        MessageBoxExW(
            owner,
            content.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
            consts::LANGUAGE,
        );
    }
}
