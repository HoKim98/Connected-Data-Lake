//! Native token and session ownership for the desktop worker. Borrowed
//! process handles stay borrowed; token and WTS buffers have one owner.
use super::super::consts::{
    WORKER_ACCOUNT_UNITS, WORKER_DOMAIN_UNITS, WORKER_TOKEN_BYTES,
};
use alloc::{format, string::String, vec, vec::Vec};
use core::{mem, ptr};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, HANDLE, LocalFree},
    Security::{
        Authorization::ConvertSidToStringSidW, GetTokenInformation,
        LookupAccountNameW, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::{
        RemoteDesktop::{
            ProcessIdToSessionId, WTS_INFO_CLASS, WTS_SESSION_INFOW, WTSActive,
            WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory,
            WTSQuerySessionInformationW, WTSUserName,
        },
        Threading::{
            GetCurrentProcess, GetCurrentProcessId, OpenProcess,
            OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub process: u32,
    pub session: u32,
    pub owner: String,
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn failure() -> wasm_direct_core::error::Error {
    wasm_direct_core::error::error!(
        PermissionDenied,
        "Windows desktop identity error {}",
        unsafe { GetLastError() }
    )
}

fn sid(value: *mut core::ffi::c_void) -> Result<String> {
    let mut text = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(value, &mut text) } == 0 {
        return Err(failure());
    }
    let result = unsafe {
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16(core::slice::from_raw_parts(text, length))
            .map_err(|_| ErrorKind::InvalidData.into())
    };
    unsafe { LocalFree(text.cast()) };
    result
}

fn token_owner(process: HANDLE) -> Result<String> {
    let mut token = ptr::null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(failure());
    }
    let token = Handle(token);
    let mut length = 0;
    unsafe {
        GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut length)
    };
    if length < mem::size_of::<TOKEN_USER>() as u32
        || length > WORKER_TOKEN_BYTES
    {
        return Err(failure());
    }
    // The first field is TOKEN_USER; machine words retain its alignment.
    let mut bytes =
        vec![0usize; (length as usize).div_ceil(mem::size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            bytes.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(failure());
    }
    sid(unsafe { (*bytes.as_ptr().cast::<TOKEN_USER>()).User.Sid })
}

pub(super) fn current() -> Result<Identity> {
    let process = unsafe { GetCurrentProcessId() };
    let mut session = 0;
    if unsafe { ProcessIdToSessionId(process, &mut session) } == 0 {
        return Err(failure());
    }
    Ok(Identity {
        process,
        session,
        owner: token_owner(unsafe { GetCurrentProcess() })?,
    })
}

pub(super) fn process(process: u32) -> Result<Identity> {
    let handle =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process) };
    if handle.is_null() {
        return Err(failure());
    }
    let handle = Handle(handle);
    let mut session = 0;
    if unsafe { ProcessIdToSessionId(process, &mut session) } == 0 {
        return Err(failure());
    }
    Ok(Identity {
        process,
        session,
        owner: token_owner(handle.0)?,
    })
}

fn field(session: u32, class: WTS_INFO_CLASS) -> Result<String> {
    let mut text = ptr::null_mut();
    let mut bytes = 0;
    if unsafe {
        WTSQuerySessionInformationW(
            ptr::null_mut(),
            session,
            class,
            &mut text,
            &mut bytes,
        )
    } == 0
    {
        return Err(failure());
    }
    let result = if text.is_null() || bytes < 2 || bytes % 2 != 0 {
        Err(ErrorKind::InvalidData.into())
    } else {
        let text =
            unsafe { core::slice::from_raw_parts(text, bytes as usize / 2) };
        let length = text
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(text.len());
        String::from_utf16(&text[..length])
            .map_err(|_| ErrorKind::InvalidData.into())
    };
    unsafe { WTSFreeMemory(text.cast()) };
    result
}

pub(super) fn owner(session: u32) -> Result<String> {
    let user = field(session, WTSUserName)?;
    let domain = field(session, WTSDomainName)?;
    if user.is_empty() {
        bail!(
            PermissionDenied,
            "the Windows session has no signed-in user"
        );
    }
    let account = if domain.is_empty() {
        user
    } else {
        format!("{domain}\\{user}")
    };
    let account: Vec<_> = account.encode_utf16().chain([0]).collect();
    let mut length = 0;
    let mut domain_length = 0;
    let mut kind = 0;
    unsafe {
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            ptr::null_mut(),
            &mut length,
            ptr::null_mut(),
            &mut domain_length,
            &mut kind,
        )
    };
    if length == 0
        || length > WORKER_ACCOUNT_UNITS
        || domain_length > WORKER_DOMAIN_UNITS
    {
        return Err(failure());
    }
    let mut bytes =
        vec![0usize; (length as usize).div_ceil(mem::size_of::<usize>())];
    let mut domain = vec![0u16; domain_length as usize];
    if unsafe {
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        )
    } == 0
    {
        return Err(failure());
    }
    sid(bytes.as_mut_ptr().cast())
}

/// A connected logon screen is not an active user desktop. Only this token's
/// active sessions are candidates; another account is never selected.
pub(super) fn target() -> Result<Option<u32>> {
    let current = current()?;
    let mut sessions: *mut WTS_SESSION_INFOW = ptr::null_mut();
    let mut count = 0;
    if unsafe {
        WTSEnumerateSessionsW(ptr::null_mut(), 0, 1, &mut sessions, &mut count)
    } == 0
    {
        return Err(failure());
    }
    let mut candidates = Vec::new();
    for index in 0..count as usize {
        let session = unsafe { &*sessions.add(index) };
        if session.SessionId != 0 && session.State == WTSActive {
            if owner(session.SessionId)
                .is_ok_and(|owner| owner == current.owner)
            {
                candidates.push(session.SessionId);
            }
        }
    }
    unsafe { WTSFreeMemory(sessions.cast()) };
    if candidates.contains(&current.session) {
        return Ok(None);
    }
    match candidates.as_slice() {
        [session] => Ok(Some(*session)),
        [] => bail!(
            PermissionDenied,
            "this Windows account has no active desktop session"
        ),
        _ => bail!(
            PermissionDenied,
            "more than one Windows desktop belongs to this account"
        ),
    }
}
