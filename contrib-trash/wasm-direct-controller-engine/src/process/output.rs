//! eDMA owns output pipes and every byte transferred through them.

use super::consts;
use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use core::{ffi::c_void, mem, ptr, time::Duration};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, FromRawFd, OwnedFd},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED,
        ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{ConnectNamedPipe, DisconnectNamedPipe},
        Threading::CreateEventW,
    },
};

pub(super) struct Output {
    pub path: String,
    reader: OwnedFd,
    connection: Option<Connection>,
}

struct Connection {
    event: OwnedFd,
    operation: Box<OVERLAPPED>,
}

#[repr(C)]
struct ObjectName {
    length: u16,
    capacity: u16,
    buffer: *const u16,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryObject(
        handle: HANDLE,
        class: i32,
        information: *mut c_void,
        size: u32,
        returned: *mut u32,
    ) -> i32;
}

fn last_error(operation: &str) -> String {
    format!("{operation}: Windows error {}", unsafe { GetLastError() })
}

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
// Windows exposes the name and reconnect disposition only on its native
// pipe handle. Creation, payload reads and close remain eDMA operations.
fn name(handle: HANDLE) -> core::result::Result<String, String> {
    let mut words = vec![0usize; consts::NAME_WORDS];
    let bytes = u32::try_from(mem::size_of_val(words.as_slice()))
        .map_err(|_| String::from("pipe name metadata exceeds its size"))?;
    let status = unsafe {
        NtQueryObject(
            handle,
            consts::OBJECT_NAME,
            words.as_mut_ptr().cast(),
            bytes,
            ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(format!(
            "query pipe object name: NT status {status:#010x}"
        ));
    }
    let information = unsafe { &*words.as_ptr().cast::<ObjectName>() };
    let length = usize::from(information.length);
    let start = information.buffer.addr();
    let lower = words.as_ptr().addr() + mem::size_of::<ObjectName>();
    let upper = words.as_ptr().addr() + mem::size_of_val(words.as_slice());
    if start < lower || start > upper || length > upper - start {
        return Err(String::from("pipe name exceeds its metadata"));
    }
    let name = unsafe {
        core::slice::from_raw_parts(
            information.buffer,
            length / mem::size_of::<u16>(),
        )
    };
    let name = String::from_utf16(name)
        .map_err(|error| format!("decode pipe name: {error}"))?;
    let name = name
        .strip_prefix(consts::NATIVE_PIPE_PREFIX)
        .ok_or_else(|| String::from("pipe object has a different device"))?;
    Ok(format!("{}\\{name}", consts::PIPE_PREFIX))
}

async fn listen(handle: HANDLE) -> core::result::Result<Connection, String> {
    if unsafe { DisconnectNamedPipe(handle) } == 0 {
        return Err(last_error("disconnect output pipe"));
    }
    // 교시: "OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
    // Windows requires a stable OVERLAPPED for the connection disposition.
    // Its event bit keeps this metadata completion outside the core IOCP.
    // The process spawn completes the connection; all payload I/O stays eDMA.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(last_error("create pipe connection event"));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(event.addr() as i32) }
        .map_err(|error| format!("own pipe connection event: {error}"))?;
    let mut operation = Box::<OVERLAPPED>::new(unsafe { mem::zeroed() });
    operation.hEvent = ptr::without_provenance_mut(event.addr() | 1);
    let connected = unsafe { ConnectNamedPipe(handle, &mut *operation) };
    if connected == 0 {
        let error = unsafe { GetLastError() };
        if error != ERROR_IO_PENDING && error != ERROR_PIPE_CONNECTED {
            let _ = owned.close().await;
            return Err(format!("connect output pipe: Windows error {error}"));
        }
    }
    Ok(Connection {
        event: owned,
        operation,
    })
}

impl Connection {
    async fn complete(self, handle: HANDLE, cancel: bool) -> Result<()> {
        if cancel {
            unsafe { CancelIoEx(handle, &*self.operation) };
        }
        let result = loop {
            let mut count = 0;
            if unsafe {
                GetOverlappedResult(handle, &*self.operation, &mut count, 0)
            } != 0
            {
                break Ok(());
            }
            match unsafe { GetLastError() } {
                ERROR_IO_INCOMPLETE => {
                    builtins::time::sleep(Duration::from_millis(
                        consts::CONNECT_MILLIS,
                    ))
                    .await?;
                }
                ERROR_OPERATION_ABORTED if cancel => break Ok(()),
                _ => break Err(ErrorKind::ConnectionAborted.into()),
            }
        };
        let closed = self.event.close().await;
        result.and(closed)
    }
}

impl Output {
    pub async fn open() -> core::result::Result<Self, String> {
        let pair = builtins::pipe::pipe2_raw(consts::PIPE_BYTES)
            .await
            .map_err(|error| format!("create output pipe: {error}"))?;
        let reader = unsafe { OwnedFd::from_raw_fd(pair.rx) }
            .map_err(|error| format!("own output pipe: {error}"))?;
        let handle = ptr::without_provenance_mut(pair.rx as u32 as usize);
        let path = name(handle);
        let closed = builtins::pipe::close(pair.tx)
            .await
            .map_err(|error| format!("release output peer: {error}"));
        let connected = async {
            let path = path.and_then(|path| closed.map(|()| path))?;
            Ok((path, listen(handle).await?))
        }
        .await;
        match connected {
            Ok((path, connection)) => Ok(Self {
                path,
                reader,
                connection: Some(connection),
            }),
            Err(error) => {
                let _ = reader.close().await;
                Err(error)
            }
        }
    }

    async fn connected(&mut self, cancel: bool) -> Result<()> {
        let handle = ptr::without_provenance_mut(
            self.reader.as_raw_fd() as u32 as usize,
        );
        if let Some(connection) = self.connection.take() {
            connection.complete(handle, cancel).await?;
        }
        Ok(())
    }

    pub async fn close(mut self) -> Result<()> {
        let connection = self.connected(true).await;
        connection.and(self.reader.close().await)
    }

    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은
    // 로그 파일밖에 없어야 한다."
    pub async fn collect(mut self, retain: Option<usize>) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let result = async {
            self.connected(false).await?;
            loop {
                let count = builtins::pipe::read(
                    self.reader.as_raw_fd(),
                    &mut bytes,
                    consts::READ_BYTES,
                    true,
                )
                .await?;
                if count == 0 {
                    return Ok(bytes);
                }
                if let Some(limit) = retain {
                    let excess = bytes.len().saturating_sub(limit);
                    bytes.drain(..excess);
                }
            }
        }
        .await;
        let closed = self.reader.close().await;
        result.and_then(|bytes| closed.map(|()| bytes))
    }
}
