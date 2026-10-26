//! OLE file handoff in the one-shot export worker. The resident continues to
//! serve filesystem queues while Windows copies files from their projection.
use super::consts::{
    ASYNC, CLIPBOARD_FILES_FORMAT, DATA, TRANSFER_MESSAGES, TRANSFER_POLL_MS,
};
use alloc::{string::String, vec::Vec};
use core::{ffi::c_void, mem, ptr, time::Duration};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    result::Result,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        System::{
            Com::{
                DVASPECT_CONTENT, FORMATETC, STGMEDIUM, STGMEDIUM_0,
                TYMED_HGLOBAL,
            },
            Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
            Ole::{DROPEFFECT_COPY, OleInitialize, OleUninitialize},
            Threading::GetCurrentThreadId,
        },
        UI::{
            Input::KeyboardAndMouse::{
                GetAsyncKeyState, VK_ESCAPE, VK_LBUTTON, VK_MBUTTON, VK_RBUTTON,
            },
            Shell::{DROPFILES, SHCreateDataObject, SHDoDragDrop},
            WindowsAndMessaging::{
                DispatchMessageW, GetCursorPos, MSG, PM_REMOVE, PeekMessageW,
                PostThreadMessageW, WM_LBUTTONUP,
            },
        },
    },
    core::{BOOL, GUID, HRESULT},
};

#[repr(C)]
struct Unknown {
    query: unsafe extern "system" fn(
        *mut c_void,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT,
    add: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}
#[repr(C)]
struct Data {
    unknown: Unknown,
    get: usize,
    get_here: usize,
    query: usize,
    canonical: usize,
    set: unsafe extern "system" fn(
        *mut c_void,
        *const FORMATETC,
        *const STGMEDIUM,
        BOOL,
    ) -> HRESULT,
}
#[repr(C)]
struct Operation {
    unknown: Unknown,
    set: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT,
    get: usize,
    start: usize,
    running: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT,
}
struct Object(*mut c_void);
impl Object {
    fn query(&self, interface: &GUID) -> Result<Self> {
        let mut pointer = ptr::null_mut();
        unsafe {
            let table = &**self.0.cast::<*const Unknown>();
            if (table.query)(self.0, interface, &mut pointer) < 0
                || pointer.is_null()
            {
                bail!(
                    Other,
                    "Windows did not provide the file transfer interface"
                );
            }
        }
        Ok(Self(pointer))
    }
}
impl Drop for Object {
    fn drop(&mut self) {
        unsafe {
            ((**self.0.cast::<*const Unknown>()).release)(self.0);
        }
    }
}
struct Ole;
impl Drop for Ole {
    fn drop(&mut self) {
        unsafe { OleUninitialize() };
    }
}

/// Keep OLE and the data object alive until the target finishes extraction.
pub(crate) struct Transfer {
    operation: Object,
    _data: Object,
    _ole: Ole,
}
impl Transfer {
    pub(crate) async fn finish(self) -> Result<()> {
        loop {
            let mut running = 0;
            unsafe {
                let mut message: MSG = mem::zeroed();
                for _ in 0..TRANSFER_MESSAGES {
                    if PeekMessageW(
                        &mut message,
                        ptr::null_mut(),
                        0,
                        0,
                        PM_REMOVE,
                    ) == 0
                    {
                        break;
                    }
                    DispatchMessageW(&message);
                }
                let table = &**self.operation.0.cast::<*const Operation>();
                if (table.running)(self.operation.0, &mut running) < 0 {
                    bail!(
                        Other,
                        "Windows could not read the file transfer state"
                    );
                }
            }
            if running == 0 {
                return Ok(());
            }
            builtins::time::sleep(Duration::from_millis(TRANSFER_POLL_MS))
                .await?;
        }
    }
}

pub(crate) async fn run(paths: &[String], x: i32, y: i32) -> Result<Transfer> {
    if unsafe { OleInitialize(ptr::null()) } < 0 {
        bail!(Other, "Windows could not initialize the file transfer");
    }
    let ole = Ole;
    let mut object = ptr::null_mut();
    if unsafe {
        SHCreateDataObject(
            ptr::null(),
            0,
            ptr::null(),
            ptr::null_mut(),
            &DATA,
            &mut object,
        )
    } < 0
        || object.is_null()
    {
        bail!(Other, "Windows could not create the file transfer");
    }
    let data = Object(object);
    let operation = data.query(&ASYNC)?;
    if unsafe {
        ((**operation.0.cast::<*const Operation>()).set)(operation.0, 1)
    } < 0
    {
        bail!(
            Other,
            "Windows could not start an asynchronous file transfer"
        );
    }
    // The same CF_HDROP layout as clipboard_files, owned by this data object.
    // This handoff never opens or changes the user's clipboard.
    let mut names = Vec::new();
    for path in paths {
        if path.contains('\0') {
            bail!(InvalidInput, "invalid file export path");
        }
        names.extend(path.replace('/', "\\").encode_utf16());
        names.push(0);
    }
    names.push(0);
    let header = DROPFILES {
        pFiles: mem::size_of::<DROPFILES>() as u32,
        pt: POINT { x: 0, y: 0 },
        fNC: 0,
        fWide: 1,
    };
    let handle = unsafe {
        GlobalAlloc(
            GMEM_MOVEABLE,
            mem::size_of::<DROPFILES>() + names.len() * 2,
        )
    };
    if handle.is_null() {
        bail!(OutOfMemory, "file transfer memory could not be allocated");
    }
    let pointer = unsafe { GlobalLock(handle) }.cast::<u8>();
    if pointer.is_null() {
        unsafe { GlobalFree(handle) };
        bail!(Other, "file transfer memory could not be locked");
    }
    unsafe {
        ptr::write(pointer.cast::<DROPFILES>(), header);
        ptr::copy_nonoverlapping(
            names.as_ptr(),
            pointer.add(mem::size_of::<DROPFILES>()).cast::<u16>(),
            names.len(),
        );
        GlobalUnlock(handle);
    }
    let format = FORMATETC {
        cfFormat: CLIPBOARD_FILES_FORMAT as u16,
        ptd: ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT,
        lindex: -1,
        tymed: TYMED_HGLOBAL as u32,
    };
    let medium = STGMEDIUM {
        tymed: TYMED_HGLOBAL as u32,
        u: STGMEDIUM_0 { hGlobal: handle },
        pUnkForRelease: ptr::null_mut(),
    };
    if unsafe {
        ((**data.0.cast::<*const Data>()).set)(data.0, &format, &medium, 1)
    } < 0
    {
        unsafe { GlobalFree(handle) };
        bail!(Other, "Windows did not accept the file transfer data");
    }
    let mut point = POINT { x: 0, y: 0 };
    let positioned = unsafe { GetCursorPos(&mut point) } != 0;
    let held = [VK_ESCAPE, VK_LBUTTON, VK_MBUTTON, VK_RBUTTON]
        .iter()
        .any(|key| unsafe { GetAsyncKeyState(i32::from(*key)) } < 0);
    if !positioned {
        bail!(Interrupted, "the desktop pointer is unavailable");
    }
    if point.x != x || point.y != y {
        bail!(
            Interrupted,
            "the desktop pointer moved after the drop: ({x}, {y}) to ({}, {})",
            point.x,
            point.y
        );
    }
    if held {
        bail!(
            Interrupted,
            "the desktop drop was cancelled or a button is held"
        );
    }
    // The browser has already received the physical release. OLE needs that
    // release in this worker's queue, with its screen point, to finish the
    // handoff without waiting for another click. No system input is injected.
    let x = i16::try_from(point.x).map_err(|_| ErrorKind::InvalidInput)?;
    let y = i16::try_from(point.y).map_err(|_| ErrorKind::InvalidInput)?;
    let position =
        (u32::from(x as u16) | (u32::from(y as u16) << u16::BITS)) as isize;
    if unsafe {
        PostThreadMessageW(GetCurrentThreadId(), WM_LBUTTONUP, 0, position)
    } == 0
    {
        bail!(Interrupted, "Windows could not deliver the desktop drop");
    }
    // 교시: "애초에 모든 코드에 lock, mutex, rwlock, semaphore,
    // 공유자원이나 이와 비슷한 것을 구현할 수 없다."
    // The Shell owns its default IDropSource, including COM reference lifetime.
    // https://learn.microsoft.com/windows/win32/api/shlobj_core/nf-shlobj_core-shdodragdrop
    let mut effect = 0;
    let result = unsafe {
        SHDoDragDrop(
            ptr::null_mut(),
            data.0,
            ptr::null_mut(),
            DROPEFFECT_COPY,
            &mut effect,
        )
    };
    if result == DRAGDROP_S_CANCEL {
        return Err(ErrorKind::Interrupted.into());
    }
    if result != DRAGDROP_S_DROP || effect != DROPEFFECT_COPY {
        bail!(Other, "the file manager did not accept the files");
    }
    Ok(Transfer {
        operation,
        _data: data,
        _ole: ole,
    })
}
