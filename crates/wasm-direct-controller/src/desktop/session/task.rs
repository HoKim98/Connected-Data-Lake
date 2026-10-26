//! The isolated launch process calls Windows Task Scheduler. Its only action
//! is this executable's desktop worker, using the caller's interactive token.
//! Network work and process completion stay with the resident eDMA runtime.
use alloc::{format, string::String, vec::Vec};
use core::{ffi::c_void, ptr};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use windows_sys::{
    Win32::{
        Foundation::{SysAllocStringLen, SysFreeString},
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance,
                CoInitializeEx, CoUninitialize,
            },
            Variant::{
                VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_BSTR,
            },
        },
    },
    core::{BSTR, GUID},
};

// taskschd.h: IUnknown/IDispatch, ITaskService, ITaskFolder, IRegisteredTask.
// Like NativeWorkModule, each callable field retains its owning interface.
#[repr(C)]
struct Unknown {
    query: usize,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct Dispatch {
    unknown: Unknown,
    methods: [usize; 4],
}

#[repr(C)]
struct Service {
    dispatch: Dispatch,
    folder:
        unsafe extern "system" fn(*mut c_void, BSTR, *mut *mut c_void) -> i32,
    unused: [usize; 2],
    connect: unsafe extern "system" fn(
        *mut c_void,
        VARIANT,
        VARIANT,
        VARIANT,
        VARIANT,
    ) -> i32,
}

#[repr(C)]
struct Folder {
    dispatch: Dispatch,
    unused: [usize; 9],
    register: unsafe extern "system" fn(
        *mut c_void,
        BSTR,
        BSTR,
        i32,
        VARIANT,
        VARIANT,
        i32,
        VARIANT,
        *mut *mut c_void,
    ) -> i32,
}

#[repr(C)]
struct Registered {
    dispatch: Dispatch,
    unused: [usize; 6],
    run: unsafe extern "system" fn(
        *mut c_void,
        VARIANT,
        i32,
        i32,
        BSTR,
        *mut *mut c_void,
    ) -> i32,
}

struct Interface<T>(*mut *const T);

impl<T> Interface<T> {
    fn take(pointer: *mut c_void) -> Result<Self> {
        if pointer.is_null() {
            bail!(InvalidData, "Windows returned an empty task interface");
        }
        Ok(Self(pointer.cast()))
    }

    fn methods(&self) -> &T {
        unsafe { &**self.0 }
    }

    fn raw(&self) -> *mut c_void {
        self.0.cast()
    }
}

impl<T> Drop for Interface<T> {
    fn drop(&mut self) {
        unsafe {
            let unknown = &**self.0.cast::<*const Unknown>();
            (unknown.release)(self.raw());
        }
    }
}

struct Apartment;

impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

struct Text(BSTR);

impl Text {
    fn new(text: &str) -> Result<Self> {
        let units: Vec<_> = text.encode_utf16().collect();
        let text =
            unsafe { SysAllocStringLen(units.as_ptr(), units.len() as u32) };
        if text.is_null() {
            return Err(ErrorKind::OutOfMemory.into());
        }
        Ok(Self(text))
    }

    fn argument(&self) -> VARIANT {
        VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: VARIANT_0_0 {
                    vt: VT_BSTR,
                    Anonymous: VARIANT_0_0_0 { bstrVal: self.0 },
                    ..Default::default()
                },
            },
        }
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        unsafe { SysFreeString(self.0) };
    }
}

fn checked(value: i32) -> Result<()> {
    if value < 0 {
        bail!(
            PermissionDenied,
            "Windows task operation failed: {value:#010x}"
        );
    }
    Ok(())
}

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub(super) fn launch(binding: &super::Binding, program: &str) -> Result<()> {
    let current = super::windows::current()?;
    let parent = super::windows::process(binding.parent)?;
    if parent.owner != current.owner
        || super::windows::owner(binding.session)? != current.owner
        || binding.session == 0
        || binding.session > i32::MAX as u32
    {
        bail!(
            PermissionDenied,
            "desktop worker account does not match its parent"
        );
    }
    checked(unsafe {
        CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32)
    })?;
    let _apartment = Apartment;
    let class = GUID::from_u128(0x0f87369f_a4e5_4cfc_bd3e_73e6154572dd);
    let interface = GUID::from_u128(0x2faba4c7_4da9_4013_9697_20cc3fd40f85);
    let mut pointer = ptr::null_mut();
    checked(unsafe {
        CoCreateInstance(
            &class,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &interface,
            &mut pointer,
        )
    })?;
    let service = Interface::<Service>::take(pointer)?;
    let empty = VARIANT::default();
    checked(unsafe {
        (service.methods().connect)(service.raw(), empty, empty, empty, empty)
    })?;
    let root = Text::new("\\")?;
    pointer = ptr::null_mut();
    checked(unsafe {
        (service.methods().folder)(service.raw(), root.0, &mut pointer)
    })?;
    let folder = Interface::<Folder>::take(pointer)?;
    let name = Text::new(&format!(
        "wasm-direct-desktop-{}-{}",
        current.owner,
        &wasm_direct_console::control::digest(program.as_bytes())[..16]
    ))?;
    let user = Text::new(&current.owner)?;
    // 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
    // The installed controller retains its owner's elevated interactive
    // token in the desktop worker, including elevated application input.
    let definition = Text::new(&format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="user"><UserId>{}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>true</Hidden><RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
  <Actions Context="user"><Exec><Command>{}</Command><Arguments>desktop-worker --binding "$(Arg0)"</Arguments></Exec></Actions>
</Task>"#,
        xml(&current.owner),
        xml(program)
    ))?;
    pointer = ptr::null_mut();
    // TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN. The same owner
    // launches only the GUI desktop worker, without a password or trigger.
    checked(unsafe {
        (folder.methods().register)(
            folder.raw(),
            name.0,
            definition.0,
            6,
            user.argument(),
            empty,
            3,
            empty,
            &mut pointer,
        )
    })?;
    let task = Interface::<Registered>::take(pointer)?;
    let arguments = Text::new(&binding.encode())?;
    pointer = ptr::null_mut();
    // TASK_RUN_USE_SESSION_ID, with the same explicit SID as the principal.
    checked(unsafe {
        (task.methods().run)(
            task.raw(),
            arguments.argument(),
            4,
            binding.session as i32,
            user.0,
            &mut pointer,
        )
    })?;
    let _running = Interface::<Unknown>::take(pointer)?;
    Ok(())
}
