//! Cocoa menu-bar lifecycle. The worker retains its own core eDMA runtime.
use crate::Settings;
use alloc::ffi::CString;
use core::{
    ffi::{c_char, c_void},
    sync::atomic::Ordering,
};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
type Id = *mut c_void;
type Sel = *const c_void;
#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn objc_allocateClassPair(
        parent: Id,
        name: *const c_char,
        size: usize,
    ) -> Id;
    fn objc_registerClassPair(class: Id);
    fn class_addMethod(
        class: Id,
        selector: Sel,
        method: unsafe extern "C" fn(),
        types: *const c_char,
    ) -> bool;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
}
#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGSessionCopyCurrentDictionary() -> Id;
}
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(value: Id);
}
unsafe fn class(name: &str) -> Id {
    unsafe { objc_getClass(CString::new(name).unwrap().as_ptr()) }
}
unsafe fn selector(name: &str) -> Sel {
    unsafe { sel_registerName(CString::new(name).unwrap().as_ptr()) }
}
macro_rules! send {
    ($object:expr, $selector:expr => $result:ty $(, $value:expr => $ty:ty)*) => {{
        let method: unsafe extern "C" fn(Id, Sel, $($ty),*) -> $result = unsafe { core::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { method($object, selector($selector), $($value),*) }
    }};
}
unsafe fn text(value: &str) -> Id {
    let value = CString::new(value).unwrap();
    send!(class("NSString"), "stringWithUTF8String:" => Id, value.as_ptr() => *const c_char)
}
unsafe extern "C" fn open(_object: Id, _selector: Sel, sender: Id) {
    let url = send!(sender, "representedObject" => Id);
    if !url.is_null() {
        let workspace = send!(class("NSWorkspace"), "sharedWorkspace" => Id);
        send!(workspace, "openURL:" => bool, url => Id);
    }
}
unsafe extern "C" fn about(_object: Id, _selector: Sel, _sender: Id) {
    let alert = send!(class("NSAlert"), "new" => Id);
    send!(alert, "setMessageText:" => (), text("wasm-direct Controller") => Id);
    send!(alert, "setInformativeText:" => (), text(concat!("Connected Data Lake\nNative Host · core eDMA\nVersion ", env!("CARGO_PKG_VERSION"))) => Id);
    send!(alert, "addButtonWithTitle:" => Id, text("확인") => Id);
    send!(alert, "runModal" => isize);
    send!(alert, "release" => ());
}
unsafe extern "C" fn quit(_object: Id, _selector: Sel, _sender: Id) {
    super::request_stop();
}
pub fn desktop() -> bool {
    if super::variable(c"SSH_CONNECTION").is_some() {
        return false;
    }
    // SAFETY: the native session dictionary is retained by Copy and released
    // once.
    unsafe {
        let session = CGSessionCopyCurrentDictionary();
        if session.is_null() {
            false
        } else {
            CFRelease(session);
            true
        }
    }
}
pub fn tray(settings: &Settings) -> Result<()> {
    // SAFETY: Cocoa is confined to main(), and each registered action uses the
    // Objective-C target/action ABI. The worker owns all asynchronous IO.
    unsafe {
        if !libc::pthread_main_np().eq(&1) {
            bail!(InvalidInput, "Cocoa menu bar requires the main thread");
        }
        let pool = send!(class("NSAutoreleasePool"), "new" => Id);
        let app = send!(class("NSApplication"), "sharedApplication" => Id);
        send!(app, "setActivationPolicy:" => bool, 1isize => isize);
        let delegate_class = objc_allocateClassPair(
            class("NSObject"),
            c"WasmDirectControllerMenu".as_ptr(),
            0,
        );
        if delegate_class.is_null() {
            return Err(ErrorKind::Other.into());
        }
        for (name, callback) in [
            ("openConsole:", open as unsafe extern "C" fn(Id, Sel, Id)),
            ("showAbout:", about),
            ("quitController:", quit),
        ] {
            let method = core::mem::transmute::<
                unsafe extern "C" fn(Id, Sel, Id),
                unsafe extern "C" fn(),
            >(callback);
            if !class_addMethod(
                delegate_class,
                selector(name),
                method,
                c"v@:@".as_ptr(),
            ) {
                return Err(ErrorKind::Other.into());
            }
        }
        objc_registerClassPair(delegate_class);
        let target = send!(delegate_class, "new" => Id);
        let bar = send!(class("NSStatusBar"), "systemStatusBar" => Id);
        let item = send!(bar, "statusItemWithLength:" => Id, -2.0f64 => f64);
        let button = send!(item, "button" => Id);
        let image = send!(class("NSImage"), "imageWithSystemSymbolName:accessibilityDescription:" => Id, text("network") => Id, text("wasm-direct Controller") => Id);
        if !image.is_null() {
            send!(image, "setTemplate:" => (), true => bool);
            send!(button, "setImage:" => (), image => Id);
        }
        send!(button, "setToolTip:" => (), text("wasm-direct Controller") => Id);
        let menu = send!(class("NSMenu"), "new" => Id);
        for (title, action) in [
            ("대시보드 열기", "openConsole:"),
            ("About wasm-direct Controller", "showAbout:"),
            ("종료", "quitController:"),
        ] {
            let entry = send!(class("NSMenuItem"), "alloc" => Id);
            let entry = send!(entry, "initWithTitle:action:keyEquivalent:" => Id, text(title) => Id, selector(action) => Sel, text("") => Id);
            send!(entry, "setTarget:" => (), target => Id);
            if action == "openConsole:" {
                let url = send!(class("NSURL"), "URLWithString:" => Id, text(&settings.config.console_origin) => Id);
                send!(entry, "setRepresentedObject:" => (), url => Id);
            }
            send!(menu, "addItem:" => (), entry => Id);
            send!(entry, "release" => ());
        }
        send!(item, "setMenu:" => (), menu => Id);
        send!(app, "finishLaunching" => ());
        while !settings.shutdown.load(Ordering::Acquire) {
            let iteration = send!(class("NSAutoreleasePool"), "new" => Id);
            let date = send!(class("NSDate"), "dateWithTimeIntervalSinceNow:" => Id, 0.2f64 => f64);
            let event = send!(app, "nextEventMatchingMask:untilDate:inMode:dequeue:" => Id, usize::MAX => usize, date => Id, text("kCFRunLoopDefaultMode") => Id, true => bool);
            if !event.is_null() {
                send!(app, "sendEvent:" => (), event => Id);
            }
            send!(app, "updateWindows" => ());
            send!(iteration, "drain" => ());
        }
        send!(bar, "removeStatusItem:" => (), item => Id);
        send!(menu, "release" => ());
        send!(target, "release" => ());
        send!(pool, "drain" => ());
    }
    Ok(())
}
