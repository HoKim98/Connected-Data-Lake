//! GTK desktop lifecycle; the controller's transfer engine stays on core eDMA.
use crate::Settings;
use libloading::Library;
use std::{
    cell::RefCell,
    ffi::{CString, c_char, c_void},
    sync::atomic::Ordering,
};
use wasm_direct_core::{error::ErrorKind, result::Result};

struct Desktop {
    settings: Settings,
    gtk: Library,
    objects: Library,
    widgets: RefCell<Vec<*mut c_void>>,
}

unsafe extern "C" fn activate(_icon: *mut c_void, data: *mut c_void) {
    if let Some(state) = unsafe { data.cast::<Desktop>().as_ref() } {
        let _ = super::open(&state.settings.config.console_origin);
    }
}
unsafe extern "C" fn quit(_item: *mut c_void, data: *mut c_void) {
    if let Some(state) = unsafe { data.cast::<Desktop>().as_ref() } {
        state.settings.shutdown.store(true, Ordering::Release);
    }
}
unsafe extern "C" fn about(_item: *mut c_void, data: *mut c_void) {
    let Some(state) = (unsafe { data.cast::<Desktop>().as_ref() }) else {
        return;
    };
    // SAFETY: GTK owns each widget, and the tray owns the library and callback
    // context until all GTK events have finished.
    unsafe {
        let Ok(create) =
            state.gtk.get::<unsafe extern "C" fn() -> *mut c_void>(
                b"gtk_about_dialog_new\0",
            )
        else {
            return;
        };
        let dialog = create();
        for (symbol, value) in [
            (
                b"gtk_about_dialog_set_program_name\0".as_slice(),
                "wasm-direct Controller",
            ),
            (
                b"gtk_about_dialog_set_version\0".as_slice(),
                env!("CARGO_PKG_VERSION"),
            ),
            (
                b"gtk_about_dialog_set_comments\0".as_slice(),
                "Connect your machine, storage and network resources.",
            ),
            (
                b"gtk_about_dialog_set_website\0".as_slice(),
                state.settings.config.console_origin.as_str(),
            ),
        ] {
            if let (Ok(set), Ok(text)) = (
                state
                    .gtk
                    .get::<unsafe extern "C" fn(*mut c_void, *const c_char)>(
                        symbol,
                    ),
                CString::new(value),
            ) {
                set(dialog, text.as_ptr());
            }
        }
        state.widgets.borrow_mut().push(dialog);
        if let Ok(show) = state
            .gtk
            .get::<unsafe extern "C" fn(*mut c_void)>(b"gtk_widget_show_all\0")
        {
            show(dialog);
        }
        if let Ok(connect) =
            state.objects.get::<unsafe extern "C" fn(
                *mut c_void,
                *const c_char,
                *const c_void,
                *mut c_void,
                *mut c_void,
                u32,
            ) -> u64>(b"g_signal_connect_data\0")
        {
            connect(
                dialog,
                c"response".as_ptr(),
                (about_response as *const ()).cast(),
                data,
                std::ptr::null_mut(),
                0,
            );
        }
    }
}
unsafe extern "C" fn about_response(
    dialog: *mut c_void,
    _response: i32,
    data: *mut c_void,
) {
    if let Some(state) = unsafe { data.cast::<Desktop>().as_ref() } {
        if let Ok(hide) = unsafe {
            state
                .gtk
                .get::<unsafe extern "C" fn(*mut c_void)>(b"gtk_widget_hide\0")
        } {
            unsafe {
                hide(dialog);
            }
        }
    }
}
unsafe extern "C" fn popup(
    _icon: *mut c_void,
    _button: u32,
    _time: u32,
    data: *mut c_void,
) {
    let Some(state) = (unsafe { data.cast::<Desktop>().as_ref() }) else {
        return;
    };
    // SAFETY: signatures follow GTK 3 and GObject; callbacks retain the boxed
    // Desktop owned by the tray loop.
    unsafe {
        let Ok(create) = state
            .gtk
            .get::<unsafe extern "C" fn() -> *mut c_void>(b"gtk_menu_new\0")
        else {
            return;
        };
        let Ok(item) =
            state
                .gtk
                .get::<unsafe extern "C" fn(*const c_char) -> *mut c_void>(
                    b"gtk_menu_item_new_with_label\0",
                )
        else {
            return;
        };
        let Ok(append) = state
            .gtk
            .get::<unsafe extern "C" fn(*mut c_void, *mut c_void)>(
                b"gtk_menu_shell_append\0",
            )
        else {
            return;
        };
        let Ok(connect) =
            state.objects.get::<unsafe extern "C" fn(
                *mut c_void,
                *const c_char,
                *const c_void,
                *mut c_void,
                *mut c_void,
                u32,
            ) -> u64>(b"g_signal_connect_data\0")
        else {
            return;
        };
        let Ok(show) = state
            .gtk
            .get::<unsafe extern "C" fn(*mut c_void)>(b"gtk_widget_show_all\0")
        else {
            return;
        };
        let Ok(open) = state
            .gtk
            .get::<unsafe extern "C" fn(*mut c_void, *const c_void)>(
                b"gtk_menu_popup_at_pointer\0",
            )
        else {
            return;
        };
        let menu = create();
        state.widgets.borrow_mut().push(menu);
        for (name, callback) in [
            ("Open dashboard", activate as *const ()),
            ("About wasm-direct Controller", about as *const ()),
            ("Exit controller", quit as *const ()),
        ] {
            let Ok(label) = CString::new(name) else {
                continue;
            };
            let entry = item(label.as_ptr());
            append(menu, entry);
            connect(
                entry,
                c"activate".as_ptr(),
                callback.cast(),
                data,
                std::ptr::null_mut(),
                0,
            );
        }
        show(menu);
        open(menu, std::ptr::null());
    }
}

pub fn tray(settings: &Settings) -> Result<()> {
    // SAFETY: libraries, pixel bytes and callback state outlive all GTK uses.
    unsafe {
        let state = Box::new(Desktop {
            settings: settings.clone(),
            gtk: Library::new("libgtk-3.so.0")
                .map_err(|_| ErrorKind::NotFound)?,
            objects: Library::new("libgobject-2.0.so.0")
                .map_err(|_| ErrorKind::NotFound)?,
            widgets: RefCell::new(Vec::new()),
        });
        let pixels_library = Library::new("libgdk_pixbuf-2.0.so.0")
            .map_err(|_| ErrorKind::NotFound)?;
        let init=state.gtk.get::<unsafe extern "C" fn(*mut i32,*mut *mut *mut c_char)->i32>(b"gtk_init_check\0").map_err(|_|ErrorKind::NotFound)?;
        if init(std::ptr::null_mut(), std::ptr::null_mut()) == 0 {
            return Err(ErrorKind::NotFound.into());
        }
        let pixels = super::icon::rgba();
        let pixbuf = pixels_library
            .get::<unsafe extern "C" fn(
                *const u8,
                i32,
                i32,
                i32,
                i32,
                i32,
                i32,
                *const c_void,
                *mut c_void,
            ) -> *mut c_void>(b"gdk_pixbuf_new_from_data\0")
            .map_err(|_| ErrorKind::NotFound)?(
            pixels.as_ptr(),
            0,
            1,
            8,
            64,
            64,
            256,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        let icon = state
            .gtk
            .get::<unsafe extern "C" fn(*mut c_void) -> *mut c_void>(
                b"gtk_status_icon_new_from_pixbuf\0",
            )
            .map_err(|_| ErrorKind::NotFound)?(pixbuf);
        if icon.is_null() {
            return Err(ErrorKind::Other.into());
        }
        state
            .gtk
            .get::<unsafe extern "C" fn(*mut c_void, *const c_char)>(
                b"gtk_status_icon_set_tooltip_text\0",
            )
            .map_err(|_| ErrorKind::NotFound)?(
            icon,
            c"wasm-direct Controller".as_ptr(),
        );
        let visible = state
            .gtk
            .get::<unsafe extern "C" fn(*mut c_void, i32)>(
                b"gtk_status_icon_set_visible\0",
            )
            .map_err(|_| ErrorKind::NotFound)?;
        visible(icon, 1);
        let connect = state
            .objects
            .get::<unsafe extern "C" fn(
                *mut c_void,
                *const c_char,
                *const c_void,
                *mut c_void,
                *mut c_void,
                u32,
            ) -> u64>(b"g_signal_connect_data\0")
            .map_err(|_| ErrorKind::NotFound)?;
        let context = std::ptr::from_ref(state.as_ref()).cast_mut().cast();
        connect(
            icon,
            c"activate".as_ptr(),
            (activate as *const ()).cast(),
            context,
            std::ptr::null_mut(),
            0,
        );
        connect(
            icon,
            c"popup-menu".as_ptr(),
            (popup as *const ()).cast(),
            context,
            std::ptr::null_mut(),
            0,
        );
        let pending = state
            .gtk
            .get::<unsafe extern "C" fn() -> i32>(b"gtk_events_pending\0")
            .map_err(|_| ErrorKind::NotFound)?;
        let iterate = state
            .gtk
            .get::<unsafe extern "C" fn(i32) -> i32>(b"gtk_main_iteration_do\0")
            .map_err(|_| ErrorKind::NotFound)?;
        while !settings.shutdown.load(Ordering::Acquire) {
            while pending() != 0 {
                iterate(0);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        visible(icon, 0);
        if let Ok(destroy) = state
            .gtk
            .get::<unsafe extern "C" fn(*mut c_void)>(b"gtk_widget_destroy\0")
        {
            for widget in state.widgets.borrow_mut().drain(..) {
                destroy(widget);
            }
        }
        if let Ok(unref) = state
            .objects
            .get::<unsafe extern "C" fn(*mut c_void)>(b"g_object_unref\0")
        {
            unref(icon);
            unref(pixbuf);
        }
        Ok(())
    }
}
