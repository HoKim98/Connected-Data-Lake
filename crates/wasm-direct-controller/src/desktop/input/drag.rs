//! Native file export on the desktop connection. GTK dispatch stays on the
//! owning work; the core timer yields between nonblocking event iterations.
use super::Library;
use alloc::{ffi::CString, string::String, vec::Vec};
use core::{
    cell::Cell,
    ffi::{c_char, c_int, c_uint, c_void},
    mem, ptr,
    time::Duration,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    result::Result,
};

type Handle = *mut c_void;
type Callback = unsafe extern "C" fn();

#[repr(C)]
struct Target {
    name: *const c_char,
    flags: c_uint,
    info: c_uint,
}

struct Transfer {
    uris: Vec<*const c_char>,
    _names: Vec<CString>,
    set_uris: unsafe extern "C" fn(Handle, *const *const c_char) -> c_int,
    selected: unsafe extern "C" fn(Handle) -> c_uint,
    supplied: Cell<bool>,
    finished: Cell<bool>,
    accepted: Cell<bool>,
}

unsafe extern "C" fn supply(
    _: Handle,
    _: Handle,
    selection: Handle,
    _: c_uint,
    _: c_uint,
    transfer: Handle,
) {
    // The widget and its callbacks are destroyed before this state is freed.
    let transfer = unsafe { &*transfer.cast::<Transfer>() };
    let supplied =
        unsafe { (transfer.set_uris)(selection, transfer.uris.as_ptr()) };
    transfer.supplied.set(supplied != 0);
}

unsafe extern "C" fn finished(_: Handle, context: Handle, transfer: Handle) {
    let transfer = unsafe { &*transfer.cast::<Transfer>() };
    transfer
        .accepted
        .set(unsafe { (transfer.selected)(context) } == 2);
    transfer.finished.set(true);
}

unsafe extern "C" fn failed(
    _: Handle,
    _: Handle,
    _: c_int,
    transfer: Handle,
) -> c_int {
    let transfer = unsafe { &*transfer.cast::<Transfer>() };
    transfer.accepted.set(false);
    transfer.finished.set(true);
    1
}

struct Window {
    window: Handle,
    widget: Handle,
    state: *mut Transfer,
    context: Handle,
    destroy: unsafe extern "C" fn(Handle),
    cancel: unsafe extern "C" fn(Handle),
    unref: unsafe extern "C" fn(Handle),
    disconnect: unsafe extern "C" fn(
        Handle,
        c_uint,
        c_uint,
        c_uint,
        Handle,
        Handle,
        Handle,
    ) -> c_uint,
}
impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            if !self.widget.is_null() {
                (self.disconnect)(
                    self.widget,
                    16,
                    0,
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    self.state.cast(),
                );
            }
            if !self.context.is_null() {
                if !(*self.state).finished.get() {
                    (self.cancel)(self.context);
                }
                (self.unref)(self.context);
            }
            (self.destroy)(self.window);
        }
    }
}

pub(crate) async fn run(paths: &[String], x: i32, y: i32) -> Result<()> {
    let gtk = Library::open(c"libgtk-3.so.0")?;
    let gdk = Library::open(c"libgdk-3.so.0")?;
    let object = Library::open(c"libgobject-2.0.so.0")?;
    let mut names = Vec::with_capacity(paths.len());
    for path in paths {
        if !path.starts_with('/') || path.as_bytes().contains(&0) {
            bail!(InvalidInput, "file export requires an absolute path");
        }
        let mut uri = String::from("file://");
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for byte in path.bytes() {
            if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
                uri.push(byte as char);
            } else {
                uri.push('%');
                uri.push(HEX[(byte >> 4) as usize] as char);
                uri.push(HEX[(byte & 15) as usize] as char);
            }
        }
        names.push(CString::new(uri).map_err(|_| ErrorKind::InvalidInput)?);
    }
    // SAFETY: All signatures follow GTK/GDK 3 and GObject. Their libraries
    // outlive the window, callback state, and every stored function pointer.
    let (transfer, window, context, events, iteration, selected, drop) = unsafe {
        // Coordinates refer to the desktop's X11 root, also on XWayland.
        let backends: unsafe extern "C" fn(*const c_char) =
            mem::transmute(gdk.symbol(c"gdk_set_allowed_backends")?);
        backends(c"x11".as_ptr());
        let init: unsafe extern "C" fn(
            *mut c_int,
            *mut *mut *mut c_char,
        ) -> c_int = mem::transmute(gtk.symbol(c"gtk_init_check")?);
        if init(ptr::null_mut(), ptr::null_mut()) == 0 {
            bail!(NotFound, "the desktop connection is unavailable");
        }
        let display: unsafe extern "C" fn() -> Handle =
            mem::transmute(gdk.symbol(c"gdk_display_get_default")?);
        let seat: unsafe extern "C" fn(Handle) -> Handle =
            mem::transmute(gdk.symbol(c"gdk_display_get_default_seat")?);
        let pointer: unsafe extern "C" fn(Handle) -> Handle =
            mem::transmute(gdk.symbol(c"gdk_seat_get_pointer")?);
        let root: unsafe extern "C" fn() -> Handle =
            mem::transmute(gdk.symbol(c"gdk_get_default_root_window")?);
        let position: unsafe extern "C" fn(
            Handle,
            Handle,
            *mut c_int,
            *mut c_int,
            *mut c_uint,
        ) -> Handle =
            mem::transmute(gdk.symbol(c"gdk_window_get_device_position")?);
        let seat = seat(display());
        if seat.is_null() {
            bail!(NotFound, "the desktop pointer is unavailable");
        }
        let pointer = pointer(seat);
        if pointer.is_null() {
            bail!(NotFound, "the desktop pointer is unavailable");
        }
        let mut mask = 0;
        position(root(), pointer, ptr::null_mut(), ptr::null_mut(), &mut mask);
        if mask & 0x1f00 != 0 {
            // Escape may end the browser drag while its button is still down.
            bail!(Interrupted, "the pointer has not completed its drop");
        }
        let selected: unsafe extern "C" fn(Handle) -> c_uint = mem::transmute(
            gdk.symbol(c"gdk_drag_context_get_selected_action")?,
        );
        let mut transfer = alloc::boxed::Box::new(Transfer {
            uris: names
                .iter()
                .map(|name| name.as_ptr())
                .chain([ptr::null()])
                .collect(),
            _names: names,
            set_uris: mem::transmute(
                gtk.symbol(c"gtk_selection_data_set_uris")?,
            ),
            selected,
            supplied: Cell::new(false),
            finished: Cell::new(false),
            accepted: Cell::new(false),
        });
        let new: unsafe extern "C" fn(c_int) -> Handle =
            mem::transmute(gtk.symbol(c"gtk_window_new")?);
        let mut window = Window {
            window: new(1),
            widget: ptr::null_mut(),
            state: &mut *transfer,
            context: ptr::null_mut(),
            destroy: mem::transmute(gtk.symbol(c"gtk_widget_destroy")?),
            cancel: mem::transmute(gtk.symbol(c"gtk_drag_cancel")?),
            unref: mem::transmute(object.symbol(c"g_object_unref")?),
            disconnect: mem::transmute(
                object.symbol(c"g_signal_handlers_disconnect_matched")?,
            ),
        };
        let size: unsafe extern "C" fn(Handle, c_int, c_int) =
            mem::transmute(gtk.symbol(c"gtk_window_set_default_size")?);
        let focus: unsafe extern "C" fn(Handle, c_int) =
            mem::transmute(gtk.symbol(c"gtk_window_set_accept_focus")?);
        let move_to: unsafe extern "C" fn(Handle, c_int, c_int) =
            mem::transmute(gtk.symbol(c"gtk_window_move")?);
        size(window.window, 1, 1);
        focus(window.window, 0);
        move_to(window.window, -20, -20);
        let new: unsafe extern "C" fn() -> Handle =
            mem::transmute(gtk.symbol(c"gtk_event_box_new")?);
        let widget = new();
        window.widget = widget;
        let add: unsafe extern "C" fn(Handle, Handle) =
            mem::transmute(gtk.symbol(c"gtk_container_add")?);
        add(window.window, widget);
        let show: unsafe extern "C" fn(Handle) =
            mem::transmute(gtk.symbol(c"gtk_widget_show_all")?);
        show(window.window);
        let connect: unsafe extern "C" fn(
            Handle,
            *const c_char,
            Callback,
            Handle,
            Handle,
            c_uint,
        ) -> usize = mem::transmute(object.symbol(c"g_signal_connect_data")?);
        let state = (&mut *transfer as *mut Transfer).cast();
        connect(
            widget,
            c"drag-data-get".as_ptr(),
            mem::transmute(supply as *const ()),
            state,
            ptr::null_mut(),
            0,
        );
        connect(
            widget,
            c"drag-end".as_ptr(),
            mem::transmute(finished as *const ()),
            state,
            ptr::null_mut(),
            0,
        );
        connect(
            widget,
            c"drag-failed".as_ptr(),
            mem::transmute(failed as *const ()),
            state,
            ptr::null_mut(),
            0,
        );
        let target = Target {
            name: c"text/uri-list".as_ptr(),
            flags: 0,
            info: 0,
        };
        let targets: unsafe extern "C" fn(*const Target, c_uint) -> Handle =
            mem::transmute(gtk.symbol(c"gtk_target_list_new")?);
        let release: unsafe extern "C" fn(Handle) =
            mem::transmute(gtk.symbol(c"gtk_target_list_unref")?);
        let begin: unsafe extern "C" fn(
            Handle,
            Handle,
            c_uint,
            c_int,
            Handle,
            c_int,
            c_int,
        ) -> Handle =
            mem::transmute(gtk.symbol(c"gtk_drag_begin_with_coordinates")?);
        let targets = targets(&target, 1);
        let context = begin(widget, targets, 2, 1, ptr::null_mut(), -1, -1);
        release(targets);
        if context.is_null() {
            bail!(ResourceBusy, "the desktop pointer is already in use");
        }
        let reference: unsafe extern "C" fn(Handle) -> Handle =
            mem::transmute(object.symbol(c"g_object_ref")?);
        window.context = reference(context);
        let drag_window: unsafe extern "C" fn(Handle) -> Handle =
            mem::transmute(gdk.symbol(c"gdk_drag_context_get_drag_window")?);
        let screen: unsafe extern "C" fn() -> Handle =
            mem::transmute(gdk.symbol(c"gdk_screen_get_default")?);
        let find: unsafe extern "C" fn(
            Handle,
            Handle,
            Handle,
            c_int,
            c_int,
            *mut Handle,
            *mut c_int,
        ) = mem::transmute(gdk.symbol(c"gdk_drag_find_window_for_screen")?);
        let mut destination = ptr::null_mut();
        let mut protocol = 0;
        find(
            context,
            drag_window(context),
            screen(),
            x,
            y,
            &mut destination,
            &mut protocol,
        );
        if destination.is_null() {
            bail!(NotFound, "the destination does not accept files");
        }
        let motion: unsafe extern "C" fn(
            Handle,
            Handle,
            c_int,
            c_int,
            c_int,
            c_uint,
            c_uint,
            c_uint,
        ) -> c_int = mem::transmute(gdk.symbol(c"gdk_drag_motion")?);
        motion(context, destination, protocol, x, y, 2, 2, 0);
        let events: unsafe extern "C" fn() -> c_int =
            mem::transmute(gtk.symbol(c"gtk_events_pending")?);
        let iteration: unsafe extern "C" fn(c_int) -> c_int =
            mem::transmute(gtk.symbol(c"gtk_main_iteration_do")?);
        let drop: unsafe extern "C" fn(Handle, c_uint) =
            mem::transmute(gdk.symbol(c"gdk_drag_drop")?);
        (transfer, window, context, events, iteration, selected, drop)
    };
    let mut dropped = false;
    let result = async {
        for _ in 0..1250 {
            // Pump a bounded batch; never wait inside the foreign GUI loop.
            for _ in 0..64 {
                if unsafe { events() } == 0 {
                    break;
                }
                unsafe { iteration(0) };
            }
            if transfer.finished.get() {
                return if transfer.accepted.get() && transfer.supplied.get() {
                    Ok(())
                } else {
                    Err(ErrorKind::Interrupted.into())
                };
            }
            // File managers can request the URI list before choosing an
            // action. Their selection reply precedes this drop on the same
            // display connection; the destination still accepts or rejects it.
            if !dropped
                && (transfer.supplied.get() || unsafe { selected(context) } == 2)
            {
                unsafe { drop(context, 0) };
                dropped = true;
            }
            builtins::time::sleep(Duration::from_millis(8)).await?;
        }
        bail!(
            TimedOut,
            "desktop file export did not finish (offered={}, action={}, dropped={})",
            transfer.supplied.get(),
            unsafe { selected(context) },
            dropped,
        )
    }
    .await;
    // The window disconnects callbacks before their state is freed.
    core::mem::drop(window);
    core::mem::drop(transfer);
    result
}
