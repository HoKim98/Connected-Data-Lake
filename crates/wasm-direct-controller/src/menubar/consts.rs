//! The menu bar of the controller.

use core::ffi::CStr;

/// The method of `NSApplication` that ends its modal loop from another
/// thread.
pub(super) const ABORT: &CStr = c"abortModal";

/// The response of a modal loop that `abortModal` ended,
/// `NSModalResponseAbort`.
pub(super) const ABORTED: i64 = -1001;

/// The menu item "About", its identifier.
pub(super) const ABOUT: i64 = 2;

/// The text of the About alert, the description of the package.
pub(super) const ABOUT_TEXT: &str = "Control your files, devices and remote desktops from the console at \
     https://console.mobilex.kr.";

/// The policy of an application that holds no Dock icon and no menu of
/// its own, `NSApplicationActivationPolicyAccessory`.
pub(super) const ACCESSORY: i64 = 1;

/// The method of the target of the menu items, and its type encoding.
pub(super) const ACT: (&CStr, &CStr) = (c"act:", c"v@:@");

/// The method of `NSApplication` that brings the application forward.
pub(super) const ACTIVATE: &CStr = c"activateIgnoringOtherApps:";

/// The class of the alerts of AppKit.
pub(super) const ALERT: &CStr = c"NSAlert";

/// The method that takes the memory of a new object.
pub(super) const ALLOC: &CStr = c"alloc";

/// The class of the application of AppKit.
pub(super) const APPLICATION: &CStr = c"NSApplication";

/// The type of an event of the application itself,
/// `NSEventTypeApplicationDefined`.
pub(super) const APPLICATION_DEFINED: u64 = 15;

/// The method that hands an object to the autorelease pool of its thread.
pub(super) const AUTORELEASE: &CStr = c"autorelease";

/// The method of a status item that answers its button.
pub(super) const BUTTON: &CStr = c"button";

/// The process start of the opener takes zero output files.
pub(super) const CLOSED: &str = "";

/// The console, which "Open" shows in the browser of the desktop.
pub(super) const CONSOLE: &str = "https://console.mobilex.kr/";

/// The class of the byte buffers of Foundation and its method that copies
/// bytes.
pub(super) const DATA: (&CStr, &CStr) = (c"NSData", c"dataWithBytes:length:");

/// The method of an event that answers its first value.
pub(super) const DATA1: &CStr = c"data1";

/// The class of the dates of Foundation and its date that never comes.
pub(super) const DATE: (&CStr, &CStr) = (c"NSDate", c"distantFuture");

/// The title of the menu and the key of each menu item: none.
pub(super) const EMPTY: &str = "";

/// The value of the event that ends the menu bar.
pub(super) const END: i64 = 0;

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_TRAY";

/// Every kind of event, `NSEventMaskAny`.
pub(super) const EVERY: u64 = u64::MAX;

/// The bytes the target class adds to each of its objects: none.
pub(super) const EXTRA: usize = 0;

/// The method of `NSApplication` that ends its start.
pub(super) const FINISH: &CStr = c"finishLaunching";

/// The icon of the menu bar beside the executable in its package.
pub(super) const ICON: &str = "data-pond.png";

/// The switch of the subsystem, `--tray`.
pub(super) const ID: &str = "tray";

/// The class of the images of AppKit and its method that reads one from
/// bytes.
pub(super) const IMAGE: (&CStr, &CStr) = (c"NSImage", c"initWithData:");

/// The method that makes an object ready.
pub(super) const INIT: &CStr = c"init";

/// The class of the menu items of AppKit and its method that makes one.
pub(super) const ITEM: (&CStr, &CStr) =
    (c"NSMenuItem", c"initWithTitle:action:keyEquivalent:");

/// The length of a status item that fits its content,
/// `NSVariableStatusItemLength`.
pub(super) const LENGTH: f64 = -1.0;

/// The class of the menus of AppKit and its method that makes one.
pub(super) const MENU: (&CStr, &CStr) = (c"NSMenu", c"initWithTitle:");

/// The method of a menu that adds an item.
pub(super) const MENU_ADD: &CStr = c"addItem:";

/// The menu of the status item in its order, each item with its identifier.
pub(super) const MENU_ITEMS: [(i64, &str); 3] =
    [(OPEN, "Open"), (ABOUT, "About"), (STOP, "Stop")];

/// The method of an alert that sets its message.
pub(super) const MESSAGE: &CStr = c"setMessageText:";

/// The run loop mode of the events, the value of `NSDefaultRunLoopMode`.
pub(super) const MODE: &str = "kCFRunLoopDefaultMode";

/// The name of the controller: the title of its status item and of its
/// About alert.
pub(super) const NAME: &str = "Data Pond";

/// The method of `NSApplication` that takes the next event.
pub(super) const NEXT: &CStr =
    c"nextEventMatchingMask:untilDate:inMode:dequeue:";

/// The class of the target of the menu items.
pub(super) const OBJECT: (&CStr, &CStr) = (c"NSObject", c"DataPondMenuBar");

/// The menu item "Open", its identifier.
pub(super) const OPEN: i64 = 1;

/// The program that shows the console in the browser of the desktop.
pub(super) const OPENER: &str = "/usr/bin/open";

/// The class of the events of AppKit and its method that makes an event
/// of the application itself.
pub(super) const OTHER: (&CStr, &CStr) = (
    c"NSEvent",
    c"otherEventWithType:location:modifierFlags:timestamp:windowNumber:context:subtype:data1:data2:",
);

/// The bytes of the path of the executable, `PATH_MAX` of the macOS SDK.
pub(super) const PATH: usize = 1024;

/// The method of `NSApplication` that sets its activation policy.
pub(super) const POLICY: &CStr = c"setActivationPolicy:";

/// The method of `NSApplication` that queues an event.
pub(super) const POST: &CStr = c"postEvent:atStart:";

/// The outcomes the pipe of the worker holds at once: its one outcome.
pub(super) const QUEUE: i32 = 1;

/// The method of an alert that shows it until its button.
pub(super) const RUN_MODAL: &CStr = c"runModal";

/// The status of a process of wasm-direct-core that runs.
pub(super) const RUNNING: i32 = -1;

/// The method of `NSApplication` that hands an event to its window.
pub(super) const SEND: &CStr = c"sendEvent:";

/// The method of a button that sets its image.
pub(super) const SET_IMAGE: &CStr = c"setImage:";

/// The method of a status item that sets its menu.
pub(super) const SET_MENU: &CStr = c"setMenu:";

/// The method of an image that sets its size in points.
pub(super) const SET_SIZE: &CStr = c"setSize:";

/// The method of a menu item that sets its target.
pub(super) const SET_TARGET: &CStr = c"setTarget:";

/// The method of a button that sets its title.
pub(super) const SET_TITLE: &CStr = c"setTitle:";

/// The method of `NSApplication` that answers the application.
pub(super) const SHARED: &CStr = c"sharedApplication";

/// The size of the icon in the menu bar, in points.
pub(super) const SIDE: f64 = 18.0;

/// The separator of the path of the executable.
pub(super) const SLASH: char = '/';

/// The class of the menu bar of AppKit, its method that answers the menu
/// bar of the system, and its methods that add and remove a status item.
pub(super) const STATUS_BAR: (&CStr, &CStr, &CStr, &CStr) = (
    c"NSStatusBar",
    c"systemStatusBar",
    c"statusItemWithLength:",
    c"removeStatusItem:",
);

/// The menu item "Stop", its identifier.
pub(super) const STOP: i64 = 3;

/// The class of the strings of Foundation, its method that reads UTF-8
/// bytes and the code of UTF-8, `NSUTF8StringEncoding`.
pub(super) const STRING: (&CStr, &CStr, u64) =
    (c"NSString", c"initWithBytes:length:encoding:", 4);

/// The method of a menu item that sets its identifier, and the one that
/// answers it.
pub(super) const TAG: (&CStr, &CStr) = (c"setTag:", c"tag");

/// The method of an alert that sets its text.
pub(super) const TEXT: &CStr = c"setInformativeText:";

/// The workers of the owners of the controller: one.
pub(super) const THREADS: usize = 1;

/// The method of an event that answers its type.
pub(super) const TYPE: &CStr = c"type";

/// The working directory of the opener.
pub(super) const WORKING: &str = "/";
