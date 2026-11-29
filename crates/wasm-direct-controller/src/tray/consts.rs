//! The tray of the controller.

/// The menu item "About", its identifier.
pub(super) const ABOUT: usize = 2;

/// The text of the About window, the description of the package.
pub(super) const ABOUT_TEXT: &str = "Data Pond\n\nControl your files, devices and remote desktops from the \
     console at https://console.mobilex.kr.";

/// The argument of the directory of the package that holds `ICON`,
/// `--tray-assets`, which the update owner of a packaged controller hands
/// the release that follows it from the temporary directory.
pub(super) const ASSETS_ID: &str = "tray-assets";

/// The separator of the path of the executable.
pub(super) const BACKSLASH: char = '\\';

/// The process start of the console takes zero output files.
pub(super) const CLOSED: &str = "";

/// The console, which "Open" shows in the browser of the desktop.
pub(super) const CONSOLE: &str = "https://console.mobilex.kr/";

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_TRAY";

/// The shell of Windows in its system directory, which opens the console
/// in the browser of the desktop.
pub(super) const EXPLORER: &str = "explorer.exe";

/// The flags of `GetModuleHandleExW` that name the engine library by an
/// address inside it and leave its count of loads as it stands:
/// `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` (4) and
/// `GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT` (2).
#[cfg(feature = "engine")]
pub(super) const HANDLE_FLAGS: u32 = 4 | 2;

/// The icon of the notification area beside the executable in its package,
/// one file for each size in `SIZES`, its size between this and `PNG`.
pub(super) const ICON: &str = "\\Assets\\Logo44.targetsize-";

/// The switch of the subsystem, `--tray`.
pub(super) const ID: &str = "tray";

/// The menu of the icon in its order, each item with its identifier.
pub(super) const MENU: [(usize, &str); 3] =
    [(OPEN, "Open"), (ABOUT, "About"), (STOP, "Stop")];

/// The name of the controller: the tip of its icon, the class and the
/// title of its window and the caption of its About window.
pub(super) const NAME: &str = "Data Pond";

/// The UTF-16 units the path of the executable takes at most.
pub(super) const NAME_UNITS: usize = 32_768;

/// The menu item "Open", its identifier.
pub(super) const OPEN: usize = 1;

/// The extension of each icon file.
pub(super) const PNG: &str = ".png";

/// The stops the pipe of the tray owner holds at once: its one stop.
pub(super) const QUEUE: i32 = 1;

/// The answers each reply pipe of the worker holds: its one answer.
pub(super) const REPLIES: i32 = 1;

/// The sizes of the icon files in the package, in pixels.
pub(super) const SIZES: [i32; 14] =
    [16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256];

/// The menu item "Stop", its identifier.
pub(super) const STOP: usize = 3;

/// The system directory of Windows where its environment value stands
/// absent.
pub(super) const SYSTEM: &str = "C:\\Windows";

/// The environment value that names the system directory of Windows.
pub(super) const SYSTEM_ENV: &str = "SystemRoot";

/// The argument of the system directory of Windows, `--tray-system-root`.
pub(super) const SYSTEM_ID: &str = "tray-system-root";

/// The registered message the taskbar broadcasts at its start.
pub(super) const TASKBAR: &str = "TaskbarCreated";

/// The worker threads of the tray owner: its one window thread.
pub(super) const THREADS: usize = 1;
