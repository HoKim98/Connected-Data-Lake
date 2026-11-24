//! The tray of the controller on the Linux desktop.

/// The menu item "About", its identifier.
pub(super) const ABOUT: i32 = 2;

/// The text of the About notification, the description of the package.
pub(super) const ABOUT_TEXT: &str = "Control your files, devices and remote desktops from the console at \
     https://console.mobilex.kr.";

/// The method of the menu that opens it.
pub(super) const ABOUT_TO_SHOW: &str = "AboutToShow";

/// The method of the message bus that adds a rule of the signals the
/// connection takes.
pub(super) const ADD_MATCH: &str = "AddMatch";

/// The type code of a boolean.
pub(super) const BOOLEAN: &str = "b";

/// The bus name and the interface of the message bus itself.
pub(super) const BUS: &str = "org.freedesktop.DBus";

/// The environment value of the address of the session bus.
pub(super) const BUS_ENV: &str = "DBUS_SESSION_BUS_ADDRESS";

/// The argument of the address of the session bus, `--tray-bus`.
pub(super) const BUS_ID: &str = "tray-bus";

/// The object path of the message bus itself.
pub(super) const BUS_PATH: &str = "/org/freedesktop/DBus";

/// The alignment of a variant, a signature and a byte.
pub(super) const BYTE: usize = 1;

/// The property of the root of the menu that shows its items as a menu.
pub(super) const CHILDREN: &str = "children-display";

/// The event of a click on a menu item.
pub(super) const CLICKED: &str = "clicked";

/// The process start of the console takes zero output files.
pub(super) const CLOSED: &str = "";

/// The switch of `systemd-run` that drops the unit of the opener at its end.
pub(super) const COLLECT: &str = "--collect";

/// The console, which "Open" shows in the browser of the desktop.
pub(super) const CONSOLE: &str = "https://console.mobilex.kr/";

/// The signature of a dictionary of properties.
pub(super) const DICTIONARY: &str = "a{sv}";

/// The result of a job of systemd that reached its goal.
pub(super) const DONE: &str = "done";

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_TRAY";

/// The method of the menu that hands it an event of a menu item.
pub(super) const EVENT: &str = "Event";

/// The time the About notification stays, the choice of the desktop.
pub(super) const EXPIRE: i32 = -1;

/// The method of the properties of an object that answers one of them.
pub(super) const GET: &str = "Get";

/// The method of the properties of an object that answers all of them.
pub(super) const GET_ALL: &str = "GetAll";

/// The method of the menu that answers the properties of its items.
pub(super) const GET_GROUP: &str = "GetGroupProperties";

/// The method of the menu that answers its layout.
pub(super) const GET_LAYOUT: &str = "GetLayout";

/// The signature of the properties of the menu items.
pub(super) const GROUP: &str = "a(ia{sv})";

/// The icon of the item and of the About notification in the icon theme.
pub(super) const ICON: &str = "data-pond";

/// The switch of the subsystem, `--tray`.
pub(super) const ID: &str = "tray";

/// The error of a call whose arguments stand out of its signature.
pub(super) const INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";

/// The object path of the item.
pub(super) const ITEM: &str = "/StatusNotifierItem";

/// The signature of the layout of one menu item.
pub(super) const ITEM_LAYOUT: &str = "(ia{sv}av)";

/// The properties of the item, each with its type code and its value.
pub(super) const ITEM_PROPERTIES: [(&str, &str, &str); 7] = [
    ("Category", STRING, "ApplicationStatus"),
    ("Id", STRING, ICON),
    ("Title", STRING, NAME),
    ("Status", STRING, "Active"),
    ("IconName", STRING, ICON),
    ("Menu", OBJECT, MENU),
    ("ItemIsMenu", BOOLEAN, TRUE),
];

/// The signal of systemd of the end of a job.
pub(super) const JOB_REMOVED: &str = "JobRemoved";

/// The rule of the system bus for the signal of the end of a job of
/// systemd.
pub(super) const JOBS: &str = "type='signal',sender='org.freedesktop.systemd1',interface='org.\
     freedesktop.systemd1.Manager',member='JobRemoved'";

/// The property of a menu item that holds its text.
pub(super) const LABEL: &str = "label";

/// The signature of the layout of the menu: its revision and its root.
pub(super) const LAYOUT: &str = "u(ia{sv}av)";

/// The switch of `systemd-run` that names the user manager of a user, its
/// text ahead of the user and after it.
pub(super) const MACHINE: (&str, &str) = ("--machine=", "@.host");

/// The rule of the message bus for the signal of a new owner of the name
/// of the watcher.
pub(super) const MATCH: &str = "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.\
     DBus',member='NameOwnerChanged',arg0='org.kde.StatusNotifierWatcher'";

/// The object path of the menu of the item.
pub(super) const MENU: &str = "/MenuBar";

/// The interface of the menu of the item.
pub(super) const MENU_INTERFACE: &str = "com.canonical.dbusmenu";

/// The menu items in their order, each with its identifier.
pub(super) const MENU_ITEMS: [(i32, &str); 3] =
    [(OPEN, "Open"), (ABOUT, "About"), (STOP, "Stop")];

/// The properties of the menu, each with its type code and its value.
pub(super) const MENU_PROPERTIES: [(&str, &str, &str); 3] = [
    ("Version", UINT32, "3"),
    ("TextDirection", STRING, "ltr"),
    ("Status", STRING, "normal"),
];

/// The name of the controller: the title of its item and the summary of
/// its About notification.
pub(super) const NAME: &str = "Data Pond";

/// The signature of a reply that carries nothing.
pub(super) const NOTHING: &str = "";

/// The bus name, the object path and the interface of the notifications
/// of the desktop.
pub(super) const NOTIFICATIONS: (&str, &str, &str) = (
    "org.freedesktop.Notifications",
    "/org/freedesktop/Notifications",
    "org.freedesktop.Notifications",
);

/// The method of the notifications of the desktop that shows one.
pub(super) const NOTIFY: &str = "Notify";

/// The signature of a notification: the application, the notification it
/// replaces, the icon, the summary, the body, the actions, the hints and
/// the time it stays.
pub(super) const NOTIFY_SIGNATURE: &str = "susssasa{sv}i";

/// The type code of an object path.
pub(super) const OBJECT: &str = "o";

/// The menu item "Open", its identifier.
pub(super) const OPEN: i32 = 1;

/// The program that shows the console in the browser of the desktop.
pub(super) const OPENER: &str = "/usr/bin/xdg-open";

/// The signal of the message bus of a new owner of a name.
pub(super) const OWNER_CHANGED: &str = "NameOwnerChanged";

/// The interface of the properties of an object.
pub(super) const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// The stops the pipe of the tray owner holds at once: its one stop.
pub(super) const QUEUE: i32 = 1;

/// The switch of `systemd-run` that drops its own output.
pub(super) const QUIET: &str = "--quiet";

/// The method of the watcher that takes an item.
pub(super) const REGISTER: &str = "RegisterStatusNotifierItem";

/// The notification the About notification replaces: none, so each one
/// stands new.
pub(super) const REPLACES: u32 = 0;

/// The revision of the layout of the menu, which stays as it is.
pub(super) const REVISION: u32 = 1;

/// The identifier of the root of the menu.
pub(super) const ROOT: i32 = 0;

/// The program that starts the opener in the user manager of the user of
/// the session bus.
pub(super) const RUNNER: &str = "/usr/bin/systemd-run";

/// The status of a process of wasm-direct-core that runs.
pub(super) const RUNNING: i32 = -1;

/// The address of the session bus of a user, its text ahead of the user
/// and after it.
pub(super) const SESSION: (&str, &str) = ("unix:path=/run/user/", "/bus");

/// The menu item "Stop", its identifier.
pub(super) const STOP: i32 = 3;

/// The type code of a string.
pub(super) const STRING: &str = "s";

/// The alignment of a structure and a dictionary entry.
pub(super) const STRUCTURE: usize = 8;

/// The value of `CHILDREN` of the root of the menu.
pub(super) const SUBMENU: &str = "submenu";

/// The method of systemd that hands the connection its signals.
pub(super) const SUBSCRIBE: &str = "Subscribe";

/// The address of the system bus.
pub(super) const SYSTEM: &str = "unix:path=/run/dbus/system_bus_socket";

/// The bus name, the object path and the interface of systemd.
pub(super) const SYSTEMD: (&str, &str, &str) = (
    "org.freedesktop.systemd1",
    "/org/freedesktop/systemd1",
    "org.freedesktop.systemd1.Manager",
);

/// The value of the one boolean property, true.
pub(super) const TRUE: &str = "true";

/// The type code of an unsigned 32-bit integer.
pub(super) const UINT32: &str = "u";

/// The unit of the user manager of a user, its text ahead of the user and
/// after it.
pub(super) const UNIT: (&str, &str) = ("user@", ".service");

/// The error of a method the tray holds nowhere.
pub(super) const UNKNOWN_METHOD: &str =
    "org.freedesktop.DBus.Error.UnknownMethod";

/// The error of a property the tray holds nowhere.
pub(super) const UNKNOWN_PROPERTY: &str =
    "org.freedesktop.DBus.Error.UnknownProperty";

/// The answer to the opening of the menu: its layout needs no update,
/// since it stays as it is.
pub(super) const UPDATE: bool = false;

/// The switch of `systemd-run` for the user manager.
pub(super) const USER: &str = "--user";

/// The directory of the runtime directories of the users, each named by
/// its user.
pub(super) const USERS: &str = "/run/user";

/// The type code of a variant.
pub(super) const VARIANT: &str = "v";

/// The bus name, the object path and the interface of the watcher of the
/// items of the desktop.
pub(super) const WATCHER: (&str, &str, &str) = (
    "org.kde.StatusNotifierWatcher",
    "/StatusNotifierWatcher",
    "org.kde.StatusNotifierWatcher",
);

/// The alignment of a 32-bit integer and a string.
pub(super) const WORD: usize = 4;

/// The working directory of the process start of the console.
pub(super) const WORKING: &str = "/";
