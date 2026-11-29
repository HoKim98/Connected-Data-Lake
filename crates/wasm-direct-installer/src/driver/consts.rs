/// The name of the interface of the network of the account, the name the
/// VPN owner of the controller opens.
pub(super) const ADAPTER: &str = "Data Pond";

/// The switches of pnputil around the information file of a driver: the
/// driver joins the driver store and installs on every device it fits.
pub(super) const ADDING: [&str; 2] = ["/add-driver", "/install"];

/// The arguments of netsh that add the inbound rule of the network of the
/// account: every program and protocol to addresses of the network on every
/// profile, the rule the firewall needs to hand the packets the VPN owner
/// writes into the interface to the programs of the machine, and under which
/// each release the update owner starts listens on its address of the
/// network with zero question of the firewall.
pub(super) const ALLOW: [&str; 10] = [
    "advfirewall",
    "firewall",
    "add",
    "rule",
    NAME,
    "dir=in",
    "action=allow",
    "protocol=any",
    "profile=any",
    "localip=100.64.0.0/10",
];

/// The standard handle each program of a driver takes, closed.
pub(super) const CLOSED: &str = "";

/// The files of the package that start outside it to make the interface of
/// the network of the account: tapctl and the runtime it loads beside it.
pub(super) const COPIES: [&str; 2] = [TAPCTL, RUNTIME];

/// The arguments of tapctl that make the interface of the network of the
/// account: one device of the TAP-Windows6 driver under its name.
pub(super) const CREATING: [&str; 5] =
    ["create", "--hwid", HARDWARE, "--name", ADAPTER];

/// The arguments of netsh that delete the inbound rules under the name of
/// the network of the account, ending in 0 while a rule carried that name.
pub(super) const DELETE: [&str; 5] =
    ["advfirewall", "firewall", "delete", "rule", NAME];

/// The information file of the TAP-Windows6 driver inside the package.
pub(super) const DRIVER: &str = r"tap\OemVista.inf";

/// The arguments of netsh that add the inbound rule of the endpoint of the
/// VPN owner: UDP datagrams to the port of WireGuard from every address on
/// every profile, so each release the update owner starts binds the endpoint
/// with zero question of the firewall.
pub(super) const ENDPOINT: [&str; 10] = [
    "advfirewall",
    "firewall",
    "add",
    "rule",
    NAME,
    "dir=in",
    "action=allow",
    "protocol=UDP",
    "localport=51820",
    "profile=any",
];

/// The hardware ID of a device of the TAP-Windows6 driver.
pub(super) const HARDWARE: &str = r"root\tap0901";

/// The exit codes of a program or a Windows Installer package that installs
/// a driver: success (ERROR_SUCCESS), the driver already in the store with
/// every device on it (ERROR_NO_MORE_ITEMS, the answer of pnputil in
/// DataPond-VM) and a restart that ends the installation
/// (ERROR_SUCCESS_REBOOT_REQUIRED).
pub(super) const INSTALLED: [i32; 3] = [0, 259, 3010];

/// The arguments of netsh that give the IPv4 interface of the network of the
/// account the MTU of the VPN owner (`MTU` of the vpn mod of the controller,
/// 1420 bytes) in its stored configuration, which the limited token of the
/// resident leaves unchanged (Data Pond at 1500 in DataPond-VM).
pub(super) const MTU: [&str; 7] = [
    "interface",
    "ipv4",
    "set",
    "subinterface",
    ADAPTER,
    "mtu=1420",
    "store=persistent",
];

/// The name of the inbound rule of the network of the account, one argument
/// of netsh free of spaces for the quoted process start of wasm-direct-core.
pub(super) const NAME: &str = "name=DataPond";

/// The program of Windows that sets the rules of its firewall.
pub(super) const NETSH: &str = r"C:\Windows\System32\netsh.exe";

/// The UTF-16 units of the longest path of a package.
pub(super) const PATH: usize = 32_768;

/// The program of Windows that adds a driver to the driver store.
pub(super) const PNPUTIL: &str = r"C:\Windows\System32\pnputil.exe";

/// The replies the worker of the WinFsp install hands back: the one code
/// its installation ends in.
pub(super) const REPLIES: i32 = 1;

/// The status `builtins::process::status` of wasm-direct-core answers while
/// its process runs.
pub(super) const RUNNING: i32 = -1;

/// The entries of a listing of a directory on Windows that name the
/// directory itself and its parent (FindFirstFileW, the listing of
/// `builtins::fs_stream::listdir`).
pub(super) const DOTS: [&str; 2] = [".", ".."];

/// The directory of the GStreamer runtime of the package below its root,
/// where the capture of the controller starts its pipelines
/// (package-windows.sh `mapped_file`).
pub(super) const GSTREAMER: &str = r"VFS\ProgramFilesX64\gstreamer";

/// The C runtime of the package that tapctl loads from its own directory.
pub(super) const RUNTIME: &str = "vcruntime140.dll";

/// The program inside the package that makes a device of the TAP-Windows6
/// driver under a name.
pub(super) const TAPCTL: &str = "tapctl.exe";

/// The local threads of the pool of the WinFsp install: the one worker the
/// Windows Installer holds through the installation.
pub(super) const THREADS: usize = 1;

/// The limit in milliseconds of one process wait of wasm-direct-core on a
/// program that installs a driver: a wait ends 120_000 and answers
/// `ResourceBusy` for 210_000 and 420_000 (DataPond-VM, ladder 451).
pub(super) const WAIT: u32 = 120_000;

/// The process waits of `WAIT` a program that installs a driver takes at
/// most: 600 s, four times the 140 s the device installation of the first
/// interface through tapctl takes in DataPond-ARM (setupapi.dev.log,
/// release 410).
pub(super) const WAITS: usize = 5;

/// The Windows Installer package of WinFsp inside the package.
pub(super) const WINFSP: &str = "winfsp.msi";

/// The working directory of each program of a driver.
pub(super) const WORKING: &str = r"C:\";
