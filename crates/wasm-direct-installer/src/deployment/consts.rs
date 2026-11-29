use crate::os::windows::Guid;

/// The application of the package that the installer starts once the
/// package stands registered, the Id of its manifest.
pub(super) const APPLICATION: &str = "DataPond";

/// The folder of the shell that starts an application of a package by its
/// application user model ID.
pub(super) const APPS: &str = r"shell:AppsFolder\";

/// The processor architecture of the machine, chosen at build time, as the
/// rows of the manifest of the releases name it.
pub(super) const ARCH: &str = cfg_select! {
    target_arch = "aarch64" => "aarch64",
    target_arch = "x86_64" => "x86_64",
};

/// The bytes a response body of the download of a package holds at most:
/// 128 MiB, past the 68,209,245 bytes of the x86_64 package of release 445.
pub(super) const BODY: usize = 128 << 20;

/// The standard handle the shell takes, closed.
pub(super) const CLOSED: &str = "";

/// The status of an operation of the Windows Runtime that ends with its
/// answer (AsyncStatus Completed).
pub(super) const COMPLETED: u8 = 1;

/// The interfaces a completion answers: IUnknown, IAgileObject and
/// AsyncOperationWithProgressCompletedHandler<DeploymentResult,
/// DeploymentProgress> of windows.management.deployment.h.
pub(super) const COMPLETION_IDS: &[Guid] = &[
    Guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]),
    Guid(
        0x94ea_2b94,
        0xe9cc,
        0x49e0,
        [0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90],
    ),
    Guid(
        0x6e1c_7129,
        0x61e0,
        0x5d88,
        [0x9f, 0xd4, 0xf3, 0xce, 0x65, 0xa0, 0x57, 0x19],
    ),
];

/// The image of the controller, whose processes hold the package of the
/// release they run.
pub(super) const CONTROLLER: &str = "wasm-direct-controller.exe";

/// The switches of `SCHTASKS` ahead of the name of the task and ahead of the
/// file of its definition, which replaces the task of that name.
pub(super) const CREATE: [&str; 4] = ["/Create", "/F", "/TN", "/XML"];

/// The definition of a task of `TASKS` in six parts, ahead of the triggers,
/// of the account, of the program, of the switch, of the account again and
/// at the end: a hidden task of the desktop user at its highest run level
/// that runs the kept installer, in UTF-16 behind its byte order mark.
pub(super) const DEFINITION: [&str; 6] = [
    "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task \
     version=\"1.4\" \
     xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">",
    "<Principals><Principal id=\"Controller\"><UserId>",
    "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>\
     HighestAvailable</RunLevel></Principal></Principals><Settings>\
     <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\
     <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\
     <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><Enabled>\
     true</Enabled><Hidden>true</Hidden><ExecutionTimeLimit>PT1H\
     </ExecutionTimeLimit></Settings><Actions Context=\"Controller\">\
     <Exec><Command>",
    "</Command><Arguments>--",
    " --silent --user ",
    "</Arguments></Exec></Actions></Task>",
];

/// The switches of `SCHTASKS` ahead of the name of the task it removes.
pub(super) const DELETE: [&str; 3] = ["/Delete", "/F", "/TN"];

/// The switches of `TASKKILL` ahead of an image: every process of that image
/// ends at once with the processes it started.
pub(super) const ENDING: [&str; 3] = ["/f", "/t", "/im"];

/// The shell of Windows, which starts an application of a package at the
/// integrity of the desktop user.
pub(super) const EXPLORER: &str = r"C:\Windows\explorer.exe";

/// The extension of the payload file written beside the program.
pub(super) const EXTENSION: &str = ".msix";

/// The switch of `TASKKILL` ahead of the filter of the processes it ends.
pub(super) const FILTER: &str = "/fi";

/// The format of the row of the package in the manifest of the releases.
pub(super) const FORMAT: &str = "msix";

/// The format of the row of the installer in the manifest of the releases,
/// which each update keeps at `KEPT_PROGRAM`.
pub(super) const FORMAT_KEPT: &str = "exe";

/// The method of the read of the manifest of the releases.
pub(super) const GET: &str = "GET";

/// The switch of `ICACLS` ahead of the rights it grants.
pub(super) const GRANT: &str = "/grant";

/// The directory of the settings file and the log files of the controller,
/// the defaults of its `--settings` and `--logs`.
pub(super) const HOME: &str = "C:/Program Files/wasm-direct/Data Pond";

/// The host of the releases, whose manifest names the SHA-256 of the package.
pub(super) const HOST: &str = "get.mobilex.kr";

/// The scheme ahead of the host in the URL of a row of the manifest.
pub(super) const HTTPS: &str = "https://";

/// The program of Windows that grants an account rights on a directory.
pub(super) const ICACLS: &str = r"C:\Windows\System32\icacls.exe";

/// The directory of the kept installer under Program Files, which the
/// desktop user reads and never writes.
pub(super) const KEPT: &str = "C:/Program Files/wasm-direct/Update";

/// The installer of a later release, downloaded beside the kept one.
pub(super) const KEPT_DOWNLOAD: &str =
    "C:/Program Files/wasm-direct/Update/wasm-direct-installer.download";

/// The kept installer, which the task `TASK` runs.
pub(super) const KEPT_PROGRAM: &str =
    "C:/Program Files/wasm-direct/Update/wasm-direct-installer.exe";

/// The kept installer after its removal or its renewal, moved aside while it
/// runs and ended at the next start of Windows.
pub(super) const KEPT_REMOVED: &str =
    "C:/Program Files/wasm-direct/Update/wasm-direct-installer.removed";

/// The file of the definition of each task of `TASKS`, unlinked once
/// `SCHTASKS` registers it.
pub(super) const KEPT_TASK: &str =
    "C:/Program Files/wasm-direct/Update/DataPond-Update.xml";

/// The kind of the row of the package in the manifest of the releases: the
/// MSIX package that the installer deploys.
pub(super) const KIND: &str = "wasm-direct-installer";

/// The task of the desktop user at its least run level that starts the
/// application of the package through `EXPLORER`.
pub(super) const LAUNCH: &str = "DataPond-Start";

/// The definition of the task `LAUNCH` in four parts, ahead of the account,
/// of the program, of its argument and at the end: a hidden task of the
/// interactive token of the desktop user at its least run level, in UTF-16
/// behind its byte order mark.
pub(super) const LAUNCH_DEFINITION: [&str; 4] = [
    "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task \
     version=\"1.4\" \
     xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
     <Principals><Principal id=\"Controller\"><UserId>",
    "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>\
     LeastPrivilege</RunLevel></Principal></Principals><Settings>\
     <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>\
     <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\
     <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><Enabled>\
     true</Enabled><Hidden>true</Hidden><ExecutionTimeLimit>PT1M\
     </ExecutionTimeLimit></Settings><Actions Context=\"Controller\">\
     <Exec><Command>",
    "</Command><Arguments>",
    "</Arguments></Exec></Actions></Task>",
];

/// The file of the definition of the task `LAUNCH`, unlinked once
/// `SCHTASKS` registers it.
pub(super) const LAUNCH_TASK: &str =
    "C:/Program Files/wasm-direct/Update/DataPond-Start.xml";

/// The header of the place a `307` of the release deployment names.
pub(super) const LOCATION: &str = "location";

/// The class of the package manager of Windows.
pub(super) const MANAGER: &str = "Windows.Management.Deployment.PackageManager";

/// The interface of the package manager that takes the options of one
/// deployment (IPackageManager9).
pub(super) const MANAGER_ID: Guid = Guid(
    0x1aa7_9035,
    0xcc71,
    0x4b2e,
    [0x80, 0xa6, 0xc7, 0x04, 0x1d, 0x85, 0x79, 0xa7],
);

/// The path of the manifest of the installer rows of the releases on `HOST`,
/// a JSON document of its own beside the manifest the update owners of the
/// installed controllers read, so every update owner crosses to a release
/// that carries these rows.
pub(super) const MANIFEST: &str = "/downloads/installer.json";

/// The apartment of the installer thread (RO_INIT_MULTITHREADED).
pub(super) const MULTITHREADED: i32 = 1;

/// The status of a response that carries the bytes of a package.
pub(super) const OK: u16 = 200;

/// The class of the options of one deployment.
pub(super) const OPTIONS: &str =
    "Windows.Management.Deployment.AddPackageOptions";

/// The interface of the options of one deployment (IAddPackageOptions).
pub(super) const OPTIONS_ID: Guid = Guid(
    0x05ce_e018,
    0xf68f,
    0x422b,
    [0x95, 0xa4, 0x66, 0x67, 0x9e, 0xc7, 0x7f, 0xc0],
);

/// The filter of `TASKKILL` ahead of an account: the processes that account
/// runs, whose package the deployment of that account registers.
pub(super) const OWNER: &str = "USERNAME eq ";

/// The platform of the row of the package in the manifest of the releases.
pub(super) const PLATFORM: &str = "windows";

/// The port of the TLS connection to `HOST`.
pub(super) const PORT: u16 = 443;

/// The longest path of the program in UTF-16 units: the 32,767 units of a
/// long path of Windows with its NUL.
pub(super) const PROGRAM: usize = 32_768;

/// The interface of the result of a deployment that answers whether the
/// package stands registered (IDeploymentResult2).
pub(super) const RESULT_ID: Guid = Guid(
    0xfc0e_715c,
    0x5a01,
    0x4bd7,
    [0xbc, 0xf1, 0x38, 0x1c, 0x8c, 0x82, 0xe0, 0x4a],
);

/// The task of the desktop user that the removal of a package of the
/// machine starts, whose kept installer ends `TASKS` and itself once the
/// package of Data Pond leaves the account.
pub(super) const REMOVAL: &str = "DataPond-Removal";

/// The interface of the package manager that removes a package with its
/// options (IPackageManager2).
pub(super) const REMOVAL_ID: Guid = Guid(
    0xf7aa_d08d,
    0x0840,
    0x46f2,
    [0xb5, 0xd8, 0xca, 0xd4, 0x76, 0x93, 0xa0, 0x95],
);

/// The rights of `ICACLS` behind an account: the change of the directory and
/// of everything it comes to hold.
pub(super) const RIGHTS: &str = ":(OI)(CI)M";

/// The switches of `SCHTASKS` ahead of the name of the task it runs at once.
pub(super) const RUN: [&str; 2] = ["/Run", "/TN"];

/// The scheme ahead of the path of a package file.
pub(super) const SCHEME: &str = "file:///";

/// The program of Windows that registers a task of the task scheduler.
pub(super) const SCHTASKS: &str = r"C:\Windows\System32\schtasks.exe";

/// The directory where Windows keeps the files of each staged or registered
/// package, one directory named after the full name of each.
pub(super) const STAGED: &str = "C:/Program Files/WindowsApps";

/// The milliseconds a program of Windows that the installer starts takes at
/// most to end: the shell handing the start of the application over, or
/// `TASKKILL` ending the processes of an image; 120 s, the longest single
/// wait that ends with its process (ladder 451), past the more than 30 s a
/// program of Windows takes to start in DataPond-ARM (release 455).
pub(super) const START: u32 = 120_000;

/// The stage of an install that deploys the package.
pub(super) const STEP_DEPLOY: &str = "deploy";

/// The stage of an install that installs the drivers of the package.
pub(super) const STEP_DRIVERS: &str = "drivers";

/// The stage of an install that makes the directory of the settings.
pub(super) const STEP_HOME: &str = "home";

/// The stage of an install that keeps the installer with its tasks.
pub(super) const STEP_KEEP: &str = "keep";

/// The stage of an install that reads the payload of the program.
pub(super) const STEP_PAYLOAD: &str = "payload";

/// The stage of an install that reads the row of the package.
pub(super) const STEP_ROW: &str = "row";

/// The stage of an install that starts the application of the package.
pub(super) const STEP_START: &str = "start";

/// The stage of an install that unlinks the payload beside the program.
pub(super) const STEP_UNLINK: &str = "unlink";

/// The task of the desktop user that deploys the package of each later
/// release through the kept installer, which the update owner of a
/// controller run from its temporary directory starts.
pub(super) const TASK: &str = "DataPond-Update";

/// The program of Windows that ends the processes of an image.
pub(super) const TASKKILL: &str = r"C:\Windows\System32\taskkill.exe";

/// The tasks the installer keeps, each with the switch of the kept installer
/// it runs and its triggers: `TASK` started by the update owner, `REMOVAL`
/// at each removal of a package of the machine.
pub(super) const TASKS: [(&str, &str, &str); 2] =
    [(TASK, "update", ""), (REMOVAL, "removed", TRIGGER)];

/// The status of a response that names the place of the bytes of a package
/// on the same host.
pub(super) const TEMPORARY_REDIRECT: u16 = 307;

/// The trigger of the task `REMOVAL`: the event 400 of the deployment server
/// of packages whose operation is 2, which Windows writes at the end of each
/// removal of a package and at no update (DataPond-VM, question 515).
pub(super) const TRIGGER: &str = "<Triggers><EventTrigger><Enabled>true\
     </Enabled><Subscription>&lt;QueryList&gt;&lt;Query Id=\"0\" \
     Path=\"Microsoft-Windows-AppXDeploymentServer/Operational\"&gt;\
     &lt;Select Path=\"Microsoft-Windows-AppXDeploymentServer/Operational\"\
     &gt;*[System[EventID=400] and EventData[Data[@Name=\
     'DeploymentOperation']=2]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList\
     &gt;</Subscription></EventTrigger></Triggers>";

/// The class of a URI.
pub(super) const URI: &str = "Windows.Foundation.Uri";

/// The factory interface of a URI (IUriRuntimeClassFactory).
pub(super) const URI_ID: Guid = Guid(
    0x44a9_796f,
    0x723e,
    0x4fdf,
    [0xa2, 0x18, 0x03, 0x3e, 0x75, 0xb0, 0xc0, 0x84],
);

/// The working directory of the shell.
pub(super) const WORKING: &str = r"C:\";
