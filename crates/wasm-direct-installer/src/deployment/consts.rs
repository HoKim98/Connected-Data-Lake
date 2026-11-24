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

/// The method of the read of the manifest of the releases.
pub(super) const GET: &str = "GET";

/// The switch of `ICACLS` ahead of the rights it grants.
pub(super) const GRANT: &str = "/grant";

/// The directory of the settings file and the log files of the controller,
/// the defaults of its `--settings` and `--logs`.
pub(super) const HOME: &str = "C:/Program Files/wasm-direct/Data Pond";

/// The host of the releases, whose manifest names the SHA-256 of the package.
pub(super) const HOST: &str = "get.mobilex.kr";

/// The program of Windows that grants an account rights on a directory.
pub(super) const ICACLS: &str = r"C:\Windows\System32\icacls.exe";

/// The kind of the row of the package in the manifest of the releases: the
/// MSIX package that the installer deploys.
pub(super) const KIND: &str = "wasm-direct-installer";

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

/// The path of the manifest of the releases on `HOST`.
pub(super) const MANIFEST: &str = "/downloads/manifest.json";

/// The apartment of the installer thread (RO_INIT_MULTITHREADED).
pub(super) const MULTITHREADED: i32 = 1;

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

/// The rights of `ICACLS` behind an account: the change of the directory and
/// of everything it comes to hold.
pub(super) const RIGHTS: &str = ":(OI)(CI)M";

/// The scheme ahead of the path of a package file.
pub(super) const SCHEME: &str = "file:///";

/// The milliseconds a program of Windows that the installer starts takes at
/// most to end: the shell handing the start of the application over, or
/// `TASKKILL` ending the processes of an image.
pub(super) const START: u32 = 30_000;

/// The program of Windows that ends the processes of an image.
pub(super) const TASKKILL: &str = r"C:\Windows\System32\taskkill.exe";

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
