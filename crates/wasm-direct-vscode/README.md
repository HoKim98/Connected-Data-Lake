Data Pond for Windows 11 and Linux provides a console designed for VS Code. The Data Pond side panel follows the console menu: Overview, Dashboards, Resources, Topology, Devices, Filesystems, Remote desktop and User settings, each with its own native rows. An extension-owned dashboard uses the VS Code theme and the controller's shared dashboard layout. The status bar shows VPN connections, remote desktop sessions and filesystem mounts; clicking it opens the dashboard. The side panel title holds the Open Console, Open Filesystems and Open Remote Desktops buttons.

The Command Palette provides:

- `Data Pond: Open Console`
- `Data Pond: Show Panel`
- `Data Pond: Open Filesystems`
- `Data Pond: Open Remote Desktops`
- `Data Pond: Install or Reinstall Controller`

When the controller is absent, a native VS Code prompt asks for installation consent. Declining persists the decision in VS Code and displays one message pointing to the installation command. The command supports both installation and reinstallation.

The extension controls the local controller only. The controller admits the console origin on its loopback listener as the signed-in local account, so the extension holds no sign-in of its own. Rust submits every controller request, FS-over-WebSocket queue and remote desktop stream through eDMA with that origin.

The Rust eDMA worker reads the published `.winget` manifest from `get.mobilex.kr` and downloads its Windows x64 installer into a temporary directory. Windows runs the installer with the manifest's silent switch and the requested elevation. The installer manages its package, required drivers, controller startup and connection-preserving reinstallation. The worker removes the download and temporary directory after installation.

On Linux the Rust eDMA worker downloads the one-line installer from `https://get.mobilex.kr` into a temporary directory and runs it through `pkexec /bin/sh`, so polkit asks for the desktop administrator consent and the installer resolves the distribution package and installs it through the native package manager. The worker removes the download and temporary directory after installation.

The filesystem provider opens controller files in VS Code editors. A dedicated Rust owner retains FS-over-WebSocket sessions and submits listing, reading, saving, copying, renaming and removal through eDMA queues. Directory actions add a filesystem to Explorer or mount it on the local controller; a mounted drive offers Open in Explorer and Unmount. Each remote desktop owns a VS Code panel and a Rust eDMA transport owner. The transparent Data Pond image supplies the extension and dashboard icons, and its single-color form supplies the activity bar icon.

The `console`, `filesystem` and `installer` Cargo features select the native console, filesystem owner and installation owner. `extension.js` binds the VS Code APIs; Rust forms the console rows, the status counts and the dashboard snapshot, and owns controller requests, media transport, asset reads, downloads and installer execution. The [VS Code Webview API](https://code.visualstudio.com/api/extension-guides/webview) supplies the extension's own dashboard and remote desktop surfaces.

Build the Windows native library with `cargo build --release --target x86_64-pc-windows-msvc -p wasm-direct-vscode --lib` and `-C target-feature=+crt-static`, and the Linux native library with `cargo build --release --target x86_64-unknown-linux-gnu -p wasm-direct-vscode --lib`. Package each with `hack/vscode/package.sh --native <LIBRARY> --target <win32-x64 | linux-x64> --staging <PATH> --output <VSIX>`.
