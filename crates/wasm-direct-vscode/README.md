Data Pond for Windows 11 provides a console designed for VS Code. Native sidebar views contain dashboards, filesystems, remote desktops, resources, topology, devices and the account. An extension-owned dashboard uses the VS Code theme and the controller's shared dashboard layout. The status bar shows VPN connections, remote desktop sessions and filesystem mounts; clicking it opens the dashboard.

The Command Palette provides:

- `Data Pond: Open Console`
- `Data Pond: Show Panel`
- `Data Pond: Sign In`
- `Data Pond: Open Filesystems`
- `Data Pond: Open Remote Desktops`
- `Data Pond: Install or Reinstall Controller`

When the controller is absent, a native VS Code prompt asks for installation consent. Declining persists the decision in VS Code and displays one message pointing to the installation command. The command supports both installation and reinstallation.

The Rust eDMA worker reads the published `.winget` manifest from `get.mobilex.kr` and downloads its Windows x64 MSIX into a temporary directory. Windows elevates the bundled installation helper and deploys the local MSIX through [AllowUnsigned](https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package). The worker removes the download and temporary directory after deployment. Reinstallation defers package registration while the existing controller owns live connections. First installation activates the packaged application through eDMA process submission.

The filesystem provider opens controller files in VS Code editors. A dedicated Rust owner retains FS-over-WebSocket sessions and submits listing, reading, saving, copying, renaming and removal through eDMA queues. Directory actions add a filesystem to Explorer or mount it on the local controller. Each remote desktop owns a VS Code panel and a Rust eDMA transport owner. Dashboard and file navigation preserve its stream. The transparent Data Pond image supplies the extension, sidebar, and command icons.

Login uses the public OpenID Connect client described by `identity.json`, a PKCE authorization code and a loopback callback. The client targets the existing controller audience; the controller authenticates the account. VS Code SecretStorage holds the session. The [Keycloak administration guide](https://www.keycloak.org/docs/latest/server_admin/) describes public clients, PKCE and audience mappers.

The `console`, `filesystem` and `installer` Cargo features select the native console, filesystem owner and installation owner. The `installer-helper` feature builds the Windows deployment executable. `extension.js` binds the VS Code APIs; Rust owns controller requests, authentication transport, media transport, asset reads, downloads and package deployment. The [VS Code Webview API](https://code.visualstudio.com/api/extension-guides/webview) supplies the extension's own dashboard and remote desktop surfaces.

Build the Windows native library with `cargo build --release --target x86_64-pc-windows-msvc -p wasm-direct-vscode --lib`. Build the installation helper with `cargo rustc --release --target x86_64-pc-windows-msvc -p wasm-direct-vscode --no-default-features --features installer-helper --bin data-pond-install -- -C target-feature=+crt-static`. Package them with `hack/vscode/package.sh --native <DLL> --installer <EXE> --staging <PATH> --output <VSIX>`.

Remaining work: public identity client registration, actual Windows VS Code login, shared dashboard editing, filesystem editor operations, remote desktop playback, command and panel operation, installation consent, elevated package deployment, persisted rejection and Chrome headless screen review.
