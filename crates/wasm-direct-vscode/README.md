Data Pond for Windows 11 provides a console designed for VS Code. Native sidebar views contain dashboards, filesystems, remote desktops, resources, topology, devices and the account. An extension-owned dashboard uses the VS Code theme and the controller's shared dashboard layout. The status bar shows VPN connections, remote desktop sessions and filesystem mounts; clicking it opens the dashboard.

The Command Palette provides:

- `Data Pond: Open Console`
- `Data Pond: Show Panel`
- `Data Pond: Sign In`
- `Data Pond: Open Filesystems`
- `Data Pond: Open Remote Desktops`
- `Data Pond: Install or Reinstall Controller`

When the controller is absent, a native VS Code prompt asks for installation consent. Declining persists the decision in VS Code and displays one message pointing to the installation command. The command supports both installation and reinstallation.

The Rust eDMA worker reads the published `.winget` manifest from `get.mobilex.kr` and downloads its Windows x64 installer into a temporary directory. Windows runs the installer with the manifest's silent switch and the requested elevation. The installer manages its package, required drivers, controller startup and connection-preserving reinstallation. The worker removes the download and temporary directory after installation.

The filesystem provider opens controller files in VS Code editors. A dedicated Rust owner retains FS-over-WebSocket sessions and submits listing, reading, saving, copying, renaming and removal through eDMA queues. Directory actions add a filesystem to Explorer or mount it on the local controller. Each remote desktop owns a VS Code panel and a Rust eDMA transport owner. Dashboard and file navigation preserve its stream. The transparent Data Pond image supplies the extension, sidebar, and command icons.

Login uses the registered `data-pond-vscode` public OpenID Connect client described by `identity.json`, a PKCE authorization code and a loopback callback on a Windows-allocated port. An eDMA owner reads the bound address. The client targets the existing controller audience; the controller authenticates the account. VS Code SecretStorage holds the session. The [Keycloak administration guide](https://www.keycloak.org/docs/latest/server_admin/) describes public clients, PKCE and audience mappers.

The `console`, `filesystem` and `installer` Cargo features select the native console, filesystem owner and installation owner. `extension.js` binds the VS Code APIs; Rust owns controller requests, authentication transport, media transport, asset reads, downloads and installer execution. The [VS Code Webview API](https://code.visualstudio.com/api/extension-guides/webview) supplies the extension's own dashboard and remote desktop surfaces.

Build the Windows native library with `cargo build --release --target x86_64-pc-windows-msvc -p wasm-direct-vscode --lib`. Package it with `hack/vscode/package.sh --native <DLL> --staging <PATH> --output <VSIX>`.

Remaining work: controller absence, installation consent, persisted rejection, a single decline notice and automatic credential renewal through Chrome headless console execution.
