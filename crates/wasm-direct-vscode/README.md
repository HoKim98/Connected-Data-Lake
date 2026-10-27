Data Pond for Windows opens `console.mobilex.kr` in the VS Code integrated browser. The Data Pond sidebar, status bar, and editor toolbar reuse the console tab. The site keeps its HTTPS origin, login and direct connection to the Windows controller.

The Command Palette provides:

- `Data Pond: Open Console`
- `Data Pond: Show Panel`
- `Data Pond: Install or Reinstall Controller`

When the controller is absent, a native VS Code prompt asks for installation consent. Declining persists the decision in VS Code and displays one message pointing to the installation command. The command supports both installation and reinstallation.

The Rust eDMA worker downloads the published package from `get.mobilex.kr`, then deploys the local MSIX through Windows `AllowUnsigned`. Reinstallation defers package registration while the existing controller owns live connections. First installation activates the packaged application through eDMA process submission.

The `console` and `installer` Cargo features separate the UI and installation owner. `extension.js` binds the VS Code UI APIs; Rust owns controller discovery, downloads, and package deployment. The transparent Data Pond image supplies the extension, sidebar, and command icons.

Build the Windows native library and package it with `hack/vscode/package.sh --native <DLL> --staging <PATH> --output <VSIX>`.

Remaining work: actual Windows VS Code console login, command and panel operation, installation consent, persisted rejection, and Chrome headless screen review.
