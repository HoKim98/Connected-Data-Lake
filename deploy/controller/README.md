# Controller packages

Package builders read the repository's ignored `.env`. Existing environment
variables take precedence. `--env-file` selects a different private file.
Use [.env.example](../../.env.example) for variable names without deployment
values. Package identity, publisher and contact values belong in that private
file or the CI secret environment.

| Variable | Consumer |
| --- | --- |
| `WASM_DIRECT_MSIX_IDENTITY` | Windows package Identity Name |
| `WASM_DIRECT_MSIX_PUBLISHER` | Windows package Identity Publisher |
| `WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME` | Windows publisher display name |
| `WASM_DIRECT_PACKAGE_MAINTAINER` | Linux package maintainer |
| `WASM_DIRECT_MACOS_IDENTIFIER` | macOS package and launch daemon identifier |
| `WASM_DIRECT_MACOS_SIGNING_IDENTITY` | Installed Developer ID Installer identity |
| `WASM_DIRECT_CONSOLE_ORIGIN` | Package homepage |
| `WASM_DIRECT_RELEASE_ORIGIN` | Installer catalog and binary download origin |
| `WASM_DIRECT_SUPPORT_EMAIL` | Private Store submission contact |

[Windows packaging](windows/README.md) uses the installed Windows SDK.
[Linux payload assembly](../../hack/controller/package-linux.sh) includes the
controller, filesystem driver, installed runtime and system service.
[Native packaging](../../hack/controller/package-unix.sh) produces the selected
distribution format or a macOS Installer package from a complete local payload.
[Publication](../../hack/controller/publish.sh) renders the single POSIX
[installer](../../hack/controller/install.sh) and the package catalog.

Keep build output under the configured Cargo target directory. Package metadata
necessarily contains its publisher and identity; `.env` exclusion prevents those
inputs from being committed, not from appearing in the distributed package.
The `.env` file itself is never copied into a package or public image.
