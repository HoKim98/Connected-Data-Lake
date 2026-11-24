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
| `WASM_DIRECT_MACOS_IDENTIFIER` | macOS package, launch daemon and code signing identifier |
| `WASM_DIRECT_MACOS_SIGNING_IDENTITY` | macOS code signing identity (SHA-1 or name) |
| `WASM_DIRECT_MACOS_SIGNING_KEYCHAIN` | macOS keychain holding the code signing identity |
| `WASM_DIRECT_MACOS_SIGNING_PASSWORD` | Password that unlocks the macOS signing keychain |
| `WASM_DIRECT_CONSOLE_ORIGIN` | Package homepage |
| `WASM_DIRECT_RELEASE_ORIGIN` | Installer catalog and binary download origin |
| `WASM_DIRECT_SUPPORT_EMAIL` | Private Store submission contact |

[Windows packaging](windows/README.md) uses the installed Windows SDK.
[Linux payload assembly](../../hack/controller/package-linux.sh) includes the
controller, filesystem and NVMe drivers, installed runtime and boot service. Select
`--distribution`, `--release`, `--format` and `--dependencies` together with a
payload built for that distribution. The dependency input contains native
runtime package names. Debian and RPM builders also inspect ELF dependencies.
Alpine selects OpenRC; Debian, RPM and Arch packages select systemd.
The binary directory includes `kubectl`. The runtime root supplies its license
under `opt/wasm-direct/licenses/kubectl/LICENSE` alongside the GStreamer licenses.
The `package-tools` stage in `Containerfile.controller-runtime` provides the
matching Ubuntu libraries and ELF dependency metadata for package assembly.
[Native packaging](../../hack/controller/package-unix.sh) produces the selected
distribution format or a macOS Installer package from a complete local payload.
The macOS package contains the native controller, configuration template and
launchd job with the launch agent that hands the controller into the session of
each login. The unsigned package and its Homebrew cask are generated together.
Homebrew installs GStreamer and its official dependencies, installs the package,
and owns package removal. The installation hook starts the existing launchd job
and preserves a resident configuration across package replacement.
[macOS payload assembly](../../hack/controller/package-macos.sh) accepts the native
controller through `--bin`, the public configuration through `--configuration`,
and optional prebuilt native libraries through `--runtime-root`. Supply `--arch`,
`--release`, `--version` and `--out` to produce the matching package and cask.
[Publication](../../hack/controller/publish.sh) renders the single POSIX
[installer](../../hack/controller/install.sh) and the package catalog. Its
`--releases` argument supplies the controller release files and manifests.
`--importer` argument selects the build host's native controller executable.
The `store-import` command places the release, every installer and `installers.tsv` in
`public/releases`; `public/install/controller.sh` supplies the installer.
[The SCRATCH release image](../Containerfile.controller-releases) copies this
complete `public/` tree into its image volume.

Keep build output under repository-relative `target/`. Package metadata carries
the publisher and identity required by the operating system. Private input
values belong in the ignored `.env`; generated packages and their build logs
belong under `target/`. Package file lists select the required runtime files.

The public catalog uses seven tab-separated columns: platform, distribution,
release, architecture, format, content checksum and package file name.
Windows uses `msix` for direct installation and `winget` for the single-file
WinGet manifest that points to the same unsigned MSIX. Each catalog entry
requires a completed package in
`installers/<platform>/<distribution>/<release>/<arch>/<format>/`.
