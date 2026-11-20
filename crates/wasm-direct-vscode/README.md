# wasm-direct-vscode

The VS Code extension of Data Pond: the extension installs the controller
and controls it through a console rebuilt for VS Code, never the console
WebUI in a webview.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. Every rule of the extension lives here in Rust on
wasm-direct-core and wasm-direct-http, and the extension entry holds the
bindings of the VS Code API alone (its commands, the status bar item, the
side panel views, the title buttons, the question and the webview of the
dashboard of the extension), since VS Code takes an extension entry only in
JavaScript.

## What it does

- `install::Install`: the install of the controller that the user agrees to
  in the question of the extension, or asks for through the command
  `Data Pond: Install Controller`, one command for the install and the
  install again. `Install::run` runs the one install command of the console
  installation page for the machine (`curl -fL https://get.mobilex.kr | sh`
  through `/bin/sh` on Linux and macOS; on Windows the winget source of Data
  Pond, then its package with `--force`), each command one process of
  `builtins::process::spawn` of wasm-direct-core, awaited through
  `builtins::process::wait`.

- `status::Status`: the counts of the status bar item. `Status::read` asks
  `GET /v1/vpn/pairs`, `GET /v1/mounts` and `GET /v1/telemetry` of the local
  controller, a route served with its switch off reading as zero, each over
  one connection of `HttpClient` of wasm-direct-http, counts the drives of the
  JSON list through `IgnoredAny` of serde, so the count reads no field of a
  drive, and takes the remote desktop sessions of the console `Sample`;
  `Status::text` writes each count after its codicon,
  `$(device-desktop) 1 $(folder) 2`.
- `dashboard::Dashboard`: the dashboard of the extension, linked with the
  dashboard of the console through the same console `Document` of
  `GET /v1/workspace` of the local controller with its generation.
  `Dashboard::read` asks it at once, or with `after`, the generation of the
  page it shows, in `GET /v1/workspace?after=<generation>`, which the
  controller holds until its workspace moves past it, the same held request
  the dashboard of the console makes. `Dashboard::html` writes one
  card for each controller in the order of their names, with its platform
  and architecture, the cores and memory of its newest sample and each disk
  with a meter and its free bytes in the units of the console, a stopped
  controller dimmed; every text of the account is escaped, and the page
  holds zero scripts under its content security policy, every color from
  the theme of VS Code.
- The program `wasm-direct-vscode`, run by the extension entry: it prints
  the generation of the workspace on its first line and the counts of the
  local controller at `127.0.0.1:17832` after it, or with `--dashboard` the
  page of the dashboard after it, held with `--after <generation>`
  until the workspace moves past that generation, through the eDMA print of
  wasm-direct-core, in the windows subsystem on Windows, so it opens no
  console window; its command line goes through the Clap re-export of
  wasm-direct-core.
- The extension entry `extension.js` with its manifest `package.json`: on
  activation it runs the program and shows its counts in a status bar item,
  then holds the next reading with the generation of those counts, so a
  count that moves shows at once; a failed reading takes the item off the
  status bar and holds none until the window takes the focus again, and the
  end of VS Code ends the held reading; the item and the command
  `Data Pond: Open Dashboard` open the dashboard in a webview, drawn again
  each time the workspace of the controller changes while it stays visible:
  each reading after the first names the generation its page shows, the
  controller holds it until its workspace moves past it, a hidden panel
  holds none, and a reading that failed asks again once after one second,
  as the dashboard of the console reads; with nothing changing, the
  controller and the program wait at zero CPU.
  `hack/controller/package-vscode.sh` packs both with the program of one
  platform into the VSIX of that platform (`--target linux-x64` and the
  other VS Code platform names), the version of the release in both
  manifests.

## Why it stands as a crate

The extension is its own product beside the controller: it runs in VS Code
on the machine of the user, reaches the controller through its local routes
alone, and ships in the VSIX of each platform.

## Which parts of wasm-direct-core it carries out

The eDMA socket works of wasm-direct-core beneath `HttpClient`, the JSON
read of `BytesDeserialize::parse_json_bytes`, and the eDMA default runtime
as shipped for the cases.

## Principles kept

Zero std, zero locks and atomics, zero extern lines, dependencies of the
wasm-direct-core family, the console types of `wasm-direct-console` and
serde alone, consts in `consts.rs`, the code
style of wasm-direct-core; the extension shows its work in the virtual
machines alone.

## Case run

`cargo test -p wasm-direct-vscode --lib` runs the cases on the shipped eDMA
runtime: a controller that lists two drives and samples one remote desktop
session reads as `$(device-desktop) 1 $(folder) 2`; a workspace of two
controllers reads as two cards in the order of their names, the name with
HTML characters escaped, the sample and the disk in the units of the console
and the stopped one dimmed; and the address once no controller listens there
answers the fault of its connection in both. The linux-x64 VSIX runs in the VS Code of the Ubuntu virtual
machine and the win32-x64 VSIX in the VS Code of the Windows 11 virtual
machine, each beside a rebuilt controller: the extension activates on
`onStartupFinished` and its status bar item shows the text of the program.
The dashboard opened through the command palette holds one program on
`GET /v1/workspace?after=<generation>` while the workspace stays as it is,
the program and the controller at zero CPU, takes the next program at a
change of the workspace, and holds none once VS Code ends.
