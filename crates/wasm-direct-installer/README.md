# wasm-direct-installer

The GUI-free installer of Data Pond on Windows. WinGet downloads one program, `wasm-direct-installer-windows-11-<arch>.exe`, and runs it with `--silent`; the program carries the MSIX package of the controller behind itself and deploys it through the package manager of Windows, so Windows owns the registration, the removal and the application data of Data Pond.

교시: "Windows 에서 무서명 MSIX 을 Winget 으로 설치하는 것이 원천 불가능하면, msix 대신 exe 설치 파일로 구성한다. 이 경우에도 관리 체계는 MSIX 와 동일하게 따르는 것을 원칙으로 한다, 즉 MSIX 가 아닐 뿐이다. GUI 도 없다."

## What this pull request brings

- `package::Package`: the payload of the installer program. `Package::open` reads the trailer at the end of the program file, then the release metadata that the trailer measures, then locates the payload that the metadata measures, each through one eDMA read of wasm-direct-core; `Package::write` writes the payload to a new file through one eDMA splice (`builtins::pipe::copy_piped`), with zero bytes passing through the memory of the process.

- `deployment::Deployment`: the package manager of Windows. `Deployment::open` enters the Windows Runtime and holds the package manager (`IPackageManager9`), the URI factory and the deployment options with `AllowUnsigned` and `DeferRegistrationWhenPackagesAreInUse`, so a package without a signature deploys and a package that the processes of a running controller hold registers once they end and answers registered all the same (DataPond-VM beside the 390 resident), so `Deployment::install` ends the controllers of the account ahead of its one deployment, since a deployment 0.4 s after their end still counts them running (DataPond-VM, release 400), and the package manager sets `ForceTargetAppShutdown` aside for a package that declares `uap17:UpdateWhileInUse` `defer` (Force update deferred by package, DataPond-VM, release 404), so the manifest of the package declares no `UpdateWhileInUse` and the options carry `ForceTargetAppShutdown` beside the deferred registration; `Deployment::add` starts `AddPackageByUriAsync` and awaits its end on one eDMA pipe read; `Deployment::install` reads the row of its package (kind `wasm-direct-installer`, platform `windows`, the architecture of the machine, format `msix`) from the manifest of the releases at `get.mobilex.kr` over one TLS connection (`Resolver` of wasm-direct-dns, `Response` and `Trust` of wasm-direct-tls), writes the payload of the running program beside it, reads it whole through one eDMA work and deploys it only when its SHA-256 (the `digest` of wasm-direct-core) equals that row, since the package manager checks no signature of an unsigned package; between that check and the deployment `taskkill /f /t /fi "USERNAME eq <user>" /im wasm-direct-controller.exe` for the account of `--user` (`USERNAME` through Clap), so the controllers of every other account keep running, started by the eDMA process start of wasm-direct-core, ends the running controller with the processes it started, which is the manual update the orders allow where the update of a running controller stands impossible; then it unlinks the payload, a payload cut short by a fault of its write too, makes `C:/Program Files/wasm-direct/Data Pond`, the directory of the settings file and the log files of the controller, through one recursive eDMA mkdir and grants the account of `--user` the change of what it holds through `icacls <directory> /grant <user>:(OI)(CI)M`, started by the eDMA process start of wasm-direct-core, since the controller runs at the integrity of the desktop user and ends at its start on a settings file in an absent directory (DataPond-VM, release 407), and once the package stands registered (`IsRegistered` of `IDeploymentResult2`; `ResourceBusy` into the log while another process still holds it) starts its application `DataPond` through the shell, `explorer.exe shell:AppsFolder\<family>!DataPond` started by the eDMA process start of wasm-direct-core, so the controller runs at the integrity of the desktop user with the switches of its manifest.
- `driver::Driver`: the drivers the package carries. `Driver::open` locates the directory of the deployed package, staged or registered, and `Driver::install` installs WinFsp from `winfsp.msi` through `MsiInstallProductW` of the Windows Installer with the user interface off, on one worker of `PoolBuilder` of wasm-direct-core since the Windows Installer holds the thread of the call, adds the TAP-Windows6 driver of `tap\OemVista.inf` to the driver store through `pnputil`, sets the inbound rules `DataPond` through `netsh` in place of every rule under that name, one of the network of the account (every program and protocol to addresses of `100.64.0.0/10`, every profile) and one of the endpoint of the VPN owner (UDP `51820` from every address, every profile), so each release the update owner starts from its temporary directory listens and binds with zero question of the firewall, and makes the interface `Data Pond` through copies of `tapctl.exe` and its `vcruntime140.dll` in the directory of the installer program while no interface carries that name, since Windows keeps a process outside the package from starting a program of the package directory, each program started and awaited through the eDMA process works of wasm-direct-core; WinGet runs the installer elevated (`ElevationRequirement: elevationRequired`), so the user takes no step beyond the one install.
- The program `wasm-direct-installer`: the `--silent` and `--log "<LOGPATH>"` switches of the WinGet manifest through the Clap of wasm-direct-core; a fault ends the program with its error and one line in the log file.

The program layout is the one `hack/controller/package-winget.sh` appends:

| Part | Bytes |
| --- | --- |
| The installer program | the build of this crate |
| The MSIX payload | `bytes` of the metadata |
| The release metadata | `{"bytes":…,"fullName":…,"source":…}` |
| The metadata length | 16 hexadecimal digits |
| The mark | `DataPondPackage!` |

## Why it stands as its own crate

The root Cargo.toml reaches the installer as `crates/wasm-direct-installer`, and WinGet runs it apart from the controller: the controller runs inside the package that this program deploys.

## What it carries out from wasm-direct-core

- `fs::File::open` and `File::read_buf` read the trailer and the metadata at their offsets, the form of `File::read` in `fs.rs`.
- `Package::write` takes the form of `File::copy_to` in `fs.rs` (open, splice, close, return), with the payload offset and length in place of the whole file.
- The metadata length is read with `u64::from_str_radix` and one fault for every malformed trailer, the form of `PciBusAddr::from_str` in `sys/bus/pci/addr.rs`.
- `serde::BytesDeserialize::parse_json_bytes` reads the metadata.
- The end of a deployment arrives on `builtins::pipe::pipe2` and `TypedRx::next`: the Windows Runtime calls the completion delegate on one of its own threads, the delegate writes the status byte into the sending end, and the installer thread waits in the eDMA read with zero CPU and zero blocking. The delegate makes the event of its write as it comes into being, so a machine out of events answers `OutOfMemory` before the operation holds the delegate.

## The os mod

`src/os/windows.rs` holds the items wasm-direct-core has no work for, each with its ground above it: the activation and string calls of the Windows Runtime (`runtimeobject.lib`), the tables of the deployment interfaces as the Windows SDK headers lay them out, the completion delegate with its one `WriteFile` kept off the completion port, `GetModuleFileNameW` for the path of the running program, `GetStagedPackagePathByFullName` for the directory of the deployed package, `ConvertInterfaceAliasToLuid` for the interface of the network of the account, and `MsiSetInternalUI` with `MsiInstallProductW` (`msi.lib`) for the WinFsp package, since msiexec.exe started through the quoted argument form of the process start of wasm-direct-core answers its usage dialog.

## Principles kept

Zero std, zero locks and atomics, zero extern lines outside `src/os`, dependencies of the wasm-direct-core family, the rebuilt wasm-direct-dns and wasm-direct-tls and serde alone, the eDMA default runtime as shipped for the cases too, consts in `consts.rs`, the code style of wasm-direct-core.

## Case run

`cargo test -p wasm-direct-installer --lib` runs the cases of `package` on the shipped eDMA runtime: a program with a payload above one 64 KiB splice is opened and its payload written and compared byte for byte; a program shorter than its trailer, a wrong mark, digits outside hexadecimal, a metadata length past the program and a payload length past the program each answer `InvalidData`. In DataPond-VM the cases of `deployment` run too: a file of no package answers the fault of the package manager, and a package file one byte apart from the SHA-256 of its row answers `InvalidData` before the package manager while the same file under its own SHA-256 reaches it.
