# Windows MSIX and WinGet packages

교시: "MSIX 파일을 통한 설치는 그대로 진행하고, winget 패키지 설치가 추가되었다. winget 패키지는 vscode extension 등에서 자동 설치할 때 사용한다."

교시: "Windows 에서 무서명 MSIX 을 Winget 으로 설치하는 것이 원천 불가능하면, msix 대신 exe 설치 파일로 구성한다. 이 경우에도 관리 체계는 MSIX 와 동일하게 따르는 것을 원칙으로 한다, 즉 MSIX 가 아닐 뿐이다. GUI 도 없다. MSIX 파일 생성 코드는 훗날 Windows Store 등록 가능성을 위해 유지한다."

WinGet installs a GUI-free unsigned Rust EXE from the separate [wasm-direct-installer crate](../../../crates/wasm-direct-installer/) through `get.mobilex.kr`. The EXE contains the package and deploys it through Microsoft's elevated `AllowUnsigned` API. Windows owns application registration, uninstall and per-user application data. MSIX generation remains available for Store submission.

The [inactive Windows build](../../../hack/controller/build-inactive-windows.sh) links the controller entrypoint with supplied compiled dependencies and an empty controller feature set. Pair that executable with the installer's `controller-inactive` feature and [inactive package manifest](msix/InactiveAppxManifest.xml). This package starts the controller with an empty argument list and installs no subsystem drivers; the controller waits on its eDMA queue. The regular installer and package manifest retain their existing subsystem selection.

## 패키지 작성

패키징은 기존 WSL 빌드 콘솔에서 [POSIX 셸 스크립트](../../../hack/controller/package-windows.sh)로 실행합니다. 기존 빌드 target 아래의 소스와 스테이징 폴더를 지정합니다. Partner Center 발급값은 저장소와 컨테이너 빌드 문맥에서 제외되는 루트 `.env`의 `WASM_DIRECT_MSIX_IDENTITY`, `WASM_DIRECT_MSIX_PUBLISHER`, `WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME`에 설정합니다. 스크립트가 `.env`를 읽으며, 이미 설정된 환경변수가 우선합니다. 다른 비공개 파일은 `--env-file`로 지정합니다. 경로는 WSL의 POSIX 경로로 입력합니다.

```sh
sh hack/controller/package-windows.sh \
  --source "target/controller-build/downloads" \
  --runtime "target/controller-build/gstreamer-runtime" \
  --crt "target/controller-build/Microsoft.VC143.CRT" \
  --bootstrap "target/x86_64-pc-windows-msvc/release/wasm-direct-installer.exe" \
  --staging "target/controller-build/msix-content" \
  --output "target/controller-build/downloads/wasm-direct-installer-windows-11-x86_64.msix" \
  --makeappx "/mnt/c/Program Files (x86)/Windows Kits/10/bin/10.0.26100.0/x64/makeappx.exe" \
  --version "<빌드의 증가하는 4자리 버전>"
```

The script uses `jq`, `sha256sum`, `iconv`, `openssl`, `base32`, `wslpath` and Windows SDK MakeAppx. It builds `wasm-direct-installer-windows-11-x86_64.msix`, its `installers.tsv` entry and `controller-windows.json` containing the package identity, download URL and checksum. With `--bootstrap`, it also produces the matching WinGet EXE, manifest and REST metadata from that MSIX and release identity. `--runtime` and `--crt` supply the complete local runtime. `--log` selects MakeAppx's build log.

Unsigned packaging appends Microsoft's unsigned publisher OID to the supplied publisher when needed. Package updates retain the installed application's name and publisher identity.

[WinGet packaging](../../../hack/controller/package-winget.sh) appends the MSIX payload to the Rust installer and emits its `.winget` manifest. The package version and family come from the release metadata's `fullName`, so the WinGet catalog follows the package identity published by `get.mobilex.kr`. The manifest declares `InstallerType: exe`, administrator elevation and silent switches. `--origin` selects the download origin. The installer extracts its package into a temporary directory and removes that directory after deployment.

```sh
sh hack/controller/icon-windows.sh --output target/controller-build/icons
export WASM_DIRECT_WINDOWS_ICON="$PWD/target/controller-build/icons/data-pond.res"
cargo rustc --release --target x86_64-pc-windows-msvc -p wasm-direct-installer \
  -- -C target-feature=+crt-static
sh hack/controller/package-winget.sh \
  --bootstrap target/x86_64-pc-windows-msvc/release/wasm-direct-installer.exe \
  --package target/controller-build/downloads/wasm-direct-installer-windows-11-x86_64.msix \
  --release target/controller-build/downloads/controller-windows.json \
  --output target/controller-build/downloads/wasm-direct-installer-windows-11-x86_64.exe \
  --publisher 'Ho Kim'
```

The installer links its C runtime statically so the single EXE starts on a clean Windows installation. Conditional package recovery uses the native package manager's application-shutdown option; package deployment and resident startup retain their eDMA owner tasks.

컨트롤러와 설치 EXE의 빌드는 `WASM_DIRECT_WINDOWS_ICON`으로 지정한 네이티브 아이콘 리소스를 연결합니다. [아이콘 작성 스크립트](../../../hack/controller/icon-windows.sh)는 패키지의 투명 PNG를 ICO로 묶고 LLVM 리소스 컴파일러로 출력합니다. `--llvm-rc`는 리소스 컴파일러 경로를 선택합니다. Windows 탐색기는 EXE에 포함된 아이콘을 표시하며, 패키지 앱과 바로 가기는 같은 원본의 unplated 리소스를 사용합니다.

교시: "설치 중에는 인터넷에 접근하는 일이 없어야 한다. 즉, 설치는 오프라인 air-gapped 설치를 원칙으로 한다."

`--source`에는 `configuration.json`, `manifest.json`, 매니페스트의 Windows x64 파일이 있어야 합니다. 각 파일 이름은 `Driver.url`의 마지막 경로입니다. 패키징은 로컬 파일의 SHA-256을 매니페스트와 비교한 뒤 아래 이름으로 직접 포함합니다.

| 설치 루트의 파일 | 역할 |
| --- | --- |
| `wasm-direct-controller.exe` | 트레이와 리소스 task를 소유하는 단일 사용자 세션 컨트롤러 |
| `wasm-direct-controller-engine.dll` | API, tray, tool batches and child process control updated inside the resident process |
| `wasm-direct-fs-driver.exe` | 파일시스템 사용자 모드 드라이버 |
| `wasm-direct-nvme-driver.exe` | NVMe 사용자 모드 드라이버 |
| `wireguard.dll` | 기존 VPN 라이브러리 |
| `winfsp.msi`, `winspd.msi` | 커널 드라이버 배포 파일. MSIX가 설치하지 않음 |
| `configuration.json`, `manifest.json` | 읽기 전용 기본 설정과 릴리스 목록 |
| `AppxManifest.xml`, `Assets\*.png` | Windows 패키지 선언과 기존 Data Pond 심볼 |

데스크톱 기능을 포함하는 배포 패키지는 `--runtime`에 `bin/gst-launch-1.0.exe`, `bin/gst-inspect-1.0.exe`, `lib/gstreamer-1.0`과 의존 DLL·라이선스가 들어 있는 디렉터리를 전달합니다. MakeAppx가 각 로컬 파일을 `VFS/ProgramFilesX64/gstreamer/1.0/msvc_x86_64`에 포함하며 Windows 패키지 배포가 파일 수명주기를 관리합니다. 패키지 루트의 `LICENSE`는 Data Pond 라이선스를 제공합니다.

[런타임 구성](../../../hack/controller/runtime-windows.sh)은 실행 파일과 PE 의존 DLL을 지정한 원본에서 출력에 복사합니다. 같은 빌드의 순환 참조는 메모리의 파일 목록으로 처리합니다. 라이선스는 `share/licenses` 하나에 배치합니다. WinFsp·WinSpd의 컨트롤러 설치 경로는 MSI의 `F.Main,F.User` 기능을 선택합니다.

`--crt`에는 Visual Studio의 대상 아키텍처용 `Redist/MSVC/<toolset>/<arch>/Microsoft.VC*.CRT` 디렉터리를 전달합니다. `vcruntime140.dll`, `vcruntime140_1.dll`, `msvcp140.dll`을 포함한 해당 디렉터리의 DLL 전체를 컨트롤러와 데스크톱 실행 파일 곁에 배치합니다. GStreamer의 `share/licenses`도 패키지에 포함합니다. Windows의 Universal CRT와 패키지에 포함한 버전별 런타임을 함께 사용합니다. [Microsoft 런타임의 앱 로컬 배포](https://learn.microsoft.com/en-us/cpp/windows/deployment-in-visual-cpp)

매니페스트와 아이콘 원본은 [msix](msix/)에 있습니다. MakeAppx는 명시적인 `/f` 파일 목록으로 직접 실행하고 전체 패키지 의미 검사를 수행합니다. 패키징은 로컬 입력으로 unsigned MSIX를 생성합니다. [MakeAppx 파일 목록](https://learn.microsoft.com/en-us/windows/msix/package/create-app-package-with-makeappx-tool)

교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며, 이 파일들은 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."

[Publication](../../../hack/controller/publish.sh) reads the EXE and the matching manifest generated beside it from `installers/windows/windows/11/x86_64/exe/`, and the MSIX from `installers/windows/windows/11/x86_64/msix/`. A separate `installers/windows/windows/11/x86_64/winget/` directory can supply the manifest instead. `--releases` supplies the package metadata, controller and drivers. `--importer` selects the build host's native controller. The [SCRATCH image](../../Containerfile.controller-releases) copies `public/` and is mounted as an image volume.

The publication origin defaults to `https://get.mobilex.kr`. Set `WASM_DIRECT_RELEASE_ORIGIN` or pass `--origin` to select a different HTTPS origin.

교시: "HTTP 307 로 https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob 를 실제로 다운로드하게 하고, 사용자 입장에서의 파일명은 wasm-direct-installer-windows-11-x86_64.winget 처럼 downloads/ 뒤의 파일명을 그대로 사용하게 한다."

The public EXE, MSIX and WinGet URLs redirect with HTTP 307 to `/downloads/blobs/<sha256sum>.blob`. The final blob response sets `Content-Disposition: attachment` with the original public filename. Package bytes and their catalog come from the release image volume. The same publication rule applies to every package format.

```sh
sh hack/controller/publish.sh \
  --source target/controller-build/installers \
  --releases target/controller-build/downloads \
  --out target/controller-build/publication \
  --importer target/release/wasm-direct-controller
```

## Windows가 관리하는 실행과 데이터

교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."

`windows.startupTask`는 로그인한 사용자의 데스크톱에서 컨트롤러를 시작합니다. 동일 프로세스가 트레이 아이콘·리소스 연결·HTTP·진단 로그를 소유합니다. Windows 패키지 배포가 앱과 시작 작업의 등록·제거를 관리합니다. [시작 작업 선언](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-desktop-extension)

교시: "최초 설치 이후에는 반드시 자동 업데이트를 통해 업데이트해야만 한다."

MSIX 다운로드는 최초 설치에 사용합니다. 설치한 컨트롤러의 갱신은 자동 업데이트가 담당하며, 자동 갱신 대상에는 컨트롤러·보조 실행 파일·드라이버·앱 로컬 런타임이 함께 포함됩니다. 패키지 작성과 다운로드 게시만으로 실제 연결을 유지하는 갱신의 완료를 선언하는 대신, [STATUS.md](../../../crates/wasm-direct-controller/STATUS.md)의 자동 업데이트 항목에 실행 결과를 반영합니다.

설치 위치는 Windows가 관리하는 패키지 볼륨입니다. 실행 코드는 `GetCurrentPackagePath`로 실제 위치를 조회하며 `Program Files` 아래에 앱을 다시 설치하지 않습니다. [패키지 볼륨](https://learn.microsoft.com/en-us/windows/msix/package/package-volumes)

교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에 없어야 한다."

`ApplicationData.Current.LocalCacheFolder`가 제공하는 사용자별 앱 데이터 경로에 `config.json`과 작은 plain 로그를 둡니다. `configuration.json`과 `manifest.json`은 설치 루트의 읽기 전용 기본 자료입니다. 리소스 원장·VPN·작업 상태의 추가 파일 정리는 [STATUS.md](../../../crates/wasm-direct-controller/STATUS.md)의 단일 JSON·생애주기 로그·메모리 상태 항목에서 관리합니다.

## 제출 및 실행 범위

교시: "서명은 추후 교시할 때까지 사용하지 않는다."

WinGet distribution and MSIX artifacts use `get.mobilex.kr`, independently of Store submission. Package identity and publisher values come from `.env` or CI configuration. The EXE uses Microsoft's unsigned publisher namespace and elevated `AddPackageOptions.AllowUnsigned` deployment. Store forms and issued identifiers are maintained separately in the [controller README](../../../crates/wasm-direct-controller/README.md). [Unsigned MSIX deployment](https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package)

`runFullTrust`의 사용 사유는 사용자 데스크톱의 Win32 파일·장치·네트워크·화면·입력 제어입니다. Store 제출 양식에는 이 사용 범위를 기재합니다. [제한 기능 선언](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations)

MSIX는 Windows 커널 드라이버 설치를 지원하지 않습니다. 따라서 번들 MSI와 WireGuard DLL이 있어도 새 PC에 WinFsp·WinSpd·VPN 드라이버가 설치된 것으로 간주하지 않습니다. 별도 설치 과정이 없는 마운트·VPN 제공, Windows의 실제 앱·사용자 데이터 제거, Store 업데이트 적용은 최종 패키지 실행으로 완료해야 합니다. 패키징 성공이나 매니페스트 선언만으로 그 실행을 완료 표시하지 않습니다. [MSIX 데스크톱 앱 제약](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-prepare)

Microsoft의 `windows.customInstall` 설치·제거 동작은 `customInstallActions` 제한 기능과 MSIXVC 게임용 적용 범위를 갖습니다. Data Pond의 매니페스트는 `runFullTrust`와 사용자 세션의 시작 작업을 선언합니다. 커널 의존성의 오프라인 설치·제거 수명을 표준 패키지 절차와 연결하는 작업을 [TODO.md](../../../crates/wasm-direct-controller/TODO.md)에서 관리합니다. [공식 설치 동작의 적용 범위](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-desktop6-installaction)

`uap5:DriverDependency`는 이미 설치된 드라이버를 앱 실행의 필수 조건으로 선언합니다. 드라이버의 실제 설치는 별도의 Windows 드라이버 배포 수명을 갖습니다. [드라이버 의존성 선언](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap5-driverdependency)

일곱 가지 Store 등록 양식과 심사 메모는 [컨트롤러 README](../../../crates/wasm-direct-controller/README.md)에 있습니다.
