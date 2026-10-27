# Windows MSIX and WinGet packages

교시: "MSIX 파일을 통한 설치는 그대로 진행하고, winget 패키지 설치가 추가되었다. winget 패키지는 vscode extension 등에서 자동 설치할 때 사용한다."

Windows installs and removes Data Pond through the Microsoft MSIX package lifecycle. Direct MSIX installation remains available. The WinGet package references the same MSIX for automatic installation in VS Code and Windows shell environments. Both downloads come from `get.mobilex.kr`.

## 패키지 작성

패키징은 기존 WSL 빌드 콘솔에서 [POSIX 셸 스크립트](../../../hack/controller/package-windows.sh)로 실행합니다. 기존 빌드 target 아래의 소스와 스테이징 폴더를 지정합니다. Partner Center 발급값은 저장소와 컨테이너 빌드 문맥에서 제외되는 루트 `.env`의 `WASM_DIRECT_MSIX_IDENTITY`, `WASM_DIRECT_MSIX_PUBLISHER`, `WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME`에 설정합니다. 스크립트가 `.env`를 읽으며, 이미 설정된 환경변수가 우선합니다. 다른 비공개 파일은 `--env-file`로 지정합니다. 경로는 WSL의 POSIX 경로로 입력합니다.

```sh
sh hack/controller/package-windows.sh \
  --source "target/controller-build/downloads" \
  --runtime "target/controller-build/gstreamer-runtime" \
  --crt "target/controller-build/Microsoft.VC143.CRT" \
  --staging "target/controller-build/msix-content" \
  --output "target/controller-build/downloads/wasm-direct-installer-windows-11-x86_64.msix" \
  --makeappx "/mnt/c/Program Files (x86)/Windows Kits/10/bin/10.0.26100.0/x64/makeappx.exe" \
  --version "<빌드의 증가하는 4자리 버전>"
```

스크립트는 `jq`, `sha256sum`, `wslpath`와 지정한 Windows SDK의 MakeAppx를 사용합니다. 배포 대상은 Windows 11 `x86_64`이며 출력 파일명은 `wasm-direct-installer-windows-11-x86_64.msix`입니다. 같은 출력 디렉터리의 `installers.tsv`에 해당 MSIX의 파일명·SHA-256·`msix-submission` 행을 생성합니다. `--runtime`과 `--crt`는 필수 입력입니다. MakeAppx 출력은 스테이징 폴더의 `makeappx.log`에 저장하며 `--log`로 경로를 지정합니다. 로그와 생성된 매니페스트는 식별값을 포함하므로 저장소 기준 `target/`의 비공개 빌드 산출물로 관리합니다.

교시: "설치 중에는 인터넷에 접근하는 일이 없어야 한다. 즉, 설치는 오프라인 air-gapped 설치를 원칙으로 한다."

`--source`에는 `configuration.json`, `manifest.json`, 매니페스트의 Windows x64 파일이 있어야 합니다. 각 파일 이름은 `Driver.url`의 마지막 경로입니다. 패키징은 로컬 파일의 SHA-256을 매니페스트와 비교한 뒤 아래 이름으로 직접 포함합니다.

| 설치 루트의 파일 | 역할 |
| --- | --- |
| `wasm-direct-controller.exe` | 트레이와 리소스 task를 소유하는 단일 사용자 세션 컨트롤러 |
| `wasm-direct-controller-engine.dll` | 컨트롤러 프로세스 안에서 갱신하는 API 명령 모듈 |
| `wasm-direct-modec-host.exe` | 기존 코덱 실행 호스트 |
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

[공표 구성](../../../hack/controller/publish.sh)의 Windows 입력은 `installers/windows/windows/11/x86_64/msix-submission/`의 MSIX입니다. `--releases`에는 같은 MSIX를 참조하는 패키지 메타데이터·릴리스 목록·컨트롤러·드라이버 파일이 있는 디렉터리를 전달합니다. `--importer`에는 빌드 호스트의 네이티브 컨트롤러를 지정합니다. 이 명령은 릴리스 파일·설치 파일·`installers.tsv`를 같은 `public/releases` 저장소에 담고, 설치 스크립트를 `public/install/controller.sh`에 배치합니다. [SCRATCH 이미지](../../Containerfile.controller-releases)는 출력의 `public/` 전체를 복사합니다.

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

교시: "등록된 MSIX 파일은 Windows 가 무료로 서명하므로, 자체 서명은 사용하지 않는다."

Partner Center 발급값은 `.env` 또는 CI의 비공개 환경변수로 전달합니다. 실제 값을 문서·스크립트·명령 인자에 기록하지 않습니다. 생성된 MSIX 매니페스트에는 Windows가 요구하는 식별값이 포함되므로 배포 패키지의 메타데이터 자체가 비밀로 유지되는 것은 아닙니다. unsigned MSIX를 Store에 제출하고, 제출 파일은 다운로드 전용 SCRATCH 이미지의 `downloads/`에서 제공합니다. Store Product ID와 게시 링크는 발급값을 사용합니다. 실제 Store 게시와 설치 실행을 마친 뒤 사용자 다운로드 버튼을 Store 제품 링크로 교체합니다. 자체 서명, 인증서 가져오기, 별도 EXE 설치를 사용자에게 요구하지 않습니다. [Store 제출 요구사항](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-package-requirements)

`runFullTrust`의 사용 사유는 사용자 데스크톱의 Win32 파일·장치·네트워크·화면·입력 제어입니다. Store 제출 양식에는 이 사용 범위를 기재합니다. [제한 기능 선언](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations)

MSIX는 Windows 커널 드라이버 설치를 지원하지 않습니다. 따라서 번들 MSI와 WireGuard DLL이 있어도 새 PC에 WinFsp·WinSpd·VPN 드라이버가 설치된 것으로 간주하지 않습니다. 별도 설치 과정이 없는 마운트·VPN 제공, Windows의 실제 앱·사용자 데이터 제거, Store 업데이트 적용은 최종 패키지 실행으로 완료해야 합니다. 패키징 성공이나 매니페스트 선언만으로 그 실행을 완료 표시하지 않습니다. [MSIX 데스크톱 앱 제약](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-prepare)

Microsoft의 `windows.customInstall` 설치·제거 동작은 `customInstallActions` 제한 기능과 MSIXVC 게임용 적용 범위를 갖습니다. Data Pond의 매니페스트는 `runFullTrust`와 사용자 세션의 시작 작업을 선언합니다. 커널 의존성의 오프라인 설치·제거 수명을 표준 패키지 절차와 연결하는 작업을 [TODO.md](../../../crates/wasm-direct-controller/TODO.md)에서 관리합니다. [공식 설치 동작의 적용 범위](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-desktop6-installaction)

`uap5:DriverDependency`는 이미 설치된 드라이버를 앱 실행의 필수 조건으로 선언합니다. 드라이버의 실제 설치는 별도의 Windows 드라이버 배포 수명을 갖습니다. [드라이버 의존성 선언](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap5-driverdependency)

일곱 가지 Store 등록 양식과 심사 메모는 [컨트롤러 README](../../../crates/wasm-direct-controller/README.md)에 있습니다.
