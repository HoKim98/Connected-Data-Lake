# Windows MSIX 패키지

교시: "Windows 설치 마법사의 경우, MSIX 로 빌드하라."

Windows 설치·삭제는 Microsoft의 MSIX 절차를 사용합니다. 패키지는 컨트롤러를 직접 실행합니다. EXE 설치 마법사, 자체 제거 작업, PowerShell·배치·VBS 설치 스크립트를 실행하지 않습니다.

## 패키지 작성

패키징은 기존 WSL 빌드 콘솔에서 [POSIX 셸 스크립트](../../../hack/controller/package-windows.sh)로 실행합니다. 기존 빌드 target 아래의 소스와 스테이징 폴더를 지정합니다. Partner Center 발급값은 저장소와 컨테이너 빌드 문맥에서 제외되는 루트 `.env`의 `WASM_DIRECT_MSIX_IDENTITY`, `WASM_DIRECT_MSIX_PUBLISHER`, `WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME`에 설정합니다. 스크립트가 `.env`를 읽으며, 이미 설정된 환경변수가 우선합니다. 다른 비공개 파일은 `--env-file`로 지정합니다. 경로는 WSL의 POSIX 경로로 입력합니다.

```sh
sh hack/controller/package-windows.sh \
  --source "target/controller-build/downloads" \
  --runtime "target/controller-build/gstreamer-runtime" \
  --staging "target/controller-build/msix-content" \
  --output "target/controller-build/downloads/wasm-direct-installer-windows-11-x86_64.msix" \
  --makeappx "/mnt/c/Program Files (x86)/Windows Kits/10/bin/10.0.26100.0/x64/makeappx.exe" \
  --version "<빌드의 증가하는 4자리 버전>"
```

스크립트는 `jq`, `sha256sum`, `wslpath`와 지정한 Windows SDK의 MakeAppx를 사용합니다. `--arch`는 기본 `x86_64`이며 `aarch64`도 받을 수 있습니다. 출력 파일명은 `wasm-direct-installer-windows-11-<arch>.msix` 형식으로 고정합니다. MakeAppx 출력은 스테이징 폴더의 `makeappx.log`에 저장하며 `--log`로 경로를 지정합니다. 로그와 생성된 매니페스트는 식별값을 포함하므로 저장소 기준 `target/`의 비공개 빌드 산출물로 관리합니다.

교시: "설치 중에는 인터넷에 접근하는 일이 없어야 한다. 즉, 설치는 오프라인 air-gapped 설치를 원칙으로 한다."

`--source`에는 `configuration.json`, `manifest.json`, 매니페스트의 Windows x64 파일이 있어야 합니다. 각 파일 이름은 `Driver.url`의 마지막 경로입니다. 패키징은 로컬 파일의 SHA-256을 매니페스트와 비교한 뒤 아래 이름으로 직접 포함합니다.

| 설치 루트의 파일 | 역할 |
| --- | --- |
| `wasm-direct-controller.exe` | Windows 서비스와 사용자 세션 진입점 |
| `wasm-direct-modec-host.exe` | 기존 코덱 실행 호스트 |
| `wasm-direct-fs-driver.exe` | 파일시스템 사용자 모드 드라이버 |
| `wasm-direct-nvme-driver.exe` | NVMe 사용자 모드 드라이버 |
| `wireguard.dll` | 기존 VPN 라이브러리 |
| `winfsp.msi`, `winspd.msi` | 커널 드라이버 배포 파일. MSIX가 설치하지 않음 |
| `configuration.json`, `manifest.json` | 읽기 전용 기본 설정과 릴리스 목록 |
| `AppxManifest.xml`, `Assets\*.png` | Windows 패키지 선언과 기존 Data Pond 심볼 |

데스크톱 기능을 포함하는 배포 패키지는 `--runtime`에 `bin/gst-launch-1.0.exe`, `bin/gst-inspect-1.0.exe`, `lib/gstreamer-1.0`과 의존 DLL·라이선스가 들어 있는 디렉터리를 전달합니다. MakeAppx가 각 로컬 파일을 `VFS/ProgramFilesX64/gstreamer/1.0/msvc_x86_64`에 포함하며 Windows 패키지 배포가 파일 수명주기를 관리합니다. 패키지 루트의 `LICENSE`는 Data Pond 라이선스를 제공합니다.

매니페스트와 아이콘 원본은 [msix](msix/)에 있습니다. MakeAppx는 명시적인 `/f` 파일 목록으로 직접 실행하고 전체 패키지 의미 검사를 수행합니다. 패키징은 로컬 입력으로 unsigned MSIX를 생성합니다. [MakeAppx 파일 목록](https://learn.microsoft.com/en-us/windows/msix/package/create-app-package-with-makeappx-tool)

## Windows가 관리하는 실행과 데이터

`desktop6:Service`는 LocalSystem 계정의 `wasm-direct-controller`를 자동 시작하고, 서비스가 리소스 연결·HTTP·진단 로그를 소유합니다. `AppListEntry="none"`과 `--no-tray`는 로컬 화면을 Windows 설치 절차에 한정합니다. 서비스 등록과 제거는 Windows 패키지 배포가 처리합니다. [서비스 선언](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-desktop6-service)

설치 위치는 Windows가 관리하는 패키지 볼륨입니다. 실행 코드는 `GetCurrentPackagePath`로 실제 위치를 조회하며 `Program Files` 아래에 앱을 다시 설치하지 않습니다. [패키지 볼륨](https://learn.microsoft.com/en-us/windows/msix/package/package-volumes)

교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에 없어야 한다."

매니페스트는 `appdata:ApplicationData/appdata:MachineFolder`를 선언합니다. namespace는 `http://schemas.microsoft.com/appx/manifest/appdata/windows10`이며 설치된 Windows SDK `10.0.26100.0`의 `AppDataManifestSchema.xsd`에 정의되어 있습니다. Windows가 생성한 공용 저장소에 서비스의 `config.json`과 작은 plain 로그를 둡니다. `configuration.json`과 `manifest.json`은 설치 루트의 읽기 전용 초기 자료입니다. 현재 리소스 원장·계정 바인딩·VPN·작업 상태는 추가 파일을 사용하므로, 단일 JSON과 로그만 생성한다는 요구는 아직 충족하지 않습니다.

공용 경로는 현재 패키지 family와 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx`의 `PackageRepositoryRoot`로 조회합니다. 별도 Windows App SDK 런타임을 추가하거나 사용자 프로필의 기존 파일을 찾지 않습니다. 공용 폴더를 임의 생성하지 않고 Windows가 배포 시 만든 위치를 사용합니다. Windows App SDK의 `MachinePath` 구현과 공식 PowerShell의 공용 저장소 설계도 이 조회 방식을 사용합니다. [MachinePath 구현](https://github.com/microsoft/WindowsAppSDK/blob/main/dev/ApplicationData/M.W.S.ApplicationData.cpp), [PowerShell 공용 저장소 설계](https://github.com/PowerShell/PowerShell/issues/27697)

## 제출 및 실행 범위

교시: "등록된 MSIX 파일은 Windows 가 무료로 서명하므로, 자체 서명은 사용하지 않는다."

Partner Center 발급값은 `.env` 또는 CI의 비공개 환경변수로 전달합니다. 실제 값을 문서·스크립트·명령 인자에 기록하지 않습니다. 생성된 MSIX 매니페스트에는 Windows가 요구하는 식별값이 포함되므로 배포 패키지의 메타데이터 자체가 비밀로 유지되는 것은 아닙니다. unsigned MSIX를 Store에 제출하고, 제출 파일은 다운로드 전용 SCRATCH 이미지의 `downloads/`에서 제공합니다. Store Product ID와 게시 링크는 발급값을 사용합니다. 실제 Store 게시와 설치 실행을 마친 뒤 사용자 다운로드 버튼을 Store 제품 링크로 교체합니다. 자체 서명, 인증서 가져오기, 별도 EXE 설치를 사용자에게 요구하지 않습니다. [Store 제출 요구사항](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-package-requirements)

`runFullTrust`, `packagedServices`, `localSystemServices`는 Store에 사용 사유를 제출해야 하는 제한 기능입니다. 특히 LocalSystem 서비스는 뒤의 두 선언을 모두 요구합니다. [제한 기능 선언](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations)

MSIX는 Windows 커널 드라이버 설치를 지원하지 않습니다. 따라서 번들 MSI와 WireGuard DLL이 있어도 새 PC에 WinFsp·WinSpd·VPN 드라이버가 설치된 것으로 간주하지 않습니다. 별도 설치 과정이 없는 마운트·VPN 제공, Windows의 실제 서비스·공용 데이터 제거, Store 업데이트 적용은 최종 패키지 실행으로 완료해야 합니다. 패키징 성공이나 매니페스트 선언만으로 그 실행을 완료 표시하지 않습니다. [MSIX 데스크톱 앱 제약](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-prepare)

일곱 가지 Store 등록 양식과 심사 메모는 [컨트롤러 README](../../../crates/wasm-direct-controller/README.md)에 있습니다.
