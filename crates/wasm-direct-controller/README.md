# wasm-direct-controller

## 상시 요구사항

모든 컨트롤러 기능은 브라우저의 클릭·입력과 함께 실행하여 **0.1초 이내에 실제 사용 가능한 상태**를 갖춰야 한다. 기능 처리와 등장 애니메이션은 동시에 독립적으로 진행하며, 패널 등장 도중에도 기능을 사용할 수 있어야 한다. 클릭·입력부터 기능 준비까지 직접 측정한다. 애니메이션 종료 시점과 재생 시간을 이용한 차감 계산은 사용하지 않는다. 구현·실행가능·최적화의 모든 단계에 적용하며, 작업 완료와 관계없이 유지하는 제품 요구사항이다. 실행은 Chrome headless의 `console.mobilex.kr`에서 `ho.kim` 계정으로 확인한다.

교시 원문: “컨트롤러의 모든 기능은 브라우저에서 클릭이나 반응 시 0.1초 안에 응답해야 한다는 영구적 조건”

교시 원문: “모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?” 모든 클릭 행위에 같은 기능 준비 완료 기준을 적용한다.

## Data Pond — Microsoft Store 등록 양식

Data Pond의 Partner Center 제출 양식이다. 가격·시장·설명은 아래 입력안을 사용하고, 계정·인증 식별값은 발급처의 실제 값을 사용한다. Store 인증과 게시에는 아래 패키지 제약 해소 및 Microsoft의 승인이 필요하다. 기능별 실행 범위는 [STATUS.md](STATUS.md)에 기록한다.

### 1. 가격 책정 및 가용성

| 양식 항목 | 입력값 |
| --- | --- |
| 기본 가격 | 무료 / Free |
| 국가 및 지역 | Partner Center에서 제공 가능한 모든 시장 |
| 대상 고객 | 공개 / Public audience |
| 검색 및 획득 | Store에서 검색·탐색·직접 링크로 찾고 설치할 수 있음 |
| 판매 시작 | 인증 통과 후 게시 완료 시점 |
| 판매 종료 | 설정하지 않음 |
| 무료 평가판 | 없음 — 앱 자체가 무료 |
| 할인 및 예약 가격 | 없음 |
| 예약 주문 | 사용하지 않음 |
| 앱 내 구매·구독·광고 | 없음 |
| 조직의 대량 취득 | 제공되는 경우 허용 |

계정이 필요한 서비스임을 제품 설명 첫 문단에 표시한다. 무료 앱을 유료 상품이나 체험판으로 표현하지 않는다. [가격·가용성 양식](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/price-and-availability)

### 2. 속성

| 양식 항목 | 입력값 |
| --- | --- |
| 제품 이름 | Data Pond |
| 기본 범주 | Utilities & tools / 유틸리티 및 도구 |
| 보조 범주 | Productivity / 생산성 |
| 게임 여부 | 아니요 |
| 게시자 표시 이름 | `.env`의 `WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME` |
| 개발자·지원 이메일 | `.env`의 `WASM_DIRECT_SUPPORT_EMAIL` |
| 제품 웹사이트 | `.env`의 `WASM_DIRECT_CONSOLE_ORIGIN` |
| 설치 파일 배포 사이트 | `.env`의 `WASM_DIRECT_RELEASE_ORIGIN` |
| 개인정보 접근·수집·전송 | 예 |
| 개인정보 종류 | 계정 식별자·이메일·장치 UUID·장치 및 리소스 정보·사용자가 접근하는 파일·화면·오디오·클립보드·네트워크 연결 정보 |
| 개인정보 처리방침 URL | `${WASM_DIRECT_CONSOLE_ORIGIN}/assets/privacy.html` |
| 인터넷 연결 | 계정 로그인, 원격 접근, 릴리스 확인에 필요. 설치 파일 자체는 오프라인 설치용 |
| 지원 장치 | Windows 데스크톱 PC |
| 최소 OS·아키텍처 | Windows 11, x64 (`10.0.22000.0`) |
| 권장 OS | 최신 지원 Windows 11 x64 |
| 입력 장치 | 키보드·마우스 |
| 최소 메모리·디스크·GPU | 별도의 검증되지 않은 수치를 입력하지 않음. 패키지 크기는 실제 빌드 산출물로 산정 |
| 접근성·펜·터치 등 추가 선언 | 실행으로 확인한 항목만 선언. 현재 별도 선언 없음 |
| 외부 구매·재화·현금 도박 | 없음 |

개인정보를 다루는 Win32 앱에는 공개 처리방침이 필요하다. 지원·설문·알림 연락처에는 지정한 이메일을 사용한다. 법인명·주소·전화번호·사업자 정보는 실제 Partner Center 게시자 프로필에서 가져오며 저장소 작성자명으로 임의 대체하지 않는다. [속성 양식](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/enter-app-properties)

### 3. 연령별 등급

IARC 설문 입력안은 다음과 같다. 실제 설문은 앞선 답변에 따라 질문이 달라지므로 화면의 질문 의미에 맞춰 입력한다. 최종 국가별 등급·인증서·IARC ID는 설문 제출 후 발급값을 사용한다. 특정 연령 등급을 이미 획득했다고 표시하지 않는다. [IARC 절차](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/age-ratings)

| 질문 주제 | 답변 및 설명 |
| --- | --- |
| 앱 유형 | 유틸리티 / 생산성 도구, 게임 아님 |
| 개발자가 제공하는 폭력·공포·선정성·비속어 | 없음 |
| 개발자가 제공하는 약물·주류·담배·도박 콘텐츠 | 없음 |
| 현금 도박·모의 도박·무작위 유료 아이템 | 없음 |
| 구매 | 없음 |
| 사용자 간 채팅·공개 게시판·소셜 피드 | 없음. 현재 제출 범위에 채널·응답체계 기능을 포함하지 않음 |
| 사용자가 제공하는 임의 콘텐츠 접근 | 있음. 로그인한 사용자의 장치에 있는 파일·화면을 표시할 수 있음 |
| 제한 없는 인터넷 콘텐츠 접근 | 원격 데스크톱에서 브라우저 등 임의 프로그램을 조작할 수 있으므로, 그 간접 접근을 포함하는 질문에는 예 |
| 위치 공유 | GPS 등 지리적 위치를 사용자에게 공유하는 기능 없음. IP 주소 등 연결 메타데이터는 처리방침에 명시 |
| 개인정보 처리 | 있음. 로그인 계정과 장치 식별자를 사용 |
| 설문 연락 이메일 | `.env`의 `WASM_DIRECT_SUPPORT_EMAIL` |

### 4. 패키지

| 항목 | 값 |
| --- | --- |
| 형식 | 별도 `wasm-direct-installer` crate의 GUI 없는 무서명 Rust EXE와 WinGet 매니페스트 |
| 제품 표시 이름 | Data Pond |
| 대상 장치군 | `Windows.Desktop` |
| 프로세서 | `x64` |
| 최소 버전 | `10.0.22000.0` |
| 패키지 언어 | `ko-KR` — 영문 Store 설명은 별도 제공. 설치 화면은 Windows가 제공 |
| 앱 ID | `DataPond` |
| 실행 파일 | `wasm-direct-controller.exe` |
| 앱 실행 | 로그인한 사용자 세션에서 트레이와 컨트롤러를 함께 실행 |
| 실행 모델 | 네이티브 Win32, `uap10:RuntimeBehavior="packagedClassicApp"`, `uap10:TrustLevel="mediumIL"` |
| 상주 프로세스 | `wasm-direct-controller.exe` 하나가 트레이·HTTP·리소스·로그를 소유 |
| 제한된 기능 | `runFullTrust` — 아래 인증 참고사항에 사용 사유 기재 |
| 설정·로그 위치 | Microsoft가 관리하는 사용자별 `LocalCacheFolder` |
| 설치 파일명 | `wasm-direct-installer-windows-11-x86_64.exe` |
| WinGet 설치 파일 | `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.exe` |
| MSIX 설치 파일 | `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.msix` |
| WinGet 패키지 | `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.winget` |
| WinGet 식별자 | `HoKim.DataPond` |
| WinGet 설치 형식 | `exe`, `ElevationRequirement: elevationRequired`, `--silent` |
| Package download | HTTP 307 from the public filename to `/downloads/blobs/<sha256sum>.blob`; the blob response retains the public filename through `Content-Disposition` |
| 배포 서명 | 사용자 교시까지 unsigned |
| 설치 후 갱신 요구 | 자동 업데이트. 컨트롤러·보조 실행 파일·드라이버·앱 로컬 런타임을 함께 갱신 |
| `Identity.Name` | 비공개 `.env`의 `WASM_DIRECT_MSIX_IDENTITY` |
| `Identity.Publisher` | 비공개 `.env`의 `WASM_DIRECT_MSIX_PUBLISHER` |
| `PublisherDisplayName` | 비공개 `.env`의 `WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME` |
| 패키지 버전 | 빌드 입력의 증가하는 4자리 숫자 버전. 마지막 자리는 `0`; 콘솔 코드에 고정하지 않음 |
| Store Product ID·PFN | Partner Center 발급값. 이름·UUID로 추측하지 않음 |
| Store URL | 실제 Product ID 발급 후 `https://apps.microsoft.com/detail/<ProductId>` |

패키지 식별값은 `.env` 또는 CI의 환경변수에서 공급한다. 설치된 로컬 패키지와 갱신 패키지는 같은 identity와 publisher를 사용한다. WinGet 매니페스트는 Rust EXE의 URL·버전·체크섬을 담으며 설치 형식은 `exe`다. 설치 파일은 포함된 MSIX를 임시 디렉터리에 풀고 관리자 권한의 `AddPackageOptions.AllowUnsigned`로 배포한 뒤 임시 파일을 제거한다. Windows가 앱 등록·제거·사용자 데이터를 관리한다. 설치 중 화면 사용은 Windows의 승격 절차에 한정한다. MSIX 생성 코드는 Store 제출용으로 유지한다. 배포 경로는 `get.mobilex.kr`이며 Store 심사와 독립적으로 제공한다. Store 제출용 식별자와 게시 링크는 Partner Center 발급값을 사용한다. [WinGet 매니페스트](https://learn.microsoft.com/en-us/windows/package-manager/package/manifest), [무서명 패키지 배포](https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package)

패키지는 컨트롤러와 보조 실행 파일, DLL, 기본 `configuration.json`, `manifest.json`, `LICENSE`를 직접 포함한다. `--runtime`과 `--crt`는 필수 빌드 입력이다. GStreamer 실행 파일·플러그인·의존 DLL·라이선스를 `VFS/ProgramFilesX64/gstreamer/1.0/msvc_x86_64`에 담고, Microsoft 재배포 DLL은 컨트롤러와 데스크톱 실행 파일 곁에 함께 배치한다. [MSIX 패키징](../../hack/controller/package-windows.sh)이 MakeAppx로 MSIX를 만들고, [WinGet 패키징](../../hack/controller/package-winget.sh)이 Rust 설치 실행파일에 패키지를 담아 EXE와 WinGet 매니페스트를 생성한다. `--origin`은 공개 다운로드 서버를 지정한다. 매니페스트와 아이콘은 [배포 자산](../../deploy/controller/windows/msix/)에 둔다. Windows의 패키지 배포가 파일과 앱 시작 작업의 설치·제거를 관리한다. 실제 패키지 설치 위치는 Windows가 선택하며 `GetCurrentPackagePath`로 조회한다. [패키지 볼륨](https://learn.microsoft.com/en-us/windows/msix/package/package-volumes)

교시: "설치는 오프라인 air-gapped 설치를 원칙으로 한다."

[런타임 구성](../../hack/controller/runtime-windows.sh)은 `--source`의 GStreamer 배포본에서 컨트롤러의 `WINDOWS_PLUGINS` 목록, 실행 파일, PE import의 의존 DLL과 라이선스를 `--output`에 모은다. `--readobj`에는 LLVM의 `llvm-readobj`를 지정하고, 구성한 출력 디렉터리를 MSIX 패키징의 `--runtime`으로 전달한다.

실행 파일과 의존 DLL은 지정한 원본에서 복사하고, 순환 import는 해당 빌드의 메모리 파일 목록으로 처리한다. 라이선스는 `share/licenses`에 배치한다. WinFsp·WinSpd의 컨트롤러 설치 경로는 MSI의 `F.Main,F.User` 기능을 선택한다.

교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."

`wasm-direct-controller-engine`은 상주 실행파일이 제공하는 eDMA ABI를 가져오는 DLL이다. [엔진 빌드](../../hack/controller/build-engine-windows.sh)의 `--resident`에 해당 실행파일을 전달한다. API 명령과 네이티브 패키지 배포를 동일 프로세스에서 수행하고, 호출자가 해당 엔진의 수명을 소유한다. 호스트와 DLL 사이의 요청·응답 JSON은 바이트로 전달하며 JSON 컨테이너의 생성과 해석은 각 모듈 내부에서 수행한다.

교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."

트레이 창의 생성·메시지 처리는 같은 컨트롤러의 전용 core 작업자가 소유한다. 창과 아이콘의 수명은 상주 프로세스에 연결하고, 네이티브 메시지 처리와 콘솔 열기 구현은 엔진 DLL에 둔다. 자동 업데이트 담당 task는 새 엔진을 구독자의 eDMA pipe로 전달한다. 트레이 입력과 콘솔 열기 요청은 각각의 task가 처리하며, 진행 중인 요청은 자신이 시작한 엔진을 완료까지 보유한다. 이 경로의 실행 완료 상태는 `STATUS.md`에서 관리한다.

교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."

MSIX 배포는 실행 중인 패키지의 등록 교체를 보류하고 상주 프로세스의 연결을 유지한다. `/healthz`의 `release.version`은 실행 중인 명령 엔진, `residentVersion`은 상주 실행파일, `packageVersion`은 배포 준비한 패키지를 식별한다. 준비한 패키지와 실행 중인 네이티브 구현의 활성화 범위를 구분한다. 화면 클라이언트는 프레임 도착 간격과 WebSocket 수명을 분리하며, 열린 연결에서 heartbeat를 지속한다.

교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."

`desktop:StartupTask`가 사용자 세션의 컨트롤러를 시작한다. 같은 프로세스의 eDMA 작업이 트레이·HTTP·파일시스템·데스크톱·VPN·진단 로그를 소유한다. API 명령 라이브러리의 자동 갱신은 진행 중인 호출이 참조하는 라이브러리를 유지한다. 전체 네이티브 기능의 연결 유지 갱신 상태는 `STATUS.md`에서 관리한다. [자동 시작 선언](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-desktop-startuptask)

The WinGet EXE installs bundled `winfsp.msi` and `winspd.msi` with `F.Main,F.User`, `/qn` and `/norestart` in the installer's elevated lifetime, then starts the controller. Windows Installer return codes reach WinGet, including `3010` for a required restart. An active controller retains its connections while Windows stages the package. Clean-machine execution is tracked in `STATUS.md`. The Store MSIX submission retains its kernel driver installation requirement. [Windows Installer options](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/msiexec), [MSIX desktop requirements](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-prepare)

교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며, 사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."

The package declares `allowElevation` for the controller's elevated execution and `unvirtualizedResources` for direct AppData and HKCU writes. Console resource operations address the same files and registry entries used by other applications. Controller configuration and logs use the package's Microsoft-managed `LocalCacheFolder`. The installer starts the controller with its existing elevated token; package declarations alone grant no additional token privileges. [Elevation capability](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations), [MSIX write virtualization](https://learn.microsoft.com/en-us/windows/msix/desktop/flexible-virtualization)

교시: "Windows 설치의 경우, Winget 으로 패키징하라."

The `winget` feature of `wasm-direct-webui` serves the Data Pond REST source at `https://get.mobilex.kr/winget`. Package publication writes `winget.json` beside the release files; the source reads that catalog from the release image volume. Information, package search and installer manifests share the published EXE's version, URL and SHA-256. The installation command registers the source and installs `HoKim.DataPond` from `DataPond` in an administrator session. The Windows branch of the Bourne installer reuses an existing source and calls WinGet directly. [WinGet sources](https://learn.microsoft.com/en-us/windows/package-manager/winget/source), [REST source schema](https://github.com/microsoft/winget-cli-restsource/blob/main/documentation/WinGet-1.10.0.yaml)

앱 데이터는 실행 계정에 맞는 Microsoft 관리 저장소를 사용한다.

| 실행 주체 | 저장소 | 조회 방식 |
| --- | --- | --- |
| 로그인한 사용자의 패키지 프로세스 | 사용자별 `LocalCacheFolder` | `ApplicationDataManager.CreateForPackageFamily`와 `IApplicationData2.LocalCacheFolder` |

사용자 세션의 컨트롤러는 패키지 제품군과 실행 사용자를 기준으로 `LocalCacheFolder`를 조회하고, 그 아래에 `config.json`과 `logs`를 보관한다. Windows가 반환한 경로를 그대로 사용하며 같은 프로세스의 진단 작업이 로그를 소유한다. `LocalCacheFolder`는 해당 PC의 앱 데이터를 저장하는 Microsoft 관리 폴더이며 백업·복원 대상에서 제외된다. [Microsoft의 사용자 저장소 API](https://learn.microsoft.com/en-us/uwp/api/windows.management.core.applicationdatamanager.createforpackagefamily), [LocalCacheFolder](https://learn.microsoft.com/en-us/uwp/api/windows.storage.applicationdata.localcachefolder)

설정의 기본값은 MSIX 내부의 `configuration.json`에 있다. 빈 사용자 저장소는 해당 기본값으로 `LocalCacheFolder/config.json`을 생성하고, 진단 작업은 같은 저장소의 `logs`에 자신의 로그를 보관한다. Windows의 앱 데이터 초기화와 컨트롤러의 설정 생성은 이 저장소를 함께 사용한다.

`config.json`의 상한은 4,096바이트다. `logging` 객체가 로그 보관 수·크기·중요도를 함께 지정한다.

| 설정 | 기본값 | 동작 |
| --- | --- | --- |
| `logging.maxFiles` | `5` | 컨트롤러 로그 보관 수 |
| `logging.maxBytes` | `65535` | 각 로그의 바이트 상한, 허용 범위는 1–1,048,575 |
| `logging.filter` | `"warn"` | `"warn"`은 경고·오류, `"error"`는 오류 기록 |

단일 진단 작업이 eDMA 요청 큐를 받아 생애주기별 plain 로그 하나를 소유한다. 파생 작업도 같은 진단 작업에 기록을 제출한다. 로그 보관 수를 넘으면 가장 오래된 로그를 제거하고, 바이트 상한 안에서 중요한 진단 기록을 보관한다. JSON의 로그 설정은 컨트롤러 시작에 적용한다.

Windows 설정의 **앱 → 설치된 앱 → Data Pond → 고급 옵션**에서 **데이터**와 **총 사용량**을 표시하고, **초기화**로 사용자별 앱 데이터를 삭제한다. `config.json`과 `logs`는 이 사용자 저장소에 포함된다. 이 동작의 실행 상태는 `STATUS.md`의 **Microsoft 앱 데이터·사용량·초기화** 항목에 표시한다. 리소스 원장·계정 바인딩·VPN·작업 상태의 추가 저장 파일 정리는 **단일 JSON·생애주기 로그·메모리 상태** 항목에서 관리한다. [Windows 설정과 같은 초기화 동작](https://learn.microsoft.com/en-us/windows/windows-app-sdk/api/winrt/microsoft.windows.management.deployment.packagedeploymentmanager.resetpackageasync)

현재 개발 요구사항은 `get.mobilex.kr`의 릴리스를 기본 30분마다 조회하고 모든 연결을 유지하며 갱신하는 것이다. Store 정책 10.2.5는 Store 패키지로 제출되는 제품의 설치·업데이트 경로를 규정한다. 따라서 외부 자동 업데이트가 있는 현재 배포물을 Store 배포와 동일하다고 취급하거나 해당 동작을 심사에서 숨기지 않는다. 드라이버 의존성도 정책 10.2.4에 따라 인증 메모에 기재한다. [Microsoft Store 정책](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)

### 5. Microsoft Store 목록

#### 한국어 — ko-KR

**제품 이름:** Data Pond

**간단한 설명:** 브라우저에서 내 PC의 파일, 장치, 원격 데스크톱을 한곳에서 관리하세요.

**설명:**

Data Pond는 `console.mobilex.kr`의 계정과 연결해 사용하는 Windows 컨트롤러입니다. 서비스 로그인과 원격 기능에는 인터넷이 필요합니다. 가상 드라이브와 VPN 기능에는 Windows 커널 드라이버가 필요하며, 현재 MSIX 패키지가 그 드라이버를 설치하지는 않습니다.

설치한 PC의 파일과 장치를 브라우저에서 확인하고 제어할 수 있습니다. 파일시스템 화면에서 폴더를 열고 파일을 다루며, 지원하는 디렉토리와 장치를 Windows 드라이브로 마운트할 수 있습니다. 원격 데스크톱으로 연결한 PC의 화면과 입력을 제어하고 장치 및 네트워크 상태를 확인하세요.

사용자 기능은 웹 콘솔에서 제공합니다. Windows가 설치와 제거를 관리하며, 사용자 세션의 컨트롤러가 트레이 아이콘을 표시합니다. 로컬 설치 화면은 Windows의 공식 설치 절차를 사용합니다.

**주요 기능:**

- 파일·폴더 탐색과 읽기·쓰기
- 디렉토리 및 장치의 Windows 드라이브 마운트
- 원격 데스크톱 화면·입력 제어
- 장치·리소스·네트워크 상태 조회
- Monokai 블랙·화이트 웹 콘솔

**이 버전의 새로운 기능:** Windows 컨트롤러와 웹 콘솔을 연결하는 첫 Microsoft Store 배포입니다. 파일시스템, 장치 조회, 원격 데스크톱을 제공합니다.

위 새 기능 문구는 첫 Store 제출에 사용한다. 출시 전에 실행 완료되지 않은 기능은 그 제출의 설명에서 제외한다. 연결을 유지하는 전체 네이티브 자동 업데이트는 아직 완료로 홍보하지 않는다.

**검색어 — 7개:** 파일 관리, 원격 데스크톱, 가상 드라이브, 장치 관리, 네트워크, 데이터, Data Pond

**저작권 및 라이선스:** © 2026 Ho Kim. GPL-3.0-or-later WITH Classpath-exception-2.0. 포함된 구성 요소에는 각 원저작자의 라이선스가 적용됩니다.

**추가 사용 조건:** 사용자가 소유하거나 관리 권한을 부여받은 장치와 데이터에 사용합니다. 설치 후 로그인한 계정에서 해당 장치를 제어할 수 있습니다. 오픈소스 라이선스에 따른 권리와 의무가 적용됩니다.

#### English — en-US Store listing

**Product name:** Data Pond

**Short description:** Manage your PC's files, devices, and remote desktop from one web console.

**Description:**

Data Pond is a Windows controller for an account at `console.mobilex.kr`. Sign-in and remote features require an internet connection. Virtual drives and VPN features require Windows kernel drivers; the current MSIX package does not install those drivers.

Browse files and folders, read and write data, and mount supported directories and devices as Windows drives. Open a remote desktop to control the connected PC's screen and input, and inspect its devices and network status.

Use the web console for everyday control. Windows manages installation and removal. One controller process runs in the signed-in user's desktop session and owns its notification-area icon and native resources.

**Features:** File management; virtual drive mounting; remote desktop control; device and network status; Monokai light and dark themes.

**What's new:** First Microsoft Store release of the Windows controller, with filesystem access, device discovery, and remote desktop control through the web console.

**Search terms — 7:** file manager, remote desktop, virtual drive, device management, network, data, Data Pond

**Copyright:** © 2026 Ho Kim. GPL-3.0-or-later WITH Classpath-exception-2.0. Bundled components retain their respective licenses.

**Additional terms:** Use only with devices and data you own or are authorized to administer. The signed-in account can control an enrolled device. The applicable open-source licenses govern use and redistribution.

#### 이미지와 미디어

| 제출 자료 | 구성 |
| --- | --- |
| 앱 심볼 | 저장소의 원본 Data Pond 파란색 세 물결 심볼 |
| 첫 스크린샷 | 실제 콘솔 개요 — "연결한 PC의 장치와 리소스를 한눈에 확인하세요." |
| 두 번째 스크린샷 | 실제 파일시스템 — "파일과 폴더를 열고 Windows 드라이브로 연결하세요." |
| 세 번째 스크린샷 | 실제 원격 데스크톱 — "브라우저에서 연결된 PC의 화면과 입력을 제어하세요." |
| 네 번째 스크린샷 | 실제 Windows 설치 화면 — Windows가 제공하는 MSIX 설치 절차 |
| 캡처 형식 | PNG, 데스크톱 최소 1366×768. 실제 Chrome headless 실행 화면 사용 |
| 개인정보 | 게시 전 계정·사용자 파일·장치 정보가 노출되지 않는 실제 화면을 선정 |
| 예고편·추가 홍보 이미지 | 제출하지 않음 |

스크린샷과 설명은 실제 제출 패키지 동작과 일치해야 한다. Store 목록에는 최소 설명과 스크린샷이 필요하다. [목록 작성](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/add-and-edit-store-listing-info), [이미지 규격](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/screenshots-and-images)

### 6. 제출 옵션

| 양식 항목 | 입력값 |
| --- | --- |
| 게시 옵션 | 인증 통과 후 게시 |
| 별도 게시 예약·보류 | 설정하지 않음 |
| 알림 수신자 | Partner Center 계정 소유자와 `.env`의 `WASM_DIRECT_SUPPORT_EMAIL` |
| 변경 유형 | 첫 제출: 새 앱 |
| 심사용 로그인 정보 | 실제 전용 심사 계정의 사용자명·암호를 Partner Center의 비공개 인증 메모에만 입력. 개인 계정을 제공하거나 저장소에 암호를 기록하지 않음 |

**Notes for certification — 입력 문안:**

> Data Pond is a Windows device and filesystem administration application controlled through https://console.mobilex.kr/. The package contains the native controller directly. Windows owns package installation and removal; it does not launch a separate installation wizard. Please use the dedicated review account supplied privately with this submission.
>
> Install the supplied package and sign in at the console on the same PC. Data Pond runs in the signed-in user's desktop session and owns its tray icon. Open Filesystem to browse a directory and read and write a file. Open Remote Desktop to view and control the enrolled PC. Windows package removal stops the controller and removes the application. Mount and VPN review includes the kernel driver dependency described below.
>
> The `runFullTrust` capability is used for native Win32 filesystem, device, networking, desktop capture, and input operations. The desktop process owns its resource connections and diagnostics. The package declares a startup task for that process, and the console supplies the application UI.
>
> The implementation depends on WinFsp/WinSpd and a WireGuard-compatible kernel tunnel driver. MSIX does not install these drivers. Bundled MSI or DLL files are not evidence of installed drivers, so clean-machine mount and VPN operation remains unresolved for this submission. The desktop process and user-data lifecycle use the final package for execution. The non-Store controller also checks get.mobilex.kr for executable updates; Store delivery must comply with Store update requirements before submission.
>
> There are no advertisements, paid add-ons, subscriptions, or public social feeds in this submission. Features deferred in the repository status document are not part of the certified product description.

제출 전에 해결한 항목은 실제 구현에 맞춰 위 인증 메모를 갱신한다. 심사 계정·서비스·제한된 기능 사용 사유는 심사자가 실제 사용할 수 있는 내용을 기재한다. [제출 옵션과 인증 메모](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/manage-submission-options)

### 7. 계정·법적 정보와 게시 준비

| 항목 | 작성값 또는 발급 경로 |
| --- | --- |
| 앱 이름 예약 | Partner Center에서 `Data Pond` 예약 |
| 개발자 계정 유형 | 업무·사업용 배포 작성안은 Company. 법적 실체·대표자·주소는 실제 계정 검증 자료를 사용 |
| 게시자 법적 이름·주소·전화·사업자/납세 정보 | Partner Center의 검증된 게시자 프로필 원문. 미제공 개인정보를 추측해서 채우지 않음 |
| 수익·결제 계정 | 무료·앱 내 구매 없음. Partner Center가 요구하는 계정 정보만 등록 |
| 이메일 검증 | `.env`의 `WASM_DIRECT_SUPPORT_EMAIL`의 실제 수신·Partner Center 알림 주소 검증 |
| EU 등 시장별 게시자 표시 | 검증된 게시자/사업자 정보 사용 |
| 제품 ID | 이름 예약 후 발급된 Product ID, Package Identity Name, Publisher, PFN을 빌드 입력에 전달 |
| 라이선스 | 저장소 LICENSE와 포함 구성 요소의 라이선스·저작권 고지 제공 |
| 암호화·수출 관련 질문 | TLS·인증·VPN 암호화를 사용한다고 답변. 알고리즘과 실제 배포 대상에 근거해 해당 양식 작성 |
| MSIX 서명 | 자체 서명 없이 제출. 인증 후 Microsoft Store가 서명 |
| 비밀 정보 | 개인 키·암호·심사용 비밀번호는 패키지, README, public 이미지에 포함하지 않음 |
| 기존 다운로드 교체 | 실제 Store 제품이 게시되고 설치 흐름을 실행한 뒤 콘솔 버튼을 발급된 Store URL로 교체 |

교시: "privacy.html 는 어디로 갔지?"

[개인정보 처리방침](https://console.mobilex.kr/assets/privacy.html)은 로그인 없이 공개되며 콘솔 좌측 메뉴의 사용자 설정 아래에서 열 수 있다. 원문은 [privacy.html](../wasm-direct-webui/assets/privacy.html)이다. 별도 SCRATCH public 이미지의 image volume에서 서빙하며, 계정·장치·파일·원격 접속·업데이트 정보, 보관과 전송, 열람·삭제 요청 방법을 설명한다. 본 README에 별도 사본을 두지 않고 게시 원문을 갱신한다. 실제 게시자 법적 정보와 지역별 고지는 Store 제출 대상에 맞춰 반영한다.

## Native package distribution

[설치 스크립트](../../hack/controller/install.sh)는 OS·CPU·Linux 배포판을 선택하고
`get.mobilex.kr`의 `installers.tsv`에서 패키지 경로를 읽는다. 배포 메타데이터는
메모리에 유지하며 임시 저장소에는 다운로드 패키지 파일 하나를 만든다.
Linux는 네이티브 패키지 관리자가 의존성 설치를 담당한다. macOS는 다운로드한
패키지를 Installer로 연다. Windows 계열 셸은 `.winget` 매니페스트를 다운로드하고
`winget install --manifest`로 같은 MSIX를 설치한다. WinGet이 읽을 임시 파일명은
`.yaml`이며 설치 스크립트가 종료할 때 제거한다.
WSL은 해당 Linux 배포판의 경로를 사용한다.

| 배포 대상 | 패키지 빌드 입력 | 설치·부팅·제거 |
| --- | --- | --- |
| Ubuntu·Debian | `--format deb` | APT 의존성 해결, systemd 서비스, dpkg 제거 |
| Fedora·RHEL·SUSE | `--format rpm` | DNF·YUM·Zypper 의존성 해결, systemd 서비스, RPM 제거 |
| Arch Linux | `--format pacman` | ALPM 의존성 해결, systemd 서비스, pacman 제거 |
| Alpine Linux | `--format apk` | APK 의존성 해결, OpenRC 서비스, apk 제거 |
| macOS | `--format pkg` | Installer 소개·라이선스·완료 화면, LaunchDaemon, 패키지에 포함된 로컬 제거 마법사 |
| Windows | MSIX와 WinGet 매니페스트 | MSIX 직접 설치, WinGet 자동 설치, Windows 패키지 제거 및 사용자 세션의 자동 시작 |

[Linux 패키지 조립](../../hack/controller/package-linux.sh)은 `--distribution`,
`--release`, `--format`, `--dependencies`를 받는다. `--dependencies`는 해당
배포판의 런타임 패키지 이름을 담은 파일이며 기본값은
`deploy/controller/linux/<distribution>.dependencies`다. Ubuntu 입력은
저장소에 포함한다. 다른 배포판은 해당 배포판에서 만든 실행 파일·런타임과
의존성 목록을 함께 공급한다. Debian의 ELF 의존성은 `dpkg-shlibdeps`, RPM의
ELF 의존성은 `rpmbuild`가 수집한다. APK 빌드에는 배포 키를
`--apk-signing-key`로 공급한다. 각 형식의 패키지 관리자가 서비스 제거를
처리하며 패키지 갱신 훅은 실행 중인 서비스를 유지한다.

[컨트롤러 이미지](../../deploy/Containerfile.controller)는 `ubuntu:26.04`에
`controller.deb`를 설치한다. 런타임 의존성은 패키지의 `Depends`에 따라
APT가 설치한다. 기반 배포판의 LTS 선택은
[Ubuntu 공식 릴리스 목록](https://ubuntu.com/project/docs/release-team/list-of-releases/)을 따른다.

macOS 빌드는 로컬 payload와 Apple `pkgbuild`·`productbuild`·`xcrun`을 사용한다.
기본 설정은 4 KiB 이내이며, 실행 파일과 동적 라이브러리는 payload에 함께
공급한다. `.env`의 `WASM_DIRECT_MACOS_SIGNING_IDENTITY`는 Developer ID
Installer 인증서, `WASM_DIRECT_MACOS_NOTARY_PROFILE`은 Keychain의 공증
자격 정보 프로필을 선택한다. 빌드에서 서명·공증을 처리하고 티켓을 패키지에
첨부하여 오프라인 설치 자료를 완성한다. 설치된
`/Library/Application Support/Data Pond/Uninstall Data Pond.pkg`는 macOS
Installer를 통해 서비스를 종료하고 앱 폴더·설정·로그 및 설치 영수증을
정리한다. 실제 패키지 산출에는 macOS 빌드 환경과 해당 인증서·프로필이 필요하다.
설치 훅은 LaunchDaemon의 부팅 실행을 등록한다. 설치 트랜잭션 내부의 daemon
실행은 생략하여 설치 중 네트워크 접근을 차단한다. 설치를 마친 상태에서
서비스를 자동 시작하는 연결에는 OS 설치 완료 이벤트를 처리하는 런타임 작업이
필요하며, `pkgutil --pkg-info-plist`의 패키지 영수증과 설치 트랜잭션을 함께
판정해야 한다.
[Apple의 패키지 배포 지침](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution),
[공증 도구](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)

[공표 스크립트](../../hack/controller/publish.sh)는 네이티브 패키지를
`--releases`의 컨트롤러·드라이버·릴리스 메타데이터와 함께 `downloads/`에
배치하고 단일 설치 스크립트를 `public/install/controller.sh`에 생성한다.
`--importer`로 지정한 빌드 호스트의 네이티브 컨트롤러가 모든 배포 파일과
`installers.tsv`를 `public/releases`에 넣는다. 패키지 메타데이터와 설치
카탈로그는 같은 MSIX를 참조한다. 별도 SCRATCH 이미지가 `public/`
전체를 image volume으로 공급한다. 카탈로그의 7개 열은
`platform`, `distribution`, `release`, `arch`, `format`, `sha256`, `file`이다.
Windows의 `msix` 행은 Store 제출용 패키지이며 `winget` 행은 해당 패키지를
포함한 Rust EXE를 참조하는 단일 YAML 매니페스트다. Windows 설치 안내는 가운데 정렬된 WinGet 설치 명령과
복사 버튼만 표시한다. MSIX 언급과 Windows 패키지 다운로드 링크는 제거한다.
VS Code 등의 자동 설치와 Windows 계열 shell은 WinGet 패키지를 사용한다.
WinGet 매니페스트와 payload는 unsigned로 배포한다. `--force`는 WinGet의 일반
실행 조건에 적용되며 Windows 패키지 서명 검사를 바꾸는 옵션과 구분한다.
[WinGet 설치 옵션](https://learn.microsoft.com/en-us/windows/package-manager/winget/install)

## Native controller

Native **Host** controller with Windows, Linux and macOS platform adapters.
HTTP, TLS, file and tool operations use `wasm-direct-core::RuntimeBuilder`.
The Windows desktop controller owns its notification-area icon and resource
tasks in one process within the signed-in user's session.

Desktop sessions, filesystem queues, discovery and outbound reports register
with the existing core runtime through `spawn_local`. Each receives its own
eDMA completion wakeups; shutdown waits for their cleanup. Outbound reports share an absolute request deadline
across fragmented responses and watch the service shutdown signal.
The exchange retains its pending deadline timer when a receive discards a halt
waiter. It drains that timer before releasing its eDMA completion slot.

Filesystem queues observe service shutdown, sibling queue closure and lease
expiry during connection, authentication and transfer. They cancel pending core
requests and close their sockets without waiting for the peer to close first.

The dashboard and controller validate Keycloak RS256 access tokens against
the configured issuer, client and JWKS. One logical
`polylogy.yaml` in the local `wasm-direct-fs` store atomically publishes all
local users' documents by subject. Existing YAML state is imported on first
start; native driver packages and command journals also use that store. The document
contains the normalized Polylogy graph, sorted resources, explicitly
namespaced Kubernetes registrations and actual mount records.

Signing in registers this controller with the gateway. An outbound authenticated
report channel publishes versioned snapshots and receives ordered commands, so
another signed-in desktop can manage it without a direct connection to its
loopback hook. Its random credential remains in the local filesystem store;
only its hash reaches the gateway. Completed operations are journaled before
acknowledgment, and an operation interrupted by a restart is reported as
uncertain instead of being repeated. Disconnecting retains remote history.
Revoking a controller removes its authority while preserving its reports.
An authentication rejection applies to the local binding that sent the report.
A successful re-registration remains connected when an older report fails.

Each daemon owns one telemetry sampler. Concurrent reports reuse its latest
reading; CPU and network rates use a monotonic sampling interval. Interface
capacity comes from Linux sysfs through eDMA, Windows IP Helper, or the macOS
interface MIB. Receive and transmit capacities are reported separately, so
asymmetric links retain their actual utilization in the dashboard.
Windows volume counters run in a controller task and return their result
through the subsystem's asynchronous work queue. Discovery publishes the
result with the current inventory revision.

Windows discovery, mount helpers and desktop probes use the same windowless
modec Host process adapter. Tool batches retain their configured concurrency,
deadlines and polling interval; completion includes child and output cleanup.

The tray uses the application's own connected-node icon. Its menu opens the
dashboard, displays About information and exits the daemon.

```sh
cargo build -p wasm-direct-controller -p wasm-direct-fs-driver
wasm-direct-controller --config /absolute/path/config.yaml
wasm-direct-controller --config /absolute/path/config.yaml login
```

Configuration uses the shared camelCase schema in
[`wasm-direct-console`](../wasm-direct-console/src/config.rs). Supply
`consoleOrigin`, HTTPS `issuer` and `clientId` externally. The client
defaults to `kubernetes`; Kubernetes registrations default to namespace
`default`. Native driver releases require kind, platform, architecture,
version, HTTPS URL, SHA-256 and format (`binary` or `msi`).

The hook binds `127.0.0.1:17832` by default. It verifies the exact Host and
dashboard Origin; protected operations require a bearer token. Public
`GET /healthz` and `/v1/info` expose availability and capabilities only.

| Operation | Hook |
| --- | --- |
| Bind/unbind signed-in user | `POST /v1/login`, `/v1/logout` |
| View/import/register/remove resources | `GET/PUT/POST/DELETE /v1/resources` |
| Rescan local and registered resources | `POST /v1/discover` |
| List kubeconfig contexts | `GET /v1/contexts` |
| Register context and namespace | `POST /v1/clusters` |
| Mount/unmount | `POST /v1/mount`, `/v1/umount` |
| Refresh verified driver releases | `POST /v1/drivers/update` |
| List explicitly shared roots | `GET /v1/shares` |
| Request a relative local file | `POST /v1/files` |
| Inspect monitors, audio sources and encoders | `GET /v1/desktop` |
| Start/stop an authenticated desktop session | `POST /v1/desktop/sessions`, `DELETE /v1/desktop/sessions/{id}` |
| Start authenticated filesystem queues | `POST /v1/files/start` |
| Inspect the account connection and report progress | `GET /v1/status` |

Expose a folder with `--share-root /absolute/path`. Browser file operations use
the selected filesystem's scoped root. Large transfers use binary
FS-over-WebSocket queues with 1 MiB parts; their journals and contents live in
wasm-direct-fs. Directory listings apply the selected name, size, modified-time
or file-type order to the entire directory before returning a page; folders
remain first. Tree copies, archive operations and deletion backups retain empty
directories alongside file contents through the existing eDMA file operations.
Ceph credentials remain
in local configuration/key files; the cloud resource record stores their
paths, rather than their contents. Linux CephFS uses the OS mount helper;
Windows uses `ceph-dokan`. The separate fs driver uses Linux FUSE 7 and
Windows WinFsp. Driver downloads are verified before installation or
execution; Windows asks the OS for elevation when a verified MSI requires
it.

Dragging a browser entry into a native file manager hands off file URIs
through GTK on X11 or file paths through OLE on Windows. Local files retain
their native paths; virtual and remote files use a private read-only
FUSE or WinFsp projection over the existing
filesystem queues. Directories preserve their hierarchy and empty children.
The authenticated loopback hook accepts a recent desktop drag gesture;
Escape or a subsequent click cancels the handoff. It leaves the clipboard
unchanged and removes projections when their session expires or the daemon
shuts down. X11 requires GTK 3 and XInput 2; virtual and remote entries also
require the filesystem driver.
Before creating a projection, the controller reads the authenticated driver
catalog and verifies the pinned release through the existing mount loader.
The projection therefore receives driver updates published after daemon startup.
If the catalog cannot be refreshed, the existing mount loader verifies the
release in the local configuration.

[`deploy/controller`](../../deploy/controller) contains installation,
systemd and desktop integration. The Guest generates installation scripts
from operator-supplied release metadata. Existing block devices can also be mounted: Linux uses the native mount
helper and Windows attaches an existing volume to a drive or directory with
`mountvol`. Windows read-only policy for a shared volume cannot be changed by
an individual mount. Existing disks are not formatted by the controller.

Release preparation can import a directory into a filesystem root without
starting the daemon or loading an account configuration:

```sh
wasm-direct-controller store-import \
  --root /private/releases --source /private/downloads --name downloads
```

The native modec Host accepts the configured response commands on Windows and
Linux. Supply the original response configuration and an explicit journal
binding. The journal argument names a JSON file containing the existing
`wasm-direct-fs` root and account subject:

```json
{"root":"/absolute/path/modec-store","subject":"account-subject"}
```

```sh
wasm-direct-modec-host config.yaml route journal.json
wasm-direct-modec-host config.yaml events journal.json
wasm-direct-modec-host config.yaml retry journal.json request-id "Recovery reason"
wasm-direct-modec-host config.yaml route-verify journal.json report-name
wasm-direct-modec-host config.yaml route-update journal.json report-name
```

`route` reads one request JSON object per input line and writes its durable
outcome before reading the next request. `events` writes one recorded event
per line. `retry` schedules an undelivered failed request with the supplied
reason; the channel worker or a subsequent `route` call performs the recovery.
`route-verify` checks the configured judgment and response patterns and stores
the named report in the same owner-bound filesystem. It prints the report even
when a candidate fails, then exits unsuccessfully. It does not change patterns
or deliver messages.
`route-update` runs the existing explicit learning cycle, guards `src` in the
working directory against changes, and validates proposals before saving them
to the bound filesystem. Its input configuration must match that account's
saved response configuration. The YAML input is preserved; export the saved
configuration before a later configured update. Reports and failed candidate
details remain available through `modec route-report` under the same account.
The binding selects the same journal used by the saved-session Host and Guest
commands.

`discord` uses that same journal binding and a credential already stored under
the account's `users/<subject-digest>/modec/credentials/` directory:

```sh
wasm-direct-modec-host config.yaml discord journal.json credential-path --intents 33281
wasm-direct-modec-host config.yaml discord journal.json credential-path --intents 33281 --probe
```

Supply the gateway intents granted to the bot; the Host does not infer them.
The configured command rereads its YAML file when processing a request, as the
original service does. It does not publish or synchronize that file into the
dashboard's saved settings. Requests, replies and delivery receipts remain in
the account's wasm-direct-fs journal. `--probe` opens a fresh authenticated
gateway session and succeeds after a heartbeat acknowledgment. It neither
processes incoming messages nor advances the running service's resume cursor.
For a process supervisor, `--control-stdin` explicitly enables one JSON control
object per line: `{"operation":"status"}` or `{"operation":"stop"}`. In that
mode EOF also joins the service and its child processes before returning.
Without that option, closing stdin does not stop the service.

The resident phone/SMS service accepts native Windows COM devices as well as
Linux serial devices. Its AT port is the service's `device`; its PCM port is
the response settings' `audio_input.port`. Windows names are `COM5` or
`\\.\COM5`; the Host opens each port exclusively and verifies the original
8N1, raw, no-flow-control settings. Saving audio settings does not start a
channel. The configured service and PCM deadlines remain unchanged.

Windows serial transfers use overlapped I/O. The existing native-capture
notification pattern carries completion into the owning eDMA socket work;
native callbacks do not call a runtime Waker. Cancellation retains each
buffer until the OS completes it, and service close joins outstanding I/O
before releasing the port. `modec::tests::windows_serial` exercises this
adapter with real Windows named pipes, including duplex binary transfers,
partial reads, cancellation and close/drop lifetime. It does not verify a
physical modem, its serial driver, or delivery to a telephone recipient.

The desktop viewer synchronizes text clipboard contents automatically and
uploads dropped files and folders to the remote user's desktop through the
same filesystem queues. Downloads stay in the file browser.
Pasted browser files use a private location scoped to the authenticated account;
after every upload completes, the controller publishes the file list to the
native clipboard and the viewer sends the paste shortcut. Windows uses CF_HDROP,
macOS uses file URL pasteboard items, and Linux uses the desktop's copy format.
The private location is excluded from the filesystem catalog. Interrupted
uploads are removed before the clipboard changes. Files copied on the host are
offered as expiring account-scoped references, without exposing native paths.
Their snapshots, including empty directories, are stored in wasm-direct-fs and
read through the same queues. A local controller receives them automatically;
without one they can be pasted into the dashboard's filesystem browser.
New staged native files have a 24-hour grace period, refreshed during transfer;
maintenance retains files still referenced by the native clipboard. Unreadable
clipboards leave staging untouched. Expired offers and export snapshots are
removed by a separate core work. Capture preserves
the chosen monitor layout and aspect ratio for native pointer coordinates.
GStreamer captures and composes the selected monitors in their desktop
coordinates. Windows capture, composition and NVIDIA encoding stay in D3D11
memory. A bounded queue drops stale raw frames before encoding. Encoder buffers
carry their timestamps and keyframe flags through the existing core eDMA relay.
Install GStreamer's runtime with the base, good, bad and ugly plugin sets;
no libav plugins are used. On Windows, the per-user and system-wide MSVC runtime
locations are discovered automatically. macOS uses AVFoundation capture and
VideoToolbox encoding; Linux uses X11 capture and available hardware encoders.
Windows probes GStreamer process loopback before offering system audio
independent of the speaker volume and mute setting. The speaker endpoint is
left unchanged; endpoint loopback remains selectable for matching its output.
Linux system audio uses PulseAudio monitor sources. On macOS 14.2 and later,
system audio uses a private CoreAudio process tap and aggregate input device.
Its GStreamer reader lives in the same process, since a private device cannot
be opened by a separate `gst-launch` process. The reader stops before the
aggregate device and tap are released. Capture preserves speaker routing and
mute state. The app bundle supplies `NSAudioCaptureUsageDescription` for the
system recording permission prompt.

The Mac installer is `/install/controller-macos.sh`. It checks the release
SHA-256 values before replacing the app and installs a per-user LaunchAgent.
An unsuccessful service restart restores the previous app and configuration.
The menu-bar application retains the console URL on its menu item; its Cocoa
callbacks do not retain a second controller configuration.

The desktop toolbar can lock the mouse for relative game input. The browser
requests unadjusted movement when available; Windows uses `SendInput`, Linux
uses XTEST, and macOS posts Quartz mouse deltas. Esc, focus loss, input disable
and disconnect release held keys/buttons and exit pointer lock. The ordinary
desktop pointer keeps its absolute, letterbox-aware mapping.

The optional `desktop-trace` build feature records receive, parse, send and
input durations with the native monotonic counter. Its in-memory ring retains
at most 32,768 timing entries; it contains no screen pixels or clipboard text.
After capture and every relay branch have stopped, the controller publishes
`desktop/{session}/timings.json` through `wasm-direct-fs`. The normal build
does not collect these records or add clock calls to the frame path. This
diagnostic does not change the eDMA engine, socket options or encoder settings.

Native session, input, clipboard and timing state each belong to a core task.
Callers submit typed requests through `pipe2` and retain reply ownership until
the task completes. Session shutdown stops capture producers, settles every
submitted receive, and then joins the input, clipboard and timing work. Windows
OLE exports use the Shell's default drop source and its COM object lifetime.

The browser opens the desktop through the local controller's HTTP API and
uses its WebSocket stream for GStreamer video, audio and input messages.
Remote sessions use the controller's direct connection or VPN path. The
desktop HTTP task owns each stream's frame handoff and socket lifetime;
closing a session settles both forwarding directions before releasing its
HTTP connection.

Windows probes DXGI, Windows Graphics Capture and then GDI for the selected
display. A GDI frame is uploaded to D3D11 for the existing GPU conversion and
encoding path. The desktop worker checks access to its input desktop before
starting capture. Its existing session watch stops the `gst-launch` capture
process when access to the input desktop is lost.

교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."

Windows starts the packaged controller in the signed-in user's desktop
session. That process owns the tray icon, display enumeration, capture, KVM,
clipboard and filesystem tasks. Resource owners receive asynchronous work
through core tasks and pipes. The GUI executable keeps native tool output
inside the eDMA process adapter.

Closing a stream releases held input before settling its connections. The
authenticated relay's explicit stop remains observable during cleanup: a
direct input channel that closes first does not turn that requested stop into
a connection-aborted record. A lost connection without a stop retains its
error, as do capture and protocol errors.

The package's `windows.startupTask` activates this same desktop controller.
