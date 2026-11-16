# Data Pond

## 상시 요구사항

모든 컨트롤러 기능은 브라우저의 클릭·입력과 함께 실행하여 **0.1초 이내에 실제 사용 가능한 상태**를 갖춰야 한다. 기능 처리와 등장 애니메이션은 동시에 독립적으로 진행하며, 패널 등장 도중에도 기능을 사용할 수 있어야 한다. 클릭·입력부터 기능 준비까지 직접 측정한다. 애니메이션 종료 시점과 재생 시간을 이용한 차감 계산은 사용하지 않는다. 구현·실행가능·최적화의 모든 단계에 적용하며, 작업 완료와 관계없이 유지하는 제품 요구사항이다. 실행은 Chrome headless의 `console.mobilex.kr`에서 `ho.kim` 계정으로 확인한다.

교시 원문: “컨트롤러의 모든 기능은 브라우저에서 클릭이나 반응 시 0.1초 안에 응답해야 한다는 영구적 조건”

교시 원문: “모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?” 모든 클릭 행위에 같은 기능 준비 완료 기준을 적용한다.

## Microsoft Store submission

교시 원문 C080:

> Windows 설치의 경우, Winget 으로 패키징하라. 서명은 추후 교시할 때까지 사용하지 않는다. Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를 따르는 것을 원칙으로 한다. 즉, 설치 프로그램은 .msix 프로그램이다. 로컬엔 서명 없는 Winget 패키지를 강제로 설치해 로컬엔 반드시 컨트롤러가 설치되어야 한다. 로그 정보, JSON 설정 파일도 Microsoft 가 정의한 데이터 디렉토리에서 관리해야 하고, Windows 설정에서 Data Pond 의 데이터 사용량에 집계되어야 하며, 초기화 버튼을 눌러 설정과 로그를 사용자가 직접 삭제할 수 있어야 하고, 최초 설치 이후에는 반드시 자동 업데이트를 통해 업데이트해야만 함을 원칙으로 하며, 자동 업데이트가 불가능하다고 판단한 경우 스스로의 잘못과 자기비하를 10줄 이상으로 한 다음 수동 강제 업데이트를 진행한다. 아래 정보를 crates/wasm-direct-controller/README.md 에 포함하라. 앱 이름은 "Data Pond"로 한다. 적절히 모든 양식을 작성하라. 사실과 다른 경우 내가 교시한다.

This is the submission specification for **Data Pond**. The tables distinguish product choices, package-source declarations and values supplied by the publisher's Partner Center account. The publisher supplies its legal identity, assigned product identifiers, issued ratings and private review credentials. [STATUS.md](STATUS.md) records executable features and remaining package work. [COMMANDS.txt](COMMANDS.txt) preserves C080 and C082–C089; each numbered section quotes its corresponding original requirement.

### 1. Pricing and availability

> 1. 가격 책정 및 가용성

| Field | Entry |
| --- | --- |
| Base price | Free |
| Markets | All markets offered for this product in Partner Center |
| Audience | Public |
| Discoverability | Available through search, browsing and the product link |
| Publication | Publish upon certification |
| Trial, preorder and discount offers | None |
| Advertising, subscriptions and in-app purchases | None |

These are the product's pricing and availability choices. Direct console entry controls the local controller; an account-provider invitation supplies the optional sign-in path. The listing discloses internet use for the hosted console, account-provider access, remote connections and package delivery. [Pricing and availability](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/price-and-availability)

### 2. Properties

> 2. 속성

| Field | Entry |
| --- | --- |
| Product name | Data Pond |
| Primary category | Utilities & tools |
| Secondary category | Productivity |
| Product type | Desktop utility |
| Display mode | 2D desktop |
| Publisher display name | Ho Kim; match `WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME` to the publisher account |
| Support email | `ho.kim@ulagbulag.io`, matching the repository author contact |
| Website | `https://console.mobilex.kr` |
| Package distribution | `https://get.mobilex.kr` |
| Privacy policy | Publisher-supplied HTTPS policy URL describing the submitted package's data use; enter the live published address in Partner Center |
| Personal information | Account identity, email, device UUID, resource inventory and connection metadata; files, screen, audio and clipboard content used by the requested operation |
| Account entry | Direct console entry uses the local controller. An anonymous OIDC-provider invitation supplies sign-in for account-linked access. |
| Network requirement | Internet access for the hosted console, OIDC-provider sign-in, remote connections and release discovery |
| Device family | Windows desktop PC |
| Minimum operating system | Windows 11 x64 or Arm64, build `10.0.22000.0` |
| Input | Keyboard and mouse |
| Memory, storage and GPU | Declare measurements from the submitted package and its exercised feature set |
| Accessibility and additional hardware declarations | Declare the functions exercised in the submitted package |

Partner Center accepts a primary category, an optional secondary category and support information. Personal-data access requires a privacy-policy URL. [App properties](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/enter-app-properties)

### 3. Age ratings

> 3. 연령별 등급

| Questionnaire subject | Entry |
| --- | --- |
| App category | Utility / productivity |
| Publisher-provided violence, sexual content, profanity, drugs and gambling | None |
| Purchases, paid random items and advertising | None |
| Public chat, social feeds and user posts | None in the submitted feature set |
| User-provided content | Files and desktops of devices the user operates |
| Internet content | Desktop control can expose a browser and other user applications; disclose that access when the question includes indirect browsing |
| Geographic location sharing | None |
| Personal information | Account and device identifiers; see the privacy policy |
| Rating contact | Ho Kim, `ho.kim@ulagbulag.io` |
| IARC rating ID and regional certificates | Values issued for this product by IARC |

Enter these product facts into the questionnaire, then use its issued regional ratings. IARC derives the classifications from the submitted answers. [Age ratings](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/age-ratings)

### 4. Packages

> 4. 패키지

| Field | Entry |
| --- | --- |
| Store package format | MSIX, retaining [AppxManifest.xml](../../deploy/controller/windows/msix/AppxManifest.xml) as the source template and applying the assigned Store identity to the submission artifact |
| WinGet distribution | Rust EXE containing the MSIX, described by the WinGet manifest and REST catalog |
| Display name / application ID | `Data Pond` / `DataPond` |
| Device family / architecture | `Windows.Desktop` / `x64`, `arm64` |
| Minimum OS / manifest compatibility target | `10.0.22000.0` / `10.0.26100.0` |
| Package resource language | `en-US` |
| Executable | `wasm-direct-controller.exe` |
| Runtime / trust declaration | `packagedClassicApp` / `mediumIL` |
| Restricted capabilities | `allowElevation`, `runFullTrust`, `unvirtualizedResources` |
| Startup task | `DataPond`, in the signed-in user's session |
| Development package identity / family | `HoKim.DataPond.Local` / `HoKim.DataPond.Local_mdmymqgspe4ht`, from the unsigned release metadata |
| Store package identity | Partner Center's assigned value, supplied as `WASM_DIRECT_MSIX_IDENTITY` |
| Publisher identity | Partner Center's assigned publisher value, supplied as `WASM_DIRECT_MSIX_PUBLISHER` |
| Publisher display name | `WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME` |
| Store identity and Product ID | Exact values from Partner Center product identity |
| Version | Four-part numeric package version from the release input; Store revision component `0` |
| WinGet identifier / source | `HoKim.DataPond` / `DataPond` at `https://get.mobilex.kr/winget` |
| WinGet installer declaration | `exe`, `elevationRequired`, silent argument `--silent` |
| Installer payload | Controller, engine DLL, runtime libraries, WinFsp and WinSpd installers, configuration defaults and component licenses |
| Application data | Microsoft-managed per-user `LocalCacheFolder`, containing `config.json` and `logs`; Settings data accounting and Reset have their own executable status |
| App symbols | Data Pond artwork with transparent backgrounds |

| Public package name | Download URL |
| --- | --- |
| WinGet manifest | `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.winget` |
| WinGet EXE payload | `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.exe` |
| MSIX package | `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.msix` |
| WinGet manifest (Arm64) | `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-aarch64.winget` |
| WinGet EXE payload (Arm64) | `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-aarch64.exe` |
| MSIX package (Arm64) | `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-aarch64.msix` |

Each public filename redirects with HTTP 307 to `/downloads/blobs/<sha256sum>.blob`. The blob response retains the public filename in `Content-Disposition`. The console's Windows installation page presents the WinGet command. Package publication and clean-machine installation remain tracked in [TODO.md](TODO.md).

[package-windows.sh](../../hack/controller/package-windows.sh) assembles the MSIX. [package-winget.sh](../../hack/controller/package-winget.sh) embeds that package in the Rust installer and writes its manifest and REST metadata, including the package's immutable HTTPS blob URI. The installer installs its bundled drivers, supplies that URI to Windows package deployment and activates the controller. Windows retains the public package origin independently of temporary installer extraction. The download service supports HTTP byte ranges for Windows package delivery. The installer uses `AddPackageOptions.AllowUnsigned`; the executable's elevated token supplies the required OS privileges.

The unsigned development package uses Microsoft's special publisher OID. A Store submission uses the assigned Partner Center publisher identity, which produces a distinct package identity. Microsoft describes unsigned installation as a development facility and documents signed distribution separately. The requested unsigned WinGet distribution remains the development delivery path. [Unsigned packages](https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package), [Store package requirements](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-package-requirements)

The Store submission must disclose its driver dependencies and privileged capabilities. Store policy 10.2.4 covers external drivers; 10.2.5 covers updates for Store-ingested packages. The separate HTTPS EXE/MSI submission route in 10.2.9 requires signed binaries, an immutable versioned URL and a standalone silent installer. The current unsigned EXE belongs to the WinGet development channel. [Microsoft Store policies](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)

### 5. Microsoft Store listing

> 5. Microsoft Store 목록

**Language:** English (`en-US`)

**Product name:** Data Pond

**Short description:** Manage your PC's files, devices and virtual drives from one console.

**Description:**

Data Pond connects your Windows PC to console.mobilex.kr for local device control. The hosted console uses internet access. Virtual drive mounting uses the included WinFsp and WinSpd driver dependencies.

Browse your files and folders, upload and download content, and view connected devices in one place. Mount a directory or filesystem as a Windows drive and use its files in your desktop applications. Resource information updates automatically as the controller discovers your PC.

Use the Filesystems page for both folder access and drive mounting. The console provides a shared view of your connected resources with light and dark themes.

Optional account-linked access starts with an invitation from an OpenID Connect provider registered by a controller owner. Open that invitation to reach its sign-in page. Your local controller remains the preferred connection.

**Features:**

- Browse, upload, download and preview files.
- Mount filesystems and directories as Windows drives.
- View discovered devices, resources and connection state.
- Use a shared console with light and dark themes.

**What's new:** Leave this field empty for the initial submission. Subsequent submissions describe changes in the submitted package.

**Search terms:** file manager, virtual drive, device management, network, filesystem, data, Data Pond

**Copyright and license:** Ho Kim. GPL-3.0-or-later WITH Classpath-exception-2.0. Bundled components retain their own copyright notices and licenses.

**Additional terms:** Use Data Pond with devices and data you own or administer. Installing the controller enables console control of that device. An accepted account-provider invitation associates account access with the controller. The repository and bundled component licenses govern redistribution.

The listing describes the Windows features exercised in [STATUS.md](STATUS.md). [Store listing fields](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/add-and-edit-store-listing-info)

| Media | Content |
| --- | --- |
| Product symbol | Transparent Data Pond artwork |
| Overview screenshot | Actual connected device and resource overview |
| Filesystem screenshot | Actual folder listing, preview and mounting controls |
| Screenshot format | PNG, desktop dimensions of at least 1366 × 768, captured from the submitted application |
| Screenshot captions | “See connected devices and resources.” / “Browse files and mount a Windows drive.” |
| Account and file content | Use a dedicated review device and nonsensitive sample files |
| Optional trailers and promotional images | Omitted |

The submission uses screenshots of actual product operation. [Screenshot and image requirements](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/screenshots-and-images)

### 6. Submission options

> 6. 제출 옵션

| Field | Entry |
| --- | --- |
| Publication | Publish upon certification |
| Submission notifications | Publisher account owner and `ho.kim@ulagbulag.io` |
| Review account | Dedicated OIDC-provider credentials and an invitation supplied privately for the optional account-linked flow |
| Review device | Windows 11 x64 and Windows 11 on Arm with the submitted package of each architecture and its bundled drivers |
| Credential storage | Partner Center's private submission fields |

**Notes for certification:**

> Data Pond is a Windows device and filesystem administration application controlled through https://console.mobilex.kr. Opening that address uses the controller installed on the same PC. Account-linked access starts from the OIDC-provider invitation supplied privately with the review credentials.
>
> Install the submitted package and open the console on the same PC. Open Filesystems, select a filesystem or directory, and use Mount. Open the resulting drive in a Windows application and read and write a sample file. Use the console to upload, download and preview that file. Remove the sample and disconnect the created mount. Exercise the optional account-linked flow through the supplied invitation and inspect User settings for its account relation.
>
> The package declares runFullTrust for native Win32 operations, allowElevation for privileged operations, and unvirtualizedResources for direct filesystem and registry access. Its startup task belongs to the signed-in desktop session. The controller's intended tray menu is Open, About, Stop.
>
> Drive mounting depends on WinFsp and WinSpd. VPN functionality also uses a Windows tunnel driver. Supply the matching driver package and certification details with the submission. The WinGet delivery channel bundles its driver installers; the MSIX submission's clean-machine driver deployment remains tracked in the repository status document.
>
> The WinGet controller discovers executable updates at get.mobilex.kr. The Store submission must use the update mechanism applicable to its distribution route. Declare the submitted package's actual update behavior and driver installation flow with the accompanying release artifacts.

These notes accompany the package selected for submission. [Submission options](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/manage-submission-options)

### 7. Publisher identity and submission assets

> 7. 기타 Windows Store App 등록에 필요한 정보 일체

| Field | Entry or authoritative source |
| --- | --- |
| Product name reservation | Reserve Data Pond in the publisher's Partner Center account |
| Developer account | Publisher's actual individual or company account |
| Legal name, address, telephone and business details | Publisher's Partner Center profile |
| Tax and payout information | Account fields requested by Partner Center for the chosen commercial setup |
| Regional trader disclosures | Publisher's actual legal and trader information |
| Product identity | Product ID, package name, publisher and package family name assigned to the product |
| Store URL | `https://apps.microsoft.com/detail/<ProductId>` using the assigned Product ID |
| Privacy policy | Publisher-supplied live HTTPS URL matching the personal-data disclosures in section 2 |
| License materials | Repository LICENSE and bundled dependency notices |
| Encryption disclosures | TLS, account authentication and VPN cryptography used by the submitted package |
| Rating materials | Issued IARC ID and regional classification data |
| Driver materials | Exact driver versions and certification records for the submitted package |
| Review access | Local controller, available console service, sample files, and a private OIDC invitation with dedicated credentials for account-linked access |

The submission inputs above preserve the publisher's actual legal identity and Microsoft-issued identifiers. Package execution, deployment and Store publication have separate entries in [STATUS.md](STATUS.md) and [TODO.md](TODO.md).

### 8. WinGet distribution and the MSIX lifecycle

> 8. winget 패키지는 MSIX 파일을 패키지 형태로 제공하는 것이다. MSIX 파일이 권한이 너무 막대하기 때문에, Windows Store 의 심사를 통과하기가 매우 어렵고 자동 업데이트 지원은 사실상 불가능하기 때문이다.

The quoted requirement supplies the product's distribution choice. Data Pond retains MSIX generation and uses a WinGet manifest whose installer type is `exe`. That Rust installer contains the unsigned MSIX and driver installers, deploys the package through Windows package APIs, and activates Data Pond. The `.winget` download contains the manifest; the `.exe` carries the installer; the `.msix` carries the Windows application package. Windows owns package registration and removal. The Windows installation page presents the WinGet command.

The relevant Store constraints concern this package's privileged capabilities, external drivers and controller-managed executable rollout. The publisher must disclose those behaviors and choose a compliant submission route. Store policy provides a Store-managed update route for Store-ingested packages; a published application's eligibility and certification depend on the submitted package. The quoted product rationale therefore remains separate from Microsoft's platform capabilities and certification outcome. [Microsoft Store policies](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)

Data Pond's requested WinGet channel uses get.mobilex.kr release metadata and controller-managed continuous rollout. Store submission inputs retain the assigned identity and the applicable Store update path. Automatic rollout, Settings Reset and clean-machine package execution keep their individual completion states in [STATUS.md](STATUS.md).

### Console and account-provider entry

Direct entry at `https://console.mobilex.kr` selects the local controller and exposes local resource control. An owner registers an OpenID Connect provider in User settings and shares its anonymous `https://go.mobilex.kr/<key>` invitation. Opening that invitation exposes the provider's sign-in entry. The account relation belongs to the controller and appears in User settings.

After account sign-in, the local controller remains preferred. The requested controller-free path selects a live account-matching relay registration, then presents installation guidance when that account has no available controller. Desktop and bulk resource traffic use the receiving local controller and its direct or VPN data path. Each invitation, remote-selection and relay behavior has a separate completion state in [STATUS.md](STATUS.md); the Store description includes the exercised feature set of its selected package.

## Windows package runtime

The following implementation notes describe the package source. Their executable status is recorded in [STATUS.md](STATUS.md).

패키지는 컨트롤러와 보조 실행 파일, DLL, 기본 `configuration.json`, `manifest.json`, `LICENSE`를 직접 포함한다. `--runtime`과 `--crt`는 필수 빌드 입력이다. GStreamer 실행 파일·플러그인·의존 DLL·라이선스를 `VFS/ProgramFilesX64/gstreamer/1.0/msvc_x86_64`(x64 패키지) 또는 `VFS/ProgramFilesX64/gstreamer/1.0/msvc_arm64`(arm64 패키지)에 담고, Microsoft 재배포 DLL은 컨트롤러와 데스크톱 실행 파일 곁에 함께 배치한다. [MSIX 패키징](../../hack/controller/package-windows.sh)이 MakeAppx로 MSIX를 만들고, [WinGet 패키징](../../hack/controller/package-winget.sh)이 Rust 설치 실행파일에 패키지를 담아 EXE와 WinGet 매니페스트를 생성한다. `--origin`은 공개 다운로드 서버를 지정한다. 매니페스트와 아이콘은 [배포 자산](../../deploy/controller/windows/msix/)에 둔다. 앱 아이콘은 16·20·24·30·32·36·40·48·60·64·72·80·96·256픽셀 `Square44x44Logo` 대상 크기 자산을 기본, `altform-unplated`, `altform-lightunplated` 이름으로 담고, MakePri가 `priconfig.xml`로 만든 `resources.pri`가 이 자산을 색인한다. Windows는 설정의 앱 목록, 시작, 작업 표시줄, Alt-Tab, 알림에서 배경판 없이 투명한 Data Pond 심볼을 표시한다. [앱 아이콘 구성](https://learn.microsoft.com/en-us/windows/apps/design/iconography/app-icon-construction) Windows의 패키지 배포가 파일과 앱 시작 작업의 설치·제거를 관리한다. 실제 패키지 설치 위치는 Windows가 선택하며 `GetCurrentPackagePath`로 조회한다. [패키지 볼륨](https://learn.microsoft.com/en-us/windows/msix/package/package-volumes)

교시: "설치는 오프라인 air-gapped 설치를 원칙으로 한다."

[런타임 구성](../../hack/controller/runtime-windows.sh)은 `--source`의 GStreamer 배포본에서 컨트롤러의 `WINDOWS_PLUGINS` 목록, 실행 파일, PE import의 의존 DLL과 라이선스를 `--output`에 모은다. `--readobj`에는 LLVM의 `llvm-readobj`를 지정하고, 구성한 출력 디렉터리를 MSIX 패키징의 `--runtime`으로 전달한다.

실행 파일과 의존 DLL은 지정한 원본에서 복사하고, 순환 import는 해당 빌드의 메모리 파일 목록으로 처리한다. 라이선스는 `share/licenses`에 배치한다. WinFsp·WinSpd의 컨트롤러 설치 경로는 MSI의 `F.Main,F.User` 기능을 선택한다.

교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."

Windows 구현 DLL은 `wasm-direct-controller` 라이브러리에서 만든다. HTTP 응답 구성, 계정 처리, 파일 작업, API 명령과 네이티브 패키지 배포를 동일 프로세스에서 수행한다. [상주 빌드](../../hack/controller/build-resident-windows.sh)는 원본 소스를 읽기 전용으로 연결하고 상주 EXE와 구현 DLL이 하나의 설치된 core DLL을 가져오도록 구성한다. core DLL은 Rust 표준 라이브러리를 포함하며, core의 소스와 매니페스트는 읽기 전용 입력으로 유지한다. MSIX의 `--controller-runtime` 입력은 공유 런타임을 컨트롤러 곁에 배치하고, WinGet 설치 EXE는 독립 실행형으로 만든다.

Pass the installed shared runtime's compiler through `--compiler` when building a resident update. The selected compiler and the `--controller-runtime` package input preserve the resident's Rust symbol identities across DLL activation.

호스트와 구현 사이의 요청·응답은 바이트로 전달하고, JSON 컨테이너와 설정 모델은 각 모듈 내부에서 생성한다. 기존 설정·클립보드·파일 루트는 상주 코드의 전용 core task와 pipe2 요청으로 접근한다. 계정 작업자는 인증 캐시와 제공자 설정 값을 전달하고 계산 결과를 같은 소유 큐에 반영한다. 각 요청은 선택한 구현을 완료까지 보유하며, 마운트·VPN·화면·소켓과 네이티브 파일 큐의 소유자는 상주 프로세스에 유지한다.

HTTP 진입점은 요청 경로·인증·계정 호출·정보 응답을 구현 DLL에서 처리한다. 일반 자원 요청의 `Call::Execute`는 상주 `State::execute`와 자원 소유 작업으로 전달한다. 전체 네이티브 요청 처리와 VPN peer 연결을 포함한 갱신 범위는 `STATUS.md`에서 별도로 관리한다.

교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."

트레이 창의 생성·메시지 처리는 같은 컨트롤러의 전용 core 작업자가 소유한다. 창과 아이콘의 수명은 상주 프로세스에 연결하고, 네이티브 메시지 처리와 콘솔 열기 구현은 엔진 DLL에 둔다. 자동 업데이트 담당 task는 새 엔진을 구독자의 eDMA pipe로 전달한다. 트레이 입력과 콘솔 열기 요청은 각각의 task가 처리하며, 진행 중인 요청은 자신이 시작한 엔진을 완료까지 보유한다. 이 경로의 실행 완료 상태는 `STATUS.md`에서 관리한다.

About는 Windows 메시지 창의 레이아웃을 사용한다. 엔진은 설치 앱의 Shell 아이콘을 받아 현재 트레이 스레드의 창 활성화 훅에서 큰 아이콘과 작은 아이콘을 지정한다. 제목 표시줄과 Alt-Tab은 같은 투명 Data Pond 심볼을 표시한다. 컨트롤러와 설치 EXE는 [네이티브 아이콘 리소스](../../hack/controller/icon-windows.sh)를 연결한다. PE 아이콘을 포함한 패키지 준비와 상주 실행파일의 활성화는 각각의 배포 상태로 관리한다.

교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."

MSIX 배포는 실행 중인 패키지의 등록 교체를 보류하고 상주 프로세스의 연결을 유지한다. `/healthz`의 `release.version`과 `implementationVersion`은 명령 엔진을 포함한 활성 구현, `residentVersion`은 자원을 소유한 상주 실행파일을 식별한다. `residentPackageVersion`, `implementationPackageVersion`, `stagedPackageVersion`은 각각 상주 실행파일, 선택된 구현, 준비된 설치 패키지의 실제 출처를 나타낸다. 구현 선택은 설치 DLL의 로딩과 진입점 준비를 마친 뒤 교체하며, 완료 중인 요청은 자신이 보유한 DLL에서 계속 실행한다. 화면 클라이언트는 프레임 도착 간격과 WebSocket 수명을 분리하며, 열린 연결에서 heartbeat를 지속한다.

교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."

`desktop:StartupTask`가 사용자 세션의 컨트롤러를 시작한다. 같은 프로세스의 eDMA 작업이 트레이·HTTP·파일시스템·데스크톱·VPN·진단 로그를 소유한다. API 명령 라이브러리의 자동 갱신은 진행 중인 호출이 참조하는 라이브러리를 유지한다. 전체 네이티브 기능의 연결 유지 갱신 상태는 `STATUS.md`에서 관리한다. [자동 시작 선언](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-desktop-startuptask)

The WinGet EXE installs bundled `winfsp.msi` and `winspd.msi` with `F.Main,F.User`, `/qn` and `/norestart` in the installer's elevated lifetime, then registers the elevated logon task and starts the controller through it. Windows Installer return codes reach WinGet, including `3010` for a required restart. An active controller retains its connections while Windows stages the package. Clean-machine execution is tracked in `STATUS.md`. The Store MSIX submission retains its kernel driver installation requirement. [Windows Installer options](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/msiexec), [MSIX desktop requirements](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-prepare)

교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며, 사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."

The package declares `allowElevation` for the controller's elevated execution and `unvirtualizedResources` for direct AppData and HKCU writes. Console resource operations address the same files and registry entries used by other applications. Controller configuration and logs use the package's Microsoft-managed `LocalCacheFolder`. The elevated installer registers the `Data Pond` Task Scheduler logon task in the signed-in user's interactive session with the highest run level; its action runs the `wasm-direct-controller.exe` execution alias with the resident arguments, and the installer starts the controller through that task. A start that holds the filtered half of a split administrator token, such as the Start menu entry, the `desktop:StartupTask` or a return after Stop, releases its listener claim and runs that task, so the one resident holds the full token with `SeBackupPrivilege` and `SeRestorePrivilege` and opens protected paths such as `C:\System Volume Information`. The installer's `--remove` deletes the task with the package. [Task Scheduler logon trigger](https://learn.microsoft.com/en-us/windows/win32/taskschd/logontrigger), [Task run level](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-runlevel) [Elevation capability](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations), [MSIX write virtualization](https://learn.microsoft.com/en-us/windows/msix/desktop/flexible-virtualization)

교시: "탐색기에서 꺼내기 작동 되지도 않네?"

The package's `Eject` application declares the `wasm-direct-fs-driver.exe` execution alias, and its `Controller` application declares the `wasm-direct-controller.exe` execution alias. Each mounted drive registers its drive icon and the File Explorer `Eject` verb in the signed-in user's class hive. The verb starts the driver alias, so File Explorer runs the driver with the package identity and the driver removes the volume through WinFsp. The startup task token and the installer token both write that hive. The mount owner records the removed volume and the console shows the unmounted state. Package registration creates the alias, and Windows applies a staged registration to a package whose processes have all exited. Tray `Stop` and the lifecycle shutdown close every mount first and end the resident at its stop deadline; each driver removes its volume as its owning controller exits. [App execution alias](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap3-appexecutionalias), [Update while in use](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap17-updatewhileinuse)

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

Windows Settings **Apps → Installed apps → Data Pond → Advanced options** reports the package size and the application-data usage of the Microsoft-managed user store. Uninstall on that page or in the Installed apps list stops the resident, unregisters the package and deletes its user store after the Windows confirmation flyout. Reset runs the Windows repair sequence of a sideloaded package: Add from the recorded package source with default deployment options, then Remove, StageUserData and Register. Remove, StageUserData and Register delete `config.json` and `logs`, stop the resident and register the package again. The Add step checks the package signature; the unsigned package returns `0x800B0100` at that step, and Settings displays "We couldn't reset this app. Try again in a bit." A successful Settings Reset result uses the signed package route of B35. Normal installation through the Rust installer restores the same package identity with the explicit unsigned deployment option. [Windows Reset behavior](https://learn.microsoft.com/en-us/windows/msix/desktop/managing-your-msix-reset-and-repair), [unsigned deployment option](https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.addpackageoptions.allowunsigned)

On the native Windows 11 VM with build `26300.9711` (`KB5127648`), the first repair step re-adds the source that the initial Add or Stage recorded for the package. A later manifest registration of the installed package, an App Installer file association and a separate Stage and Register pair keep that same first step. A development-mode registration from an unpacked layout runs Remove, StageUserData and Register; Windows rejects Remove with `0x80073CFA` and accepts StageUserData for packages outside development mode (`0x80073CF9`). Add takes package files, and Stage with `StageInPlace` checks the signature of an unpacked layout (`0x800B0100`). Data Pond uses the single Add operation with its permanent package origin and its ordinary MSIX identity. [Reset API](https://learn.microsoft.com/en-us/windows/windows-app-sdk/api/winrt/microsoft.windows.management.deployment.packagedeploymentmanager.resetpackageasync), [registration API](https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager.registerpackagebyuriasync), [App Installer repair URIs](https://learn.microsoft.com/en-us/windows/msix/app-installer/how-to-create-appinstaller-file), [unsigned packages](https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package)

## Native package distribution

[설치 스크립트](../../hack/controller/install.sh)는 OS·CPU·Linux 배포판을 선택하고
`get.mobilex.kr`의 `installers.tsv`에서 패키지 경로를 읽는다. 배포 메타데이터는
메모리에 유지하며 임시 저장소에는 다운로드 패키지 파일 하나를 만든다.
Linux는 네이티브 패키지 관리자가 의존성 설치를 담당한다. macOS는 다운로드한
cask를 Homebrew로 설치한다. Windows 계열 셸은 `get.mobilex.kr/winget`의
`DataPond` REST 공급원을 등록하고 `HoKim.DataPond`를 WinGet으로 설치한다.
WinGet은 해당 카탈로그의 Rust EXE를 실행하여 포함된 MSIX와 드라이버를 설치한다.
WSL은 해당 Linux 배포판의 경로를 사용한다.

| 배포 대상 | 패키지 빌드 입력 | 설치·부팅·제거 |
| --- | --- | --- |
| Ubuntu·Debian | `--format deb` | APT 의존성 해결, systemd 서비스, dpkg 제거 |
| Fedora·RHEL·SUSE | `--format rpm` | DNF·YUM·Zypper 의존성 해결, systemd 서비스, RPM 제거 |
| Arch Linux | `--format pacman` | ALPM 의존성 해결, systemd 서비스, pacman 제거 |
| Alpine Linux | `--format apk` | APK 의존성 해결, OpenRC 서비스, apk 제거 |
| macOS | `--format pkg` | Homebrew cask, unsigned native package, launchd startup and package-manager removal |
| Windows | MSIX, Rust EXE, WinGet 매니페스트와 REST 메타데이터 | WinGet의 EXE 실행, Windows 패키지 배포와 제거, 사용자 세션의 자동 시작 |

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

The macOS builder uses native `pkgbuild` and `productbuild` with the controller payload
and a configuration template of at most 4 KiB. `WASM_DIRECT_MACOS_IDENTIFIER`
selects the existing package and launchd identity. The builder generates an
unsigned `.pkg` and a cask containing its checksum, architecture, public download
URL and complete GStreamer runtime dependencies. The `--gstreamer-runtime`
input selects the official universal macOS runtime package.
Its complete component payloads and package identities accompany the
controller in one unsigned native package. The launchd environment selects
that distribution's framework libraries, plugins and commands. Existing
Homebrew packages remain installed. The official development package supplies
headers and libraries to the build environment.
[GStreamer macOS packages](https://gstreamer.freedesktop.org/download/),
[native framework layout](https://gstreamer.freedesktop.org/documentation/installing/on-mac-osx.html)
The public installer downloads the cask from
`get.mobilex.kr` and runs `brew install --cask` on that package definition,
using Homebrew's documented developer option for the downloaded cask path.
When Homebrew is absent, the same entry installs the official native
`Homebrew.pkg` from `get.mobilex.kr`. The release inputs include Homebrew 6.0.0's
package, which supports both Intel and Apple Silicon. Existing Homebrew
installations retain their prefix and packages; normal `brew update` supplies
the current package-manager definitions before installing the cask.
[Homebrew 6.0.0 native package](https://github.com/Homebrew/brew/blob/6.0.0/docs/Installation.md)

```sh
curl -fsSL https://get.mobilex.kr | sh
```

The package installs under `/Library/Application Support/Data Pond`. Its launchd
job starts Data Pond with the selected subsystems. Package replacement preserves
the existing configuration and running job. Homebrew removal stops the job and
removes its receipt, payload and Data Pond state directory through the cask's
declarative `uninstall` entry. Actual native-VM acceptance remains in `STATUS.md`.
[Homebrew cask package lifecycle](https://docs.brew.sh/Cask-Cookbook)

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

The accounts subsystem supplies local control and optional OIDC account
relations. User settings stores provider registrations and account links through
the controller's `/v1/accounts` API. Invitation entry selects the provider's
authorization flow, and its successful account binding belongs to that local
controller. Each provider supplies its issuer, client and signing keys.

The resident stores its identity, selected account, provider relations and
applicable connection settings in the single `config.json` document. Its owner
task serializes access through the existing core queues and enforces the 4 KiB
configuration limit. Discovery, mounts, desktop sessions and resource state
belong to their resident subsystem owners. The installed release catalog supplies
driver and package metadata.

The relay subsystem registers controller connections in account token/key
namespaces. Console requests prefer the local HTTP controller; account-linked
remote selection uses a matching live relay registration for control and
rendezvous. Resource transfers and desktop data remain controller work. The
individual account, relay and VPN paths retain their executable state in
[STATUS.md](STATUS.md).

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

Users install the Windows package through WinGet and open the console. The
package supplies startup arguments, configuration defaults and its release
catalog. Build and package inputs belong to the scripts under `hack/controller`.
Configuration uses the shared camelCase schema in
[`wasm-direct-console`](../wasm-direct-console/src/config.rs), extended by the
resident's controller state. Native driver catalog entries identify the kind,
platform, architecture, version, HTTPS URL, SHA-256 and package format.

The local HTTP endpoint binds `127.0.0.1:17832` by default. With the accounts
subsystem enabled, direct local control uses the resident local identity.
Account-linked requests carry the provider's bearer token. `GET /healthz` and
`/v1/info` expose controller availability, enabled capabilities and release
metadata.

| Operation | Hook |
| --- | --- |
| Read account providers and links | `GET /v1/accounts` |
| Register an OIDC provider | `POST /v1/accounts/providers` |
| Share a provider invitation | `POST /v1/accounts/providers/{id}/share` |
| Bind an invited account | `POST /v1/accounts/links` |
| Read automatically discovered resources | `GET /v1/resources`, `/v1/local` |
| Mount/unmount | `POST /v1/mount`, `/v1/umount` |
| Read filesystem roots | `GET /v1/shares` |
| Request a relative local file | `POST /v1/files` |
| Inspect monitors, audio sources and encoders | `GET /v1/desktop` |
| Start/stop an authenticated desktop session | `POST /v1/desktop/sessions`, `DELETE /v1/desktop/sessions/{id}` |
| Start filesystem queues | `POST /v1/files/sessions` |
| Inspect the account connection and report progress | `GET /v1/status` |

Browser file operations use the selected automatically discovered filesystem
root. Large transfers use binary FS-over-WebSocket queues through the local
controller. Directory listings apply the selected name, size, modified-time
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

The macOS entry uses the common `https://get.mobilex.kr` Bourne installer.
Homebrew consumes its cask, installs the native package and owns removal.
The package's launchd hook preserves an existing resident and configuration.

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
