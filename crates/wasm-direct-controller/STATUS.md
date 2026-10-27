실행가능은 Chrome headless의 실제 콘솔 실행으로 해당 범위의 동작을 마친 상태다.
최적화는 실행가능한 기능이 대역폭·지연시간 등 성능 목표까지 달성한 상태다.
병렬 에이전트마다 단일 OS의 단일 항목 하나를 구현중으로 점유한다. 작업 중인 에이전트 수와 점유 항목 수는 같으며, 각 에이전트는 점유 항목을 완료한 뒤 다음 항목을 시작한다. 같은 공유 저장소와 도메인을 사용한다. Windows 준비를 마친 뒤 다른 OS 항목을 진행한다. 부재는 요구 동작의 완성본이 없는 상태이며, 부분 구현의 존재와 구분한다.
후속 교시 전까지 병렬 에이전트는 Windows VS Code 전담 1기만 사용한다. 주 에이전트는 표의 위에서부터 미완료 Windows 항목을 하나씩 점유한다.
각 에이전트는 독립적으로 작업한다. 에이전트 간 상호작용·통신·대화와 중앙 감독을 금지한다. 완료한 항목을 직접 실행가능으로 표시하고, 비어 있는 다음 항목 하나를 직접 점유하여 진행한다.
완료한 OS 항목은 ☑ 실행가능 또는 ☑ 최적화로 표시한다.
모든 컨트롤러 기능과 모든 클릭 행위는 브라우저의 클릭·입력부터 실제 사용 가능한 상태까지 0.1초 이내다. 기능 처리와 애니메이션은 독립적으로 동시에 진행한다. 실행가능 단계부터 적용하는 영구 조건이다.
하드웨어 대역폭·드라이버 성능 목표의 최적화는 모든 기능이 실행가능해진 뒤 진행한다.

| 주요 기능                            | Windows    | Linux  | macOS  |
| ------------------------------------ | ---------- | ------ | ------ |
| 컨트롤러 상주·설치                   | ☐ 구현중   | ☐ 부재 | ☐ 부재 |
| 연결을 유지하는 자동 업데이트        | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| WS 세션 기반 콘솔 릴레이            | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| WinGet·배포판·Homebrew 설치 패키지    | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| VS Code extension                    | ☐ 구현중   | ☐ 부재 | ☐ 부재 |
| 단일 JSON·생애주기 로그·메모리 상태    | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| Microsoft 앱 데이터·사용량·초기화    | ☐ 부재     | — | — |
| get 배포 파일·버전 공표              | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| VM 설치·부팅·삭제                    | —          | ☐ 부재 | ☐ 부재 |
| 설치 소개·OS 심볼·다운로드 안내       | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| 파일시스템 마운트 버튼·탭 통합         | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| Dock·패널 환경 대시보드 배치          | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| 자동 리소스 조사·UUID·토폴로지       | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| FS-over-WebSocket 마운트·읽기·쓰기   | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| NVMe-over-WebSocket 마운트·읽기·쓰기 | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| 스토리지 대역폭·지연시간             | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| 브라우저 파일 관리·자동 갱신         | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| 알림·우측 패널                       | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| 가운데·목록·환영 화면 정렬           | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| Data Pond 대표 심볼·드라이브 아이콘·투명 배경 | ☐ 부재 | ☐ 부재 | ☐ 부재 |
| 단일 컨트롤러·트레이 메뉴·파일시스템·원격 데스크톱 응답 복구 | ☐ 부재 | ☐ 부재 | ☐ 부재 |
| 콘솔 응답 유지                       | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| 원격 데스크톱·KVM·오디오·동기화      | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| 직접 연결·홀펀칭·VPN 인터페이스      | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| 로컬 백엔드·stateless 콘솔           | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| PolyASM·Wasm 바이트코드 오프로딩      | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| 화면·파일·마운트 동시 실행           | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| 터미널 창 없는 프로세스 실행         | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| 자동 등록·구성 경로                  | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| 마운트 해제·컨트롤러 종료 시 정리       | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| 연결 가능한 장치·리소스만 표시        | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| Monokai 블랙·화이트 테마              | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
| 전체 장치 아이콘의 Data Pond 표식    | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| 라우팅 탭                            | ☐ 부재     | ☐ 부재 | ☐ 부재 |
| modec·채널·응답체계                  | ☐ 부재     | ☐ 부재 | ☐ 부재 |

| 담당자 | 점유 OS | 점유 항목 |
| --- | --- | --- |
| windows_package | Windows | VS Code extension |
| root | Windows | 컨트롤러 상주·설치 |

각 담당자는 자신의 항목을 Chrome headless의 console.mobilex.kr에서 ho.kim 계정으로 실행한다. Linux와 macOS의 설치·부팅·제거는 Windows 준비를 마친 뒤 VM에서 실행한다.
사용 중인 Windows 화면에 입력을 보내거나 창을 활성화하는 검증은 제외한다. Chrome headless의 콘솔 화면과 로그로 작업하며 설치에 필요한 화면만 사용한다.

Windows 설치 안내는 WinGet 설치 명령만 표시하고 가운데 Flex 정렬을 적용한다. MSIX 언급·다운로드 버튼과 WinGet 다운로드 링크는 설치 안내에서 제거한다. 배포 계층은 GUI 없는 무서명 Rust EXE와 WinGet 매니페스트를 제공하며 매니페스트의 설치 형식은 `exe`다. EXE에 포함한 패키지는 관리자 권한의 Microsoft 패키지 API로 배포하여 설치·제거와 앱 데이터 사용량·초기화를 연결한다. MSIX 생성 코드는 Windows Store 제출용으로 유지한다. 사용자 교시 "Key 는 절대 Windows 서명을 받지 않을 것이다. 사용자 PC 에도 절대 키 등록을 하지 않을 것이다. 난 분명히 서명 없이 사용하라고 했다."를 적용한다. Data Pond와 각종 이미지의 기본 배경은 투명이다.
컨트롤러 상주·설치의 Windows 범위는 관리자 권한의 WinGet 패키지 추가, MSIX 앱 활성화의 기존 프로세스 재사용·콘솔 열기와 사용자 로그인 자동 시작이다. 사용자 교시 "winget 설치를 관리자 권한에서 실시한다. 사용자에게 보안 데스크톱을 띄워 스스로 권한을 높여도 된다."에 따라 설치 승격은 Windows 보안 데스크톱을 사용한다. 사용자 교시 "Windows 에서 무서명 MSIX 을 Winget 으로 설치하는 것이 원천 불가능하면, msix 대신 exe 설치 파일로 구성한다."에 따라 WinGet의 직접 무서명 MSIX 설치 경로가 없으면 무서명 Rust EXE 설치 파일을 공급하고 Windows 패키지 설치·제거와 앱 데이터 관리 체계를 유지한다. 트레이 메뉴는 영어 `Open`, `About`, `Stop` 순서로 구성하고 About 창도 영어로 작성한다. 공개 패키지 URL은 HTTP 307로 `/downloads/blobs/<sha256sum>.blob`에 연결하고 다운로드 파일명은 공개 URL의 파일명으로 유지한다. 동일한 공급 규칙을 각 OS 패키지에 적용한다.
EXE 설치 파일은 별도 `wasm-direct-installer` crate에서 GUI 없이 빌드·실행한다. MSIX 파일 생성 코드는 Windows Store 제출용으로 유지한다.
관리자 권한 승인 창은 최소화한다. 설치에 필요한 관리자 작업을 단일 승격 수명 안에서 처리하고 승격된 실행 환경을 재사용한다. 실행 중인 컨트롤러의 갱신은 자동 업데이트로 처리한다.
Windows 패키지는 승격된 컨트롤러 실행과 실제 AppData 파일·HKCU 레지스트리 접근을 선언한다. 콘솔에서 관리하는 리소스의 쓰기는 다른 앱에서 같은 경로로 보이며 컨트롤러 설정·로그는 Microsoft 앱 데이터 저장소를 사용한다.
컨트롤러 상주·설치의 우선 작업은 트레이 우클릭의 Windows 표준 메뉴 표시 복구다. 알림 이벤트, 메뉴 소유 스레드와 자동 업데이트의 트레이 코드 적용을 연결한다. 해당 모니터의 작업 영역과 트레이 아이콘 경계에 맞춰 메뉴 전체를 작업 표시줄 위에 배치하고 Windows의 메뉴 위치 보정에도 작업 영역 제한을 적용한다.
컨트롤러 상주·설치의 Windows 범위에서 WinGet·승격·패키지 활성화·보조 실행의 터미널 생성 경로를 제거한다. 사용자 교시 "어떤 또라이 새끼가 자꾸 화면에 터미널을 쳐 띄우지?"를 적용하여 각 프로세스의 창 생성과 부모 실행 경로를 확인한다.
Windows 화면·도구의 보조 실행은 창 생성 억제를 적용한 eDMA 프로세스 경로를 사용하고 modec 중간 프로세스와 별도 launch·stdin 파일을 제거한다.
Windows 도구 실행의 작업 배치와 자식 프로세스 제어 구현은 교체되는 컨트롤러 DLL에 둔다. 상주 eDMA 런타임이 프로세스 핸들을 소유하고 진행 중 호출은 사용한 DLL의 수명을 유지한다.
컨트롤러 상주·설치 작업은 wasm-direct-core 외부에서 기존 eDMA API만 사용한다. 상주 릴레이 작업은 세션 준비 오류에도 재연결 수명을 유지하고 연결 실패를 단일 생애주기 로그에 기록한다. 등록용 자격 증명에 콘솔 로그인 토큰을 함께 전달하여 로컬 계정의 릴레이 티켓을 갱신하고 응답받은 티켓을 보존한다. 공개 릴레이 Service와 등록된 상주 세션을 같은 백엔드로 연결한다. Codex 세션에는 `data_pond_core_readonly` 관리 프로필을 적용하며 core와 보호 설정을 읽기 전용으로 유지한다. 관리 지침은 사본·원격 명령·재귀 포맷·생성 파일을 통한 core 변경도 거절한다. SSH 원격 실행의 파일 쓰기 경계는 구현중 범위에 포함한다.
Windows 설치 완료는 상주 컨트롤러의 실행 수명을 유지한 채 WinGet에 성공을 반환한다. 설치 프로그램의 종료가 실행 중인 컨트롤러의 종료를 기다리는 경로를 제거한다.
Windows 상주 시작은 로컬 HTTP 주소를 먼저 확보한 프로세스만 설정·로그·트레이·서브시스템을 소유한다. 앱 활성화와 로그인 자동 시작이 겹쳐도 기존 프로세스를 재사용한다. 확보한 소켓을 HTTP 소유 작업에 전달하고 해당 작업에서 eDMA 수락 스트림을 생성한다.
Windows 설치 패키지는 같은 소스의 상주 EXE, 컨트롤러 DLL, 설치 프로그램, FS/NVMe 드라이버를 함께 공급한다. DLL 빌드 스크립트는 상주 EXE의 eDMA 내보내기를 가져오고 동일한 표준 라이브러리와 암호화 구성을 사용한다. 화면과 도구 실행용 modec 중간 실행 파일은 패키지에서 제거한다.
Windows 설치 패키지 생성은 기존 패키지 스크립트와 Windows SDK 도구를 사용한다. 사용자 교시 "패키지 생성 스크립트 같은 네이티브 필수 구현은 그대로 쓰라고"를 적용한다.
Windows 드라이버 패키지 빌드는 Cargo의 대상 OS 설정으로 WinFsp 지연 로딩과 파일 경로 매니페스트를 적용한다. 교차 빌드의 바인딩 생성에는 같은 Windows SDK 헤더를 전달한다.
별도 Rust EXE 설치 crate는 패키지 추출·Windows 패키지 배포·컨트롤러 기동에 필요한 의존성만 사용한다.
Windows 설치 프로그램은 같은 관리자 권한 수명에서 포함된 WinFsp·WinSpd 패키지를 무인 설치한 뒤 컨트롤러를 기동한다. 실행 중인 컨트롤러의 갱신은 연결을 유지한다.
컨트롤러 상주·설치의 WinGet 공급원은 get.mobilex.kr에서 Microsoft REST 명세의 정보·패키지 검색·설치 매니페스트를 제공한다. 공급 자료는 설치 패키지와 같은 image volume에서 읽고 설치 안내·설치 스크립트의 WinGet 명령을 연결한다.
Windows 자동 업데이트용 컨트롤러 DLL은 Microsoft 앱 데이터 공간에서 최대 1개만 점유하며 데이터 공간 용량 제한에서 제외한다. 다운로드는 임시 디렉토리를 사용하고 완료 후 해당 디렉토리를 폐기한다. 상주 코드 적용과 연결 수명 관리에 이 제한을 적용한다.
설치 패키지의 Windows 범위는 WinGet의 의존성 적용·공식 제거와 패키지 목록을 포함한 image volume 공급이다. macOS는 Windows 준비 후 Homebrew cask를 사용한다.
The Windows VS Code extension has native sidebar navigation, English commands, an editor icon and compact VPN, desktop session and mount counts. Its own dashboard shares the controller's layout data. A Rust filesystem owner retains FS-over-WebSocket queues for editor operations. Each remote desktop owns a separate VS Code panel. The installer reads the WinGet manifest and deploys its MSIX through an elevated Rust AllowUnsigned helper, then removes its temporary download directory. Installation consent, persisted rejection, the single decline notice and the combined installation command use native VS Code UI. Public identity client registration and actual extension execution remain in progress. Windows screen input and window activation remain under user control.
Microsoft 앱 데이터 항목의 Windows 범위는 단일 사용자 컨트롤러의 `LocalCacheFolder` 선택, 해당 저장소의 JSON·로그 용량과 파일 수 제한, Windows 설정의 앱 데이터 크기와 초기화다.
터미널 창 없는 실행의 Windows 범위는 컨트롤러·드라이버·화면 작업자·설치·갱신이며, 채널 보조 프로세스는 데몬셋 루프 이후에 진행한다.
화면·파일·마운트 동시 실행의 Windows 범위는 화면 연결을 유지한 상태의 마운트·드라이브 읽기·쓰기·해제다.
단일 컨트롤러 복구의 Windows 범위는 사용자 세션의 단일 프로세스가 소유한 트레이, Windows 표준 팝업 메뉴의 영어 Open·About·Stop 항목과 About 창, 트레이 클릭의 콘솔 열기, FS-over-WebSocket 드라이브 읽기·쓰기·해제와 NVIDIA 원격 화면의 동시 실행이다. 사용자 정의 트레이 메뉴 창은 제거한다.
파일시스템 응답 복구에는 삭제 시 컨트롤러 데이터에 원본을 복사하는 경로의 제거를 포함한다.
파일 미리보기·일반 다운로드는 FS-over-WebSocket 원본 읽기로 처리하며 컨트롤러 데이터에 파일 복사본을 생성하는 경로를 제거한다.
바이트코드 오프로딩의 실행가능 범위는 gzip/DEFLATE·Zstandard 두 사례의 Windows 컨트롤러 PolyASM·브라우저 Wasm 실행이다.
추가 코덱과 인공지능 연산·플러그인은 추가 교시 전까지 진행하지 않는다.
Windows·macOS의 단일 기기 실행과 두 기기 간 상호작용 실행을 구분한다. 두 기기 간 클립보드·파일 동기화, 기능 변경 반영 및 VPN 화면 연결은 Linux 단계에서 Linux 실기기 또는 가상머신과 실행하며 운영체제가 다른 기기 간 상호통신을 포함한다.
릴레이 연결 방식은 기존 `/relay` 서비스를 선택하고 ICE/TURN/STUN 대안의 코드·설정·배포 자산은 제거한다. 프로덕션의 릴레이 대역폭 제한을 전제로 리소스 데이터는 직접 연결·VPN 홀펀칭 경로로 전달한다.
modec·채널·응답체계는 데몬셋 루프를 마친 뒤 진행한다.
