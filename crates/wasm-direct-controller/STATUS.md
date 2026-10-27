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
| 터미널 창 없는 프로세스 실행         | ☑ 실행가능 | ☐ 부재 | ☐ 부재 |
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

Windows는 MSIX 직접 설치와 WinGet 패키지 설치를 함께 제공한다. 공개 링크는 `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.msix`와 `https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.winget`이다. WinGet 매니페스트의 설치 형식은 `msix`이며 VS Code 등의 자동 설치와 Windows 설치 스크립트에서 사용한다. 서명 없이 배포하며 Microsoft 패키지 설치·제거와 앱 데이터 사용량·초기화를 연결한다. Data Pond와 각종 이미지의 기본 배경은 투명이다.
컨트롤러 상주·설치의 Windows 범위는 WinGet 패키지 추가, MSIX 앱 활성화의 기존 프로세스 재사용·콘솔 열기와 사용자 로그인 자동 시작이다.
Windows 자동 업데이트용 컨트롤러 DLL은 Microsoft 앱 데이터 공간에서 최대 1개만 점유하며 데이터 공간 용량 제한에서 제외한다. 다운로드는 임시 디렉토리를 사용하고 완료 후 해당 디렉토리를 폐기한다. 상주 코드 적용과 연결 수명 관리에 이 제한을 적용한다.
설치 패키지의 Windows 범위는 WinGet의 의존성 적용·공식 제거와 패키지 목록을 포함한 image volume 공급이다. macOS는 Windows 준비 후 Homebrew cask를 사용한다.
The Windows VS Code extension has native sidebar navigation, English commands, an editor icon and compact VPN, desktop session and mount counts. Its own dashboard shares the controller's layout data. A Rust filesystem owner retains FS-over-WebSocket queues for editor operations; the desktop surface decodes the local controller's stream. Installation consent, persisted rejection, the single decline notice and the combined installation command use native VS Code UI and an elevated Rust MSIX helper. Public identity client registration and actual extension execution remain in progress. Windows screen input and window activation remain under user control.
Microsoft 앱 데이터 항목의 Windows 범위는 단일 사용자 컨트롤러의 `LocalCacheFolder` 선택, 해당 저장소의 JSON·로그 용량과 파일 수 제한, Windows 설정의 앱 데이터 크기와 초기화다.
터미널 창 없는 실행의 Windows 범위는 컨트롤러·드라이버·화면 작업자·설치·갱신이며, 채널 보조 프로세스는 데몬셋 루프 이후에 진행한다.
화면·파일·마운트 동시 실행의 Windows 범위는 화면 연결을 유지한 상태의 마운트·드라이브 읽기·쓰기·해제다.
단일 컨트롤러 복구의 Windows 범위는 사용자 세션의 단일 프로세스가 소유한 트레이, 트레이 클릭의 콘솔 열기, FS-over-WebSocket 드라이브 읽기·쓰기·해제와 NVIDIA 원격 화면의 동시 실행이다.
파일시스템 응답 복구에는 삭제 시 컨트롤러 데이터에 원본을 복사하는 경로의 제거를 포함한다.
파일 미리보기·일반 다운로드는 FS-over-WebSocket 원본 읽기로 처리하며 컨트롤러 데이터에 파일 복사본을 생성하는 경로를 제거한다.
바이트코드 오프로딩의 실행가능 범위는 gzip/DEFLATE·Zstandard 두 사례의 Windows 컨트롤러 PolyASM·브라우저 Wasm 실행이다.
추가 코덱과 인공지능 연산·플러그인은 추가 교시 전까지 진행하지 않는다.
Windows·macOS의 단일 기기 실행과 두 기기 간 상호작용 실행을 구분한다. 두 기기 간 클립보드·파일 동기화, 기능 변경 반영 및 VPN 화면 연결은 Linux 단계에서 Linux 실기기 또는 가상머신과 실행하며 운영체제가 다른 기기 간 상호통신을 포함한다.
modec·채널·응답체계는 데몬셋 루프를 마친 뒤 진행한다.
