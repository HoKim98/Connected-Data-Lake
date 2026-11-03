<!-- codex-document-policy: structured -->

# Work plan

Current Windows execution prohibition:

> 어떤 또라이 새끼가 Windows 작업을 쳐 하지?

Windows-related work is prohibited until explicit subsequent user instruction. This includes HTTP queries, file or mount cleanup, configuration or diagnostic inspection, process checks, recovery, package activation and KVM. Preserve the Windows installation, data and connections without initiating these operations. Completed Windows states and every first-start timestamp remain intact; unfinished Windows feature states are implementation-prohibited. Generic service rows recorded in the Windows column, including D28, retain their OS-independent scope and grant no Windows execution authority. This rule governs every earlier Windows execution and ownership note below.

Current supplied verification environment:

> 아래는 사용가능한 검증 머신 목록이다:
>
> - `kubectl -n vine-session exec -it ds/session-b8dcf470-bfde-11d3-8000-48210b957046 -- zsh` (DGX Spark 37)

DGX Spark 37 is the sole currently supplied verification machine. This list governs all earlier machine assignments and peer-execution notes below. Use its existing single visible Chrome and wasm-direct-tls/eDMA access; the quoted kubectl text remains an identifier only. `panel_motion` retains global KVM, window and browser-lifecycle ownership. Other existing owners may use disjoint browser targets or contexts within that same browser for their registered independent work, preserving all other targets and connections. Further DGX Spark 40 browser, KVM, package, controller and resource operations require renewed environment authority. Preserve its existing configurations, UUIDs, user data and live connections. Independent public-service source, build and deployment ownership remains unchanged. Preserve completed results, the same three workers, original tasks, fixed estimates and first-start timestamps; environment availability creates no replacement task or goal.

> 검증 머신의 네트워크 설정은 VPN 및 이에 수반되는 라우팅을 제외하곤 변경할 수 없으며, VPN 설정은 재부팅 혹은 컨테이너 재시작 시 휘발되도록 보장되어야 한다.
>
> 검증 머신 간 통신이 가능하다. 즉, 여러개의 검증 머신 간 VPN 연결 및 이를 통한 원격 데스크톱과 원격 마운트 등이 가능해야 한다.
>
> 검증 머신의 네트워크 설정은 VPN 및 이에 수반되는 라우팅을 제외하곤 변경할 수 없으며, VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너 재시작 시 휘발되도록 보장되어야 한다.

The supplied machines permit VPN configuration and its accompanying routing for the existing cross-machine VPN, remote-desktop and remote-mount requirements. VPN interfaces, routes and settings belong to the controller lifetime and must disappear on controller shutdown, reboot or container restart. Keep unrelated network configuration intact and keep the supplied-machine VPN settings out of persistent host, service, package and controller configuration. Use existing Rust/eDMA VPN and routing facilities; unrequested controller helper execution and kubectl remain prohibited. This rule governs every earlier instruction to preserve the supplied machines' network configuration. Apply it within existing A20/A21 transport, A26 mount, B36 console/routing and B37 multiple-node scopes, preserving completed B22 and shutdown capabilities, original task IDs, fixed estimates, first-start timestamps, exclusive browser ownership and the same three independent workers. Product communication between machines remains distinct from prohibited peer-agent communication. Confirm the requested remote-desktop and mount results through the genuine console and the volatile lifecycle through actual execution; preserve the existing DaemonSet and OS gates.

> 로그인할 줄 모르냐?
>
> 감히 나한테 반문?
>
> 내가 명령하기 전까지 테스트 목적으로 ho.kim 계정으로 console.mobilex.kr 에서 강제 로그인하는 것을 허용한다.

A21's existing owner performs the expressly authorized forced `ho.kim` sign-in using the provided execution environment and the existing one-time authentication facilities for the real account. Use the genuine console and controller services for account binding, relay registration and controller selection. Keep signing material and temporary credentials private, scoped to the authorized account and purpose. Preserve signature checking, account passwords, shared identity settings, existing browser and resource identities, active connections, task scope, fixed estimate and first-start timestamp. Product authentication remains unchanged. Distinguish forced-authentication execution from D14's separate normal OIDC authorization conditions. Authentication execution remains the assigned agent's work.

The same explicit forced `ho.kim` sign-in authority applies to each existing owner's assigned browser and runtime targets within its registered task, including B36's genuine remote-account acceptance. Reuse the provided one-time authentication facilities and genuine provider-issued account sessions when the owned browser lacks SSO. Preserve signature checking, account passwords, provider configuration, other owners' contexts and live connections; keep credentials private. This authority retains the same three workers, existing source ownership, task IDs, fixed estimates and first-start timestamps.

> curl jq libnice gtk3 같은 소리하네 어떤 또라이 새끼가 enroll.sh 같은 개 씨발 애미터진 기능을 쳐 넣지?
>
> curl jq libnice gtk3 같은 소리하네 어떤 또라이 새끼가 enroll.sh 같은 개 씨발 애미터진 기능을 쳐 넣지? 내부용와 패키지용 구분도 못 하냐?
>
> 패키징에 씨발 curl jq libnice gtk3 따위가 왜 필요한데 또라이 새끼들아
>
> 패키징에 씨발 curl jq libnice gtk3 따위가 왜 필요한데 또라이 새끼들아 트레이 아이콘용이라 하면 gtk3 까지는 말이라도 되지 나머진 뭐냐 씨발아

> gstreamer 가 설치하는 의존성을 왜 니 좆대로 쳐 없애지? 의존성이 뭔지 몰라?

Preserve the official GStreamer packages and their complete native package-manager-resolved dependency graph, including required transitive GTK and libnice libraries. B18 restores any GStreamer plugin bundle removed or split solely to suppress those dependencies. Runtime dependencies remain under the distribution package manager; retain normal dependency resolution and complete upstream packages. The controller's own direct dependency declarations remain distinct: remove internal-tool-only curl/jq requirements, redundant explicit library requirements and enroll.sh delivery, installation hooks and additional user enrollment steps. Internal development, build and operational tooling remains separate from installed controller requirements. A09 supplies the existing wasm-direct-x11 Rust/eDMA tray, display and input implementation. Preserve actual controller functionality, the public single Bourne installer and package-only installation. Inspect the resulting package metadata and payload and execute the installed package through the permitted console/browser path before completion. Preserve completed states, existing task IDs, fixed estimates, first-start timestamps and the same three workers.

Current execution ownership follows STATUS.md: `guest_images` owns D34's independent services and a disjoint target/context in the existing DGX Spark 37 browser; `panel_motion` owns existing M02's Linux DaemonSet deployment and local-controller loop and retains DGX Spark 37 global browser/KVM ownership; `windows_package_entry` owns D28's existing OS-independent supported gateway arguments and limit values, with disjoint browser execution when its supplied-input prerequisite is available. B36's Linux state is executable and its remaining Windows work is prohibited. D34 retains KV/relay deployment, readiness, memory and consensus ownership; M02 retains the separate controller DaemonSet target. The single visible browser and all runtime owners follow the supplied-machine VPN and network-lifetime rule above. Original task scopes, source mappings, estimates and recorded first-start timestamps remain fixed.

The current Linux-first stage satisfies M02's local-implementation prerequisite through the completed Linux local runtime and public-package acceptance in D29 and B36, completed B31 package-installed controller container and completed A26 local mount capability. Existing M02 proceeds only within the supplied DGX Spark 37 execution boundary, preserving other runtimes and independent service deployments. Its task ID, 24-minute fixed estimate, original DaemonSet/loop scope and separate A28 empty-disk requirement remain unchanged. Windows and macOS milestones retain their own future OS execution gates; their prohibition supplies no permission to operate those systems. Channel and optimization work retain their existing gates.

B36's public Linux rollout is executable: the accepted package is served through the existing release catalog and controller-downloads SCRATCH image-volume delivery path, and genuine console download and owned package activation preserve the resident process, configuration and connections. `panel_motion` retains the existing download-image delivery ownership; package-source ownership, release tooling and other platform artifacts remain unchanged. Use only the `latest` image tag and remove the exact superseded owned image after a successful build. D28 retains gateway-input work and D34 retains KV/relay deployment. This accepted B36 capability preserves its original task ID, fixed estimate and first-start timestamp.

Each task's package activation, shutdown and recovery operates only on its owned runtime. An identical executable path in another container grants no lifecycle ownership. Preserve other runtime owners' processes, connections, configuration, resource UUIDs and files. Package operations retain the existing sole source owner and independent execution targets; this boundary adds no task, goal, estimate or first-start timestamp.

D34 owns the existing assembled acceptance target `data-pond-b37-local-unique`, controller UUID `7325bad1-e513-38c8-06cb-c3847e316f04`, on the permitted DGX Spark 37 environment for its already registered authenticated-request and relay-registration conditions. The completed B37 result remains executable. D34 may consume the accepted public Linux package through the existing package activation path for this exact target, preserving its actual machine/resource UUIDs, account configuration, files and active connections. Apply working automatic activation first and the existing conditional manual exception only upon an actually unusable automatic path. Preserve other B37 runtimes, DGX Spark 40 state, B36's controller process and the existing package-source ownership. This target assignment changes no task, fixed estimate, first-start timestamp or completed state.

Independent package-installed peers keep their VPN interfaces and accompanying routes within their owned controller or container network scope. Preserve other controllers' VPN routes as well as the supplied machine's unrelated network configuration. Retain the original machine identities and account configuration when establishing that isolation, and remove each owned VPN configuration on controller shutdown, reboot or container restart. This is the existing independent-runtime and supplied-machine lifetime requirement for A21, B36 and B37; their source ownership, task IDs, estimates and first-start timestamps remain unchanged.

> 버전 차이에 따른 마이그레이션은 없다고 했다. 통신 상황에서도 마찬가지로, 상대방이 나와 같은 버전을 사용하고 있으므로 호환성을 챙겨야 할 이유가 전혀 없음을 항상 가정한다.

Participants in each controller interaction use the same packaged protocol implementation. Existing A21, B36 and B37 runtime owners may consume the shared current Linux package within their own execution targets through the already permitted package lifecycle, preserving identities, accounts, files and other owners' connections. Keep package-source ownership unchanged and use the single current public delivery owner defined above; a private package build remains separate from accepted public delivery. Apply the working automatic activation path and the existing conditional manual-activation exception. Retain the same-version protocol and completed B33 state, with no compatibility or migration machinery, new task, changed estimate or changed first-start timestamp.

A21's original live-peer transport conditions use only currently permitted execution environments. Preserve each task-owned peer's controller configuration, actual machine identity and endpoint, compiled subsystem selection and independent lifecycle. Accepted multiple-machine results retain their completed state. Any further peer execution follows the current supplied-environment list, VPN lifetime and network-preservation rules, with no new task, goal, first-start timestamp or estimate.

> 이후, 해당 컨트롤러는 콘솔의 릴레이 서버에 등록된다. 릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint 를 가진다. token 이 일치하면 동일한 사용자 접근으로 간주한다. 여기서 key 값은 컨트롤러의 UUID 를 사용한다.

A21 owns this existing native registration boundary. Each relay key must consistently resolve its intended controller UUID and preserve the other registered controllers in the same account namespace. Separate task ports or installation directories alone supply no distinct machine identity. Preserve accepted machine and resource UUIDs, controller configuration and other owners' runtime lifecycles while completing the original independent-peer conditions. B37 consumes this native registration interface within its existing interaction scope.

The existing A21/B36 source boundary keeps native peer/relay transport with A21 and browser request construction and automatic controller selection in `crates/wasm-direct-webui/assets/app.js` with B36. The native interface uses the account UUID for the relay namespace and carries the actual access token in `X-Controller-Authorization`. Browser `/remote` discovery, controller probes and selected relay-backend requests consume that same interface. The generic relay retains its token/key namespace semantics. Genuine controller-less automatic selection remains part of the original completion conditions; task IDs, scopes, fixed estimates and first-start timestamps remain unchanged.

The existing D16 filesystem invitation returns to its original resource UUID and path after genuine authorization. Preserve that destination during automatic resource-catalog discovery and resolve it when the referenced resource arrives. When the receiving local controller is absent, use the retained shared resource UUID and path to present the existing controller-installation guidance even before a catalog entry is available. B36 owns frontend route selection and catalog-arrival handling in `crates/wasm-direct-webui/assets/app.js`; D16 owns its original sharing acceptance through independent browser and runtime targets. Preserve existing authenticated contexts, user resources, native transport ownership and live connections. This condition remains within the registered B36 invitation/account and D16 resource-return scopes, with their original task IDs, fixed estimates and first-start timestamps.

D16 is executable for genuine shared directory and file receipt, including retained resource UUID, path and selected filename and installation guidance when the receiving local controller or catalog entry is absent. Its accepted consumer result satisfies that same B36 installation-guidance condition. Preserve the accepted behavior and existing source ownership; B36 retains its remaining request-completion and rollout conditions, original task ID, fixed estimate and first-start timestamp.

B36's executable Linux console path supports automatic selected-file opening after directory-response recovery, retained panel closure, local-controller rediscovery without abandoned relay-catalog requests, connected-controller monitor and codec settings, actual remote frames, remote file save and readback through the local controller, and complete authenticated relay-catalog replies within the native request lifetime. Public package rollout includes the accepted native request, Routing and shutdown implementation and routing in the packaged subsystem selection. Preserve these accepted functional results and completed Linux state. The existing Windows-owned mount/file cleanup remains prohibited within B36's original remaining scope; numerical optimization retains its separate gate.

The existing controller-less receiving and selection branches consume the complete authenticated relay `/remote` response within a consistent request lifetime. B36 owns browser discovery cancellation, selection and subsequent selected-backend request lifetimes; D34 owns the existing service request completion and complete registration-catalog discovery; D16 retains its sharing-consumer execution. Preserve real account namespaces, existing controller registrations, live connections and the supplied relay limits. A browser cutoff that prevents a valid catalog response from reaching its consumer remains a functional completion condition in these registered scopes. Numerical latency optimization remains gated, and task IDs, fixed estimates and first-start timestamps remain unchanged.

The Windows resident-activation ownership note below governs Windows only. B36 owns actual execution of its existing Linux reply-boundary and routing conditions on assigned DGX Spark 37, including activation of the packaged implementation and selected subsystem set. Use the working automatic activation path when available; apply the user's existing manual-update exception only when the automatic path is actually unusable. Preserve account/configuration data, resource UUIDs, user files and active connections, and distinguish any necessary reconnection from uninterrupted continuity. This environment authority retains A21's native peer/relay source ownership, A26's package/driver source ownership, the same three workers and every original task/start/estimate.

> xrandr 같은 소리하네
>
> wasm-direct-x11 는 장식이냐?

> xcb 같은 소리하네

> xtest 같은 소리하네

X11 input also uses the existing `wasm-direct-x11` Rust/eDMA implementation under A09. Remove direct XTest/libXtst calls, helper execution and separately introduced native input bypasses while preserving actual keyboard and pointer behavior. A09 owns X11-specific input integration; B18 owns removal of dependencies introduced solely for excluded controller paths. Preserve the supplied desktop and explicitly permitted GStreamer runtime dependencies.

XCB helper execution, direct libxcb calls and parallel XCB transport bypasses are excluded. Use the existing `wasm-direct-x11` Rust/eDMA connection and protocol implementation under A09. B18 removes dependencies introduced solely for the excluded controller path while preserving the supplied desktop and the required libraries of explicitly permitted GStreamer execution.

X11 controller, display and tray paths use the existing `wasm-direct-x11` Rust/eDMA implementation. A09 owns the controller integration and any required additions to that existing crate; preserve the protected `wasm-direct-core`. Replace direct X11/XRandR library bypasses in this scope with the existing X11 implementation. The `xrandr` executable and other unrequested helpers remain prohibited. B18 owns removal of helper-only package dependencies, and B36 retains its independent frontend/reply-boundary scope. Preserve A11's accepted local HTTP and display capability, all completed states, original task IDs, estimates and first-start timestamps, and the fixed three-worker set.

> `iproute2` 같은 소리하네 또라이 새끼들아 내가 명시한 것 외의 다른 프로그램 실행은 원천금지라고 했을텐데?
>
> 컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는 gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지 않는다.

Controller external-program execution requires the user's explicit permission for that program. The named `gst-launch-1.0` remains permitted through eDMA. Replace `ip`, `iproute2` and other unrequested runtime helper invocations with controller-owned Rust and eDMA interfaces while preserving the requested functionality. A package dependency or eDMA process submission grants no additional program permission. Apply this requirement within the existing A11 runtime and B18 package/background-operation scopes; B36 retains its independent frontend scope. Preserve every completed state, task ID, fixed estimate and first-start timestamp.

The source boundary for this requirement is exclusive: B18 owns `src/telemetry/linux.rs`, `src/telemetry/linux/consts.rs`, Linux package dependencies and its mount/driver helper paths. A11 owns native display discovery/capture and desktop-only helper paths. B36 owns frontend layout and its static assets. Each owner preserves the other scopes' interfaces and completes its current registered task independently.

> - `kubectl -n vine-session exec -it ds/session-b9143912-bfde-11d3-8000-48210b957936 -- zsh` (DGX Spark 40)

The preserved DGX Spark 40 command identifies the original environment only. Current execution authority and browser ownership are defined by the supplied-environment list at the top of this plan. Preserve existing data and connections and all accepted functional results; further operations on that machine require renewed environment authority. Keep the local Windows KVM prohibition, controller-DaemonSet gate and fixed three-worker set intact.

> 검증 머신 간 통신이 가능하다.

The existing multiple-node controller and resource requirements retain their scope and accepted results. Further execution uses currently permitted environments, with independent runtime ownership, volatile VPN configuration and no peer-agent communication.

> 라우팅 화면 정렬 상태 개판이네?
>
> 리소스 화면 정렬 상태 개판이네?

Routing and Resources screens require correction within the existing B36 console-usability scope. Use the available width, align list content from the left, and align visible columns and controls consistently across wide and narrow viewports. Observe the genuine screens and before/after images in the single visible DGX browser. The existing frontend owner completes its current registered task before the forward transition to this remaining scope. Preserve completed A06 behavior, the fixed three-worker set, original task IDs, estimates and first-start timestamps, the Bourne-shell rule and the prohibition on local Windows KVM access.

> 내가 분명히 분쉘을 쓰라 하지 않았었나?
>
> 내가 분명히 본쉘을 쓰라 하지 않았었나?

Use Bourne shell through `/bin/sh` for shell scripts and shell command execution. The installation command shown and copied by the console is `curl -fsSL https://get.mobilex.kr | sh`. This explicit shell correction governs the older preserved `curl | bash` wording. Keep scripts under `hack`, use portable Bourne syntax, and retain the restriction against embedded scripting and non-shell scripting languages; JavaScript remains limited to web programming and the required tool-call interface. Apply the correction through the existing source owner and registered scope while preserving the fixed three workers, completed states, task IDs, estimates and first-start timestamps.

> kubectl 사용을 금한다. wasm-direct-tls 가 있는데 감히?

The kubectl prohibition governs every active task and every agent. Kubernetes access uses the existing wasm-direct-tls and eDMA paths. Direct kubectl calls, remote-shell invocations, aliases, wrappers and repeated kubectl operations are prohibited. Preserved original kubectl examples identify the supplied environment only and grant no execution permission. Preserve the current three worker identities, task IDs, completed states, fixed estimates and first-start timestamps. Keep the supplied machine's network configuration, its single visible browser and the local Windows KVM prohibition intact while applying this access requirement within each existing task scope.

> 0.1 초 내 반응은 '최적화' 단계로 구분한다.

The 0.1-second response target belongs exclusively to optimization. This classification governs every latency clause in the preserved original plans, task rows and dependency labels below. Functional runnable status requires the requested real result through the genuine console, with data integrity, connection continuity and automatic behavior as specified. Numerical latency alone leaves an accepted functional result runnable. All applicable functions must be runnable before response-time optimization begins, and optimization proceeds one existing task at a time. Existing task IDs, owners, first-start timestamps, fixed estimates and original command text remain intact; the classification creates no replacement task or goal.

> 검증 머신은 컨테이너 격리 환경으로 내고장성이 훌륭하다. 검증 머신에 sudo, apt, rustup, cargo, sshfs 등의 사용을 자유롭게 할 수 있다. 검증 머신의 네트워크 설정은 변경할 수 없다. 검증은 검증 머신에서 Chrome 으로 하며, KVM 전체를 완전히 제어할 수 있다. 검증 머신의 KVM 전체 권한이 있고, 우선사용권한이 있다. 다른 사용자가 창을 제어하거나 행위를 하면 해당 창을 강제로 종료하는 등 최우선 권리행위를 할 수 있다. 화면에는 심심하지 않게 Chrome 하나를 kiosk 모드 전체화면으로 계속 켜두고 새로고침 및 재사용하는 것을 권장한다. Chrome 대신 Firefox 를 사용할 수도 있다. 고부하 작업이므로 한 검증 머신에 동시에 2개 이상의 브라우저를 띄우면 성능이 크게 저하된다. 검증 머신에서는 headless 를 사용하지 않는다. 키오스크 상단에 경고창이 뜨지 않도록 적절히 조치한다. 아래는 사용가능한 검증 머신 목록이다:
>
> - `kubectl -n vine-session exec -it ds/session-b8dcf470-bfde-11d3-8000-48210b957046 -- zsh` (DGX Spark 37)

DGX Spark 37 is the explicitly supplied browser/KVM execution environment for the existing functional tasks. Its network configuration stays unchanged. Use one visible Chrome browser, preferably a reusable fullscreen kiosk; Firefox is the permitted alternative. Headless mode is excluded on this machine. The visible browser and KVM have one owner, `panel_motion`, within M01. Independent browser targets remain disjoint within the single browser. The new environment grants browser/KVM execution and the listed environment tools. The user's Windows desktop retains its existing window restrictions. Existing task IDs, estimates, first-start timestamps and completed states remain intact.

> 검증 머신이 있는 경우, Windows 보다 Linux 의 구현을 우선한다. 그렇지 않다면 Windows 의 구현을 우선한다.

> 검증 머신이 있는 경우, Windows 보다 Linux 의 구현을 우선하며 로컬 Windows 에 대한 KVM 사용을 금지한다. 그렇지 않다면 Windows 의 구현을 우선한다.

While the supplied verification machine is available, all active KVM viewing and input use that environment. Local Windows KVM use is prohibited. Preserve the Windows controller and its existing connections while Linux work proceeds.

The supplied DGX Spark 37 makes Linux the primary implementation OS. For existing Linux task scopes, its availability replaces the former Windows-readiness prerequisite; the remaining product dependencies stay fixed. Finish the current implementing task with its owner and original first-start timestamp, then select the easiest independent eligible Linux task from the existing plan. Existing Linux preparation, packaging, local runtime, filesystem, console and interaction task IDs retain their original estimates and source mappings. The macOS, VSCode, WSL-controller, signing, optimization, empty-disk DaemonSet and channel gates remain in force. The provided session DaemonSet is an existing execution environment; controller DaemonSet deployment retains its separate local-implementation gate. Preserve Windows control and every accepted Windows result throughout Linux implementation.

> 하던 Windows 작업은 예외적으로 부재 처리한다. 리눅스 작업을 시작한다./
>
> 하던 Windows 작업은 예외적으로 부재 처리한다. 리눅스 작업을 시작한다. 이 예외는 1회다

This single transfer exception applies to Windows B33, B36 and D34 and is consumed by their transition to absent. A24 and every other completed Windows state retain their original completion and first-start timestamp. The fixed worker identities remain unchanged. Each worker owns exactly one existing Linux task below. Subsequent transitions again follow the forward-only completion rule, retaining every original task ID, scope, estimate and first-start timestamp.

| Existing Linux task | Fixed worker | Fixed estimate | Exclusive current scope |
| --- | --- | --- | --- |
| M01 | panel_motion | 9 minutes | Supplied Linux execution environment, single visible browser and KVM readiness. |
| B20 | guest_images | 18 minutes | Controller Cargo feature declarations, Clap subsystem selection, capability/module gating and independent selected-runtime acceptance. |
| B28 | windows_package_entry | 30 minutes | Linux distribution package artifacts, package metadata, package scripts and publication with Windows availability preserved. |

The supplied existing Linux environment satisfies environment availability for these independent source scopes. M01 owns browser readiness for execution. B20 preserves shipping feature selection and package-owned metadata. B28 preserves B20's controller feature/module ownership. Each runtime has one controller owner; package installation and selected-runtime mutation use disjoint permitted execution targets. Already submitted Windows/service publication operations settle with their data and connections intact. Further implementation follows the registered Linux scope. The original macOS and Windows branches retain their existing unfinished or prohibited states.

> 2시간 이지랄 떠네 또라이 새끼들아? 시간 10배 줄인다

The fixed time allocation for every unfinished task is one tenth of its original allocation under this instruction. Task scope, original commands and completion criteria remain fixed. Actual elapsed time remains measurable against the allocation; only completed outcomes receive executable status.

| Original lines | Tasks, fixed estimates, completion conditions and graph |
| --- | --- |
| C001-C038 | [PLAN-P01.md](PLAN-P01.md) |
| C039-C076 and S001-S034 | [PLAN-P02.md](PLAN-P02.md) |
| C077-C113 | [PLAN-P03.md](PLAN-P03.md) |

STATUS.md owns current OS states. TODO.md owns unfinished tasks. The three source partitions retain their task scope, estimates and dependency edges. Shared implementation receives one active owner; each linked task keeps its own completion condition.

> 어떤 또라이 새끼가 감히 3개 에이전트를 지좆대로 바꾸지? 예외는 없다고 했을텐데? 어떤 또라이 새끼가 완료된 작업을 다시 부재처리하는거지? 그딴 행위 영구불가라고 했을텐데?

The active worker set remains `windows_package_entry`, `panel_motion`, and `guest_images`. The main agent manages this fixed set and the task records. Completed tasks retain their runnable state and original first-start timestamp. Additional response-time work and subsequent artifact publication belong to the existing unfinished task that owns that outcome; completed task entries stay removed from TODO. Original task scope, words, fixed estimates and first-start timestamps remain unchanged.

> 한번 만들때 완벽하게 만들고, 구현중->부재나 실행가능->구현중, 실행가능->부재처럼 되돌아가는 반역 행위를 영구히 금지한다고 했을텐데? 새 목표를 니좆대로 만드는 일체의 우회 행위도 금지라고 했을텐데?

Each implementing task retains its owner and implementing state until its original completion conditions are met. A worker advances to the next existing eligible task only after marking the current task runnable and removing its completed TODO entry. Runnable tasks retain their completed state. Task IDs, original scope, completion conditions, fixed estimates and first-start timestamps stay fixed; replacement goals, additional goals and renamed goals cannot bypass these requirements.

B26 retains its completed WinGet installation state. Remaining console response conditions belong to B36, with native resident activation supplied by the Windows owner. Remaining assembled KV/relay continuity and subsequent guest publication belong to D34 under `guest_images`. These bindings preserve each completed prerequisite, the original fixed estimates and all first-start timestamps.

A03 supplies the native mounted-directory file-session capability for B36's console editor condition. `windows_package_entry` owns that native implementation and `panel_motion` owns the frontend; completed A14 resource enumeration remains runnable.

Mounted-directory UUID admission, native drive file-session creation, write/readback/rename and console editor Save are accepted capabilities. A03 retains native input and shutdown execution under their existing UI and lifecycle conditions. A18 retains existing native-editor visibility, B23 retains uninterrupted update delivery, and B36 retains the remaining file-operation response-time conditions.

The original capability groups retain their accepted functional scope. Expanded task conditions remain distinct from those accepted capabilities. A remaining condition supplies work for its existing task and preserves the accepted scope; it supplies neither a new first-start timestamp nor a replacement estimate.

| Retained capability scope | Remaining expanded condition |
| --- | --- |
| Installed Windows controller, package identity, console-guided WinGet installation and Microsoft-managed application data | D04 and B27 own complete reset/removal lifecycle execution. |
| Native tray, existing controller activation and local HTTP/display service | A09 and B17 own the remaining process-count and native menu execution conditions; A10 and A12 own immediate native lifecycle/input results. |
| Existing filesystem mount, drive presentation, mounted-directory UUID file-session admission and file operations | A18 owns existing native-editor visibility; B36 owns immediate usable file-operation results. |
| Existing NVMe driver capability | A16 retains its native initiator completion condition; A28 owns later empty-disk execution under its original gate. |
| Existing VPN interface and connection preparation | B22 owns its remaining encrypted transport condition; A20, D27 and B37 retain remote/direct/punched and multiple-node conditions. |
| Existing configuration, bounded diagnostic logging and update-file lifecycle | B14 retains changed-setting application at controller start; B15 and B16 retain their completed states. |
| Existing automatic update discovery, implementation activation and retained session identities | B23, B24 and D05 own uninterrupted delivery across the complete active connection set and resident/package rollout. |
| Existing resource discovery, stable UUIDs, native files, workspace and routing presentation | A13 and A14 retain their completed states; B36 owns the additional response-time conditions. |
| Existing console installation guidance, English presentation, layouts, icons, notifications and panels | A04-A07, B02-B06 and their completed publication tasks retain their states; B36 owns remaining immediate-action conditions. |
| Existing account/provider activation, invitation presentation and local account registration | D12, D13 and D18 retain their completed states; D14-D16 and D20 retain their distinct genuine authorization, relationship, sharing and absent-local branches. |
| Existing independent KV/relay products, links, namespaces, consensus, member replacement and product publication | Completed D06-D11, D17, D19, D21-D26 and D33 instances retain their states; D27, D28 and D34 retain distinct transport, supplied gateway and assembled deployment conditions. |
| Completed controller-owned migration cleanup and retired artifact removal | A24 and B33 retain only their separately listed remaining process, service and package residue conditions. |

The retained scopes preserve the original completion records. Each expanded condition keeps its own unchanged task boundary; completion of a prerequisite supplies no unexecuted result for that condition. Explicit operating-system, deployment, signing, editor-extension and optimization gates continue to govern the corresponding work.

Original commands: [COMMANDS.txt](COMMANDS.txt).
Original follow-up commands: [COMMANDS-SUPPLEMENT.txt](COMMANDS-SUPPLEMENT.txt).
Existing original files: [PROMPT-1.md](PROMPT-1.md), [PROMPT-2.md](PROMPT-2.md).
Original follow-up commands: [COMMANDS-SUPPLEMENT-2.txt](COMMANDS-SUPPLEMENT-2.txt).
Current parallel-work command: [COMMANDS-PARALLEL.txt](COMMANDS-PARALLEL.txt).

> 작업 계획 그래프 안 쳐 그리냐? 내 명령 원본 문장 단 하나라도 누락되거나 단 한 단어라도 왜곡하면 뭐다? 작업당 예상소요시간 적어놓고 계획과 예상소요시간은 절대 수정불가에 절대복종 안 하면 뭐다?

> 병렬 에이전트를 반드시 3개 사용하라. 각 에이전트는 독립된 작업을 맡는다. 메인 에이전트는 병렬 에이전트의 관리만 한다. 쉬운 작업부터 한다. 예외는 없다.

| ID | Original source ownership | Owner | Fixed estimate | Output |
| --- | --- | --- | --- | --- |
| P01 | COMMANDS.txt lines 1-38 | plan_windows | 20 minutes | PLAN-P01.md |
| P02 | COMMANDS.txt lines 39-76 and COMMANDS-SUPPLEMENT.txt | plan_console | 20 minutes | PLAN-P02.md |
| P03 | COMMANDS.txt lines 77-end | plan_deployment | 20 minutes | PLAN-P03.md |

The three owners run concurrently in the same workspace. Each owner holds exactly one implementing STATUS row. Each output preserves the owned original text and maps every nonblank source line to task IDs, dependencies, OS states, runtime acceptance, and fixed estimates. Graph labels supplement the original quotations. Original words remain unchanged. Estimates remain fixed; actual overruns are reported against the original estimates.

```mermaid
flowchart TD
    C["COMMANDS.txt: exact original text"]
    S["COMMANDS-SUPPLEMENT.txt: exact follow-up text"]
    C --> P01["P01: lines 1-38 / 20 minutes"]
    C --> P02["P02: lines 39-76 / 20 minutes"]
    S --> P02
    C --> P03["P03: lines 77-end / 20 minutes"]
    P01 --> M["Main agent: assemble original-to-task links, STATUS, TODO and task graphs"]
    P02 --> M
    P03 --> M
    M --> Q["Choose the three easiest independent eligible tasks"]
    Q --> A["Worker 1: one registered STATUS task"]
    Q --> B["Worker 2: one registered STATUS task"]
    Q --> D["Worker 3: one registered STATUS task"]
    A --> V["Ho Kim / Chrome headless / console.mobilex.kr / actual screen and logs"]
    B --> V
    D --> V
    V --> F["Accepted task: runnable STATUS; remove completed TODO"]
    F --> Q
```

```mermaid
flowchart TD
    W["Windows local functions runnable"] --> L["Linux VM work"]
    W --> M["macOS VM work"]
    W --> LOCAL["Local implementation complete"]
    L --> LOCAL
    M --> LOCAL
    LOCAL --> DS["DaemonSet loop"]
    DS --> CH["modec and channel work"]
    I["All required functions runnable"] --> OPT["One performance optimization at a time"]
    U["Explicit subsequent user instruction"] --> VS["VSCode work"]
    U --> WS["WSL controller involvement"]
```

| Cross-plan node | Concrete binding |
| --- | --- |
| G_PLAN, X0, X_PLAN | A01: complete source mapping, registered tasks and joined graphs |
| XW, X_BROWSER | A11 and the preserved genuine Ho Kim browser; existing input controls supply the inherited baseline |
| XM | A15, A16 local initiator milestone, A17, A18; A28 owns later empty-disk acceptance |
| X_RESIDENT | A09 and B19 resident ownership/startup/shutdown paths; A10 owns the stricter immediate Stop result |
| X_PACKAGE | D03, B23, B24, D05 |
| X_RELAY | D17, D19, D21; D26 owns later replacement acceptance |
| X_VPN | B22 local transport milestone; A20, B37 and D27 own the remote and multi-node outcomes |
| G_WINDOWS, XWIN, X_WINDOWS | A35, B36, D34 local Windows milestones; explicitly gated multi-node, empty-disk and isolated-VM outcomes retain their later task rows |
| XVM | M01 |
| X_LINUX_PACKAGE | B28, B30 Linux branch, A25, A26 local branch |
| X_MAC_PACKAGE | B29, B30 macOS branch, A27 |
| G_LOCAL, XLOCAL | Current Linux stage: completed D29/B36 Linux local runtime and package milestone. Windows local milestone and D30 retain their separately prohibited future OS branches. |
| G_DAEMON | M02 deployment milestone |
| G_DAEMON_LOOP, XD, X_DAEMON | M02 completed loop and A28 |
| G_ALL_RUNNABLE, XALL, X_ALL | Every applicable function in STATUS is executable, including later interaction tasks |
| G_VSCODE, XSIGN | Explicit subsequent user instruction for the named prohibited scope |
| X_GATEWAY | Existing supported gateway capability only; protected-source changes remain prohibited |
| G_RELEASE | The registered product owner supplies its complete changed artifact and owns its publication target |

| ID | Task | Fixed estimate | Dependencies | Completion |
| --- | --- | --- | --- | --- |
| M01 | Permitted isolated VM environments | 9 minutes | G_WINDOWS | Console-controlled Linux/macOS VM targets and an isolated Windows package target preserve the original machines and sessions. |
| M02 | DaemonSet deployment and local-controller loop | 24 minutes | G_LOCAL, B31, A26 local implementation | Console operates the deployed controller resources; A28 supplies actual empty-disk NVMe read/write; the complete loop opens the channel gate. |
| R01 | Anonymous-link service execution; C095-C096 | 6 minutes | Existing D07 deployment | The mounted KV guest serves public health and anonymous GET requests through the real console browser. Retained consensus records, link destinations and absolute expiry remain intact, and Windows control continues. Scope: existing KV deployment/guest and its library task ownership needed for service execution. |

```mermaid
flowchart LR
    D07["D07 existing KV deployment"] --> R01["R01 anonymous-link execution: 6 minutes"]
    R01 --> D06["D06 public anonymous GET"]
```

Overlapping scopes run serially: A02/B07-B10/B19-B20; A08/B18; A09-A10/B17; A20/B22/D27; A22-A23/B12-B13/B34/D01/D33; A24/B33; A31-A32/B39; B23-B24/D05; B26-B27/D03-D04. A completed shared operation may satisfy several named conditions; each condition retains its own acceptance boundary and fixed estimate. GUI asset publication, download publication, controller resident mutation, KV publication and relay publication each have one owner.

```mermaid
flowchart TD
    A01 --> READY["Eligible independent tasks: shortest fixed estimate first"]
    READY --> A05["A05 panel animation: 30 minutes"]
    READY --> D02["D02 Store README: 3 minutes"]
    A11 --> XW["Preserved local control and genuine browser"]
    A09 --> XR["Resident owner lifecycle"]
    B19 --> XR
    XR --> D04
    XR --> D05
    D03 --> XP["Package and uninterrupted update completion"]
    B23 --> XP
    B24 --> XP
    D05 --> XP
    XP --> A10
    D17 --> RELAY["Generic relay control capability"]
    D19 --> RELAY
    D21 --> RELAY
    RELAY --> A21
    B22 --> VPN["Local VPN transport milestone"]
    VPN --> D27
    A35 --> WIN["Windows local readiness"]
    B36 --> WIN
    D34 --> WIN
    WIN --> M01["M01 VM targets: 9 minutes"]
    M01 --> B28
    M01 --> B29
    M01 --> B21
    M01 --> B27
    B28 --> D29
    B29 --> D30
    D29 --> LOCAL["Complete local implementation"]
    D30 --> LOCAL
    WIN --> LOCAL
    LOCAL --> M02["M02 DaemonSet loop: 24 minutes"]
    B31 --> M02
    M02 --> A28
    A28 --> LOOP["DaemonSet loop and empty-disk acceptance"]
    LOOP --> A31
    LOOP --> A32
    LOOP --> B39
    LOOP --> D31
    ALL["Every applicable function executable"] --> A29
    A29 --> A30
    A30 --> D32
```
