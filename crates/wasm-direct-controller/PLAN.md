<!-- codex-document-policy: structured -->

# Work plan

> 2시간 이지랄 떠네 또라이 새끼들아? 시간 10배 줄인다

The fixed time allocation for every unfinished task is one tenth of its original allocation under this instruction. Task scope, original commands and completion criteria remain fixed. Actual elapsed time remains measurable against the allocation; only completed outcomes receive executable status.

| Original lines | Tasks, fixed estimates, completion conditions and graph |
| --- | --- |
| C001-C038 | [PLAN-P01.md](PLAN-P01.md) |
| C039-C076 and S001-S034 | [PLAN-P02.md](PLAN-P02.md) |
| C077-C113 | [PLAN-P03.md](PLAN-P03.md) |

STATUS.md owns current OS states. TODO.md owns unfinished tasks. The three source partitions retain their task scope, estimates and dependency edges. Shared implementation receives one active owner; each linked task keeps its own completion condition.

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
| G_LOCAL, XLOCAL | Windows local milestone and D29/D30 local controller milestones |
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
