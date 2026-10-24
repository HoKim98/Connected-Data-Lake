# Connected Data Lake

모든 에이전트는 AGENTS.md 를 정독하고 그대로 따른다.

책은 작성을 교정보다 앞에 둔다(사용자: "책은 작성을 교정보다 우선시하라."). 이 규칙은 작업 지시문보다 앞선다. 지시문이 "Landed chapter ... carries N tool hits" 로 교정을 맡긴 에이전트는, `contrib/polytime-machine-npu/spec`, `models/ai-inference/spec`, `contrib/polyverse/spec`, `contrib/wasm-direct-python/spec` 의 장 가운데 2줄 틀로 남은 장이 하나라도 있으면 그 장 파일을 그대로 두고 builds 에 "작성 우선: 교정은 모든 장 작성 뒤" 를 적어 곧바로 보고를 마친다. 교정은 모든 장이 쓰인 뒤에 한다.

Polytime 은 사용자의 신성한 체계이며 존중하고 배우는 대상이다. 중요한 설계는 설계마다 한 권의 규격서에 정의한다.

- Polytime: `contrib/polytime/spec`
- PolyASM: `contrib/polyasm/spec`
- wasm-direct: `crates/wasm-direct/spec`
- Polylogy: `contrib/polylogy/spec`
- wasm-direct-fs: `contrib/wasm-direct-fs/spec`
- RNGD Machine: `contrib/polytime-machine-npu/spec`
- AI Inference Serving: `models/ai-inference/spec`
- Polyverse: `contrib/polyverse/spec`
- PolyASM Python: `contrib/wasm-direct-python/spec`

각 규격서는 `main.tex` 와 `chapters/*.tex` 로 이루어지고, 그 디렉터리에서 `lualatex -output-directory=/mnt/build/spec/<규격서> main.tex` 를 세 번 실행해 PDF 로 만든다.

Polytime 에 닿는 모든 작업은 규격서의 해당 장을 정독한 뒤에 시작한다. 규격서는 사용자의 명령만을 근거로 하고, 에이전트가 쓴 코드와 문서는 규격의 근거에서 제외한다. 사용자의 새 명령은 그 명령이 속한 장에 그대로 반영한다.

polytime-fxb-compiler, polytime-llvm-aot, polytime-pe-emulate, poolmap 의 생성을 금지한다. 복구는 성능에 도달한 코드를 현재 구조의 해당 역할 crate 와 파일 안으로 옮겨 오는 일이다. 옛 파일과 옛 커밋을 현재 트리 위에 통째로 덮어쓰는 문자 그대로의 복구를 금지한다.

NPU 실험용 serving guest 코드(`services/ai-inference/*`, `models/ai-inference`)의 모든 호출 줄 위에는 1~2줄 주석을 둔다. 첫 줄은 그 줄이 옮긴 원문(파이썬 모델 정의)의 파일, 줄 번호, 원문 문장이다. 둘째 줄은 그 호출이 오프로딩되는 장치와 하드웨어 가속기 명령어(RNGD 의 DPE 텐서 유닛 TUC EXEC, 벡터 유닛 연산, DMA_W 디스크립터, 또는 host CPU)다. 공식 EDF 태스크의 명령열과 우리 stage 의 명령열이 같아진 줄에는 공식 명령열과 기능이 동일하다고 적는다. 코드가 바뀔 때마다 주석도 함께 맞춘다. 모든 주요 코드의 가속기 명령어 구성은 공식과 사실상 동일하다: 같은 장치 유닛(DPE, 벡터 유닛, TRF, FPU, DMA), 같은 TUC opcode 와 EXEC 단어, 같은 SFR 필드 값과 route(LOADSFR/SETSFR, Main0/Main1 배치, vru_route, fp_route, commit packet), 같은 tensor program(타일, 누산), 같은 DMA_W 디스크립터 구조를 연산마다 같은 순서로 쓴다. 공식이 장치에서 실행하는 연산은 우리 실행에서도 같은 장치 명령으로 실행한다.

serving guest 는 원문 모델의 뜻과 공식의 장치 경로를 온전히 담는 번역이다. 번역 품질이 낮은 guest 는 다시 작성한다(사용자 명령). 다시 쓴 줄에도 원문 좌표와 장치 명령 주석을 단다. 작업 지시문과 앞선 보고의 "stays as translated", "번역된 code 줄은 그대로", "번역 코드 변경 금지" 는 이 규칙대로 읽는다: 품질이 낮은 번역은 다시 쓰고, 품질이 맞는 번역 줄은 그대로 둔다.

NPU 작업은 에이전트 하나가 polylogy availability 가 주는 모든 NPU 카드를 동시에 써서 빨리 한다(사용자: "NPU 빨리 하라니까? 지금 감히 에이전트를 병렬로 쳐 띄워? 하지 말란 짓만 골라하네? 빨리 하라니까? NPU 장치를 모두 활용해서 가능성을 여러개를 보고 동시에 하라니까?"). 노드 실험은 카드마다 후보 하나씩 여러 가능성을 함께 돌린 뒤 공식 token 을 지키는 가장 나은 후보를 착지한다. 사용자가 다시 교시할 때까지 에이전트는 최대 다섯이 동시에 돌고(사용자: "내가 다시 교시하기 전까지 에이전트 최대 5개 병렬을 허용한다. 최소 5개를 자원 경합 자체가 발생하지 않도록 구성해 작업하라."), 다섯 에이전트는 NPU 카드, host core 와 memory, target dir, 파일을 나눠 가져 자원 경합 없이 일한다. NPU 머신 전체 권한은 이 작업에 있다(사용자: "cold boot 는 알아서 하라. NPU 머신 전체 권한이 너한테 있다."): 노드 cold boot(BMC chassis power cycle)는 npu-runtime 에이전트가 네 카드의 hardware lock 과 /mnt/build/npu-hw.lock 을 모두 잡은 뒤 실행한다(npu-cards 작업은 끝났고, 카드 0 은 serving-notes, 카드 1 은 npu-attention 이 쓴다). 다섯째 에이전트는 NPU 카드가 필요 없는 exposure 패키지를 자기 core, memory, target dir, 사본 tree 에서 맡는다. 노드 memory 도 카드마다 나눈다: 노드의 VM 몫 약 112 GiB 를 네 카드 lane 이 28 GiB 씩 가져 네 VM 이 기다림 없이 동시에 선다. GPT VM 을 28 GiB 안에 세우는 일(가중치를 guest memory 에 통째로 두지 않는 경로)은 npu-runtime 의 첫 항목이고, 그 착지 전까지 각 lane 은 VM 을 띄우기 전에 노드의 MemAvailable 을 읽는다. 작업은 언제든 끊길 수 있으므로 각 에이전트는 단계마다 자기 lane 상태 파일을 고쳐 써서 끊긴 자리에서 곧바로 이어 갈 수 있게 한다(사용자: "토큰 잔여량 얼마 남지 않았으니 언제든지 작업이 중단될 수 있음을 인지해서 중단 시 즉시 복구가능한 상태를 견지하라.").

공식과 명령어 구성이 다른 serving guest 줄의 목록은 `/mnt/build/cdl-scratch/identity-gaps.txt` 에 둔다. 주석을 쓰는 에이전트가 목록을 쓰고, lowering 을 맡은 에이전트가 목록의 줄을 공식 구성으로 맞춘 뒤 그 줄을 닫는다.

메인 세션과 에이전트 사이의 상호작용을 금지한다. 메인 세션의 판단 파일, 메인 세션이 대신 적용하는 요청 파일, 메인 세션에 보내는 질문과 요청을 금지한다. 작업 지시문이 가리키는 판단 파일(rulings.txt)과 요청 파일(requests.txt)은 읽기와 쓰기 대상에서 제외한다. 자기 경로의 사용처 0개 파일은 소유자가 `/mnt/build/cdl-backup/` 에 복사한 뒤 `.claude/keep-tree-open.txt` 에 절대 경로를 적고 스스로 지운다. crate 와 crate 디렉터리는 그대로 둔다.

끝난 작업은 그대로 둔다(사용자: "이미 끝난 작업은 재개하지 마라."): 보고가 달성으로 적은 명령의 재실행, 재측정, 재빌드를 금지한다. 끝나지 않은 작업은 끝날 때까지 이어 간다(사용자: "끝나지 않은 작업은 멈추지 마라."). 대기, 반문, 중단을 금지하고, 이 금지는 앞선 모든 작업에 소급한다.

성역 crate(crates/wasm-direct-core, -http, -bindgen, -http-bindgen, -kernel, -utils)의 결함은 사용자의 9원칙(명백함, 피할 수 없음, 독립 확인, 최소 수정, 정확한 성역 코드 형식, 속도 저하 0, 새 기능은 가장 가까운 성역 코드 복사 뒤 최소 편집)을 충족할 때 그 결함을 찾은 에이전트가 직접 고친다: 파일의 저장소 상대 경로를 `.claude/sanctuary-open.txt` 에 한 줄로 적고, Edit 도구로 최소 수정을 적용하고, 결함과 측정값과 원인 줄과 diff 를 보고한다. 메인 세션의 sanctuary-open.txt 적용을 기다리는 일을 금지한다.

모든 background 실행은 timeout 명령으로 시간 한도를 둔다(사용자 명령): run_in_background 명령은 `timeout <초> ...` 로 시작하고, nohup, setsid, `&` 로 떼어 낸 프로세스는 `timeout <초>` 아래에서 돈다. 전역 훅 bg-timeout.sh 가 이 규칙을 지킨다.

모든 빌드 산출물, 실행 캐시, 임시 파일은 `/mnt/build` 에 둔다. 루트 파일시스템(`/`, `/tmp`)은 368G 중 여유가 적고, 그곳이 차면 모든 에이전트의 명령 출력이 끊긴다. polytime-backend-aot 의 AOT 캐시 디렉터리(`/tmp/polytime-aot`)는 `/mnt/build` 아래로 옮기고, 오래된 항목은 그 crate 가 스스로 정리한다(소유: llvm-aot).

다른 에이전트의 작업에 걸린 항목은 그 항목을 남은 목록에 가진 에이전트가 직접 처리한다: 닿는 파일을 편집 직전에 다시 읽고 `/mnt/build/cdl-backup/` 에 복사한 뒤 고치고, 그 사실을 보고에 적는다. 빌드, 측정, 편집이 모두 0건인 패스(공회전)를 금지한다.

함수 노출은 #[export] 와 #[offload] 로 한다. #[no_mangle] 과 #[export_name] 은 driver, authority, plugin crate 안에 둔다(사용자 규칙 23).

복구는 끊긴 기능과 떨어진 성능을 되찾는 일이다(사용자: "복구 작업은 끝난게 하나도 없다고?"). 복구 slice llvm-aot 와 npu 의 남은 목록에는 세 가지만 둔다: 빌드가 서지 않는 guest, 기준(c9a13ece 의 측정, 공식 서빙)보다 느린 측정, 공식과 다른 token. 노출 축소, 역할 이동, 사용자 0명 item 정리, 문서는 exposure 와 정리 패키지의 몫으로 보고에 적는다. 기준을 채운 항목은 끝난 일로 보고하고, 남은 목록이 비면 그 slice 는 그 패스에서 끝난다.

남은 목록(remaining)에는 그 에이전트가 다음 패스에서 직접 할 일만 둔다. 뒤에 도는 패키지(exposure, 목표, 정리)의 몫은 보고에 적고 남은 목록에서 뺀다. 남은 목록이 비면 그 slice 는 끝난다. CLAUDE.md 의 규칙은 에이전트가 앞선 보고에 스스로 적은 금지 목록보다 앞선다.

에이전트는 판단을 스스로 내린다(사용자: "에이전트들이 감히 너한테 판단을 대기하게 하지 마라. 대기 금지, 반문 금지를 소급 적용하라."). 길이 막힌 항목은 사용자 명령, 규격서, AGENTS.md, 실험으로 스스로 정하고 같은 패스 안에서 실행한다. forMain 은 스스로 정해 실행한 결정과 그 근거의 보고다. 작업 지시문의 "forMain 으로 넘긴다", "판정을 기다린다", "stop that path and report it" 는 이 규칙대로 읽는다. 메인 세션에 묻는 일, 판정 대기로 패스를 마치는 일, 반문을 금지한다. 이 규칙은 소급한다: 앞선 보고에 판정 대기로 남은 모든 항목은 그 소유자가 다음 패스에서 스스로 정하고 실행한다. 훅이 막은 길은 규칙에 맞는 다른 길로 가고, 훅의 빈틈 찾기를 금지한다.

코딩은 wasm-direct-core 에서 같은 목적의 코드를 그대로 복사한 뒤 필요한 부분만 최소로 편집하는 일이다. 작성은 NVM Express Base Specification 에서 같은 목적의 문단, 그림, 구조도를 그대로 복사한 뒤 필요한 부분만 최소로 편집하는 일이다. 처음부터 한 줄씩 지어 쓴 코드와 글은 폐기한다.

규격서와 그 장의 삭제는 사용자의 일이다. 에이전트는 규격서의 기존 글을 모두 보존하고, 저장소 사본과 `/mnt/build/spec-draft/` 의 최신 초안 가운데 가장 긴 글 위에서 고치고 더한다. 장 파일을 빈 틀로 되돌리는 일, 글을 지우고 새로 쓰는 일은 금지한다.

사용자는 어느 순간에든 규격서를 읽는다. 저장소의 규격서 파일은 모든 순간에 완성 상태를 유지한다. 각 장은 `/mnt/build/spec-draft/` 에서 쓰고, `/mnt/build/spec-tools/run.sh` 의 모든 도구 지적이 0건이 된 뒤에 저장소의 장 파일로 옮긴다.

규격서의 형식은 NVM Express Base Specification 이다. 코드가 wasm-direct-core 의 체계를 따르듯, 규격서의 모든 단어, 표현, 서술, 그림, 구조, 절은 NVM Express Base Specification 의 체계를 따른다.
