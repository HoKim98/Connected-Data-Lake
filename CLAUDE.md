# Connected Data Lake

모든 에이전트는 AGENTS.md 를 정독하고 그대로 따른다.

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

코딩은 wasm-direct-core 에서 같은 목적의 코드를 그대로 복사한 뒤 필요한 부분만 최소로 편집하는 일이다. 작성은 NVM Express Base Specification 에서 같은 목적의 문단, 그림, 구조도를 그대로 복사한 뒤 필요한 부분만 최소로 편집하는 일이다. 처음부터 한 줄씩 지어 쓴 코드와 글은 폐기한다.

규격서와 그 장의 삭제는 사용자의 일이다. 에이전트는 규격서의 기존 글을 모두 보존하고, 저장소 사본과 `/mnt/build/spec-draft/` 의 최신 초안 가운데 가장 긴 글 위에서 고치고 더한다. 장 파일을 빈 틀로 되돌리는 일, 글을 지우고 새로 쓰는 일은 금지한다.

사용자는 어느 순간에든 규격서를 읽는다. 저장소의 규격서 파일은 모든 순간에 완성 상태를 유지한다. 각 장은 `/mnt/build/spec-draft/` 에서 쓰고, `/mnt/build/spec-tools/run.sh` 의 모든 도구 지적이 0건이 된 뒤에 저장소의 장 파일로 옮긴다.

규격서의 형식은 NVM Express Base Specification 이다. 코드가 wasm-direct-core 의 체계를 따르듯, 규격서의 모든 단어, 표현, 서술, 그림, 구조, 절은 NVM Express Base Specification 의 체계를 따른다.
