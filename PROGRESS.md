# PolyASM LANG.md requirement status

## 구현 완료

M1 contrib/polyasm 및 contrib/polyasm-\* 디렉토리
M2 모든 crate std optional (cargo tree -e features,no-dev | grep -c 'feature "std"': wasm-direct-jit/polyasm-compiler/polyasm-runtime/polyasm 0, polyasm-host 기본 12·--no-default-features 0)
M3 타겟 우선순위 1·2·3순위 전 타겟 emit/실행 (cargo_recovery 38/38)
M5 apt 자유 설치, 신규 공급자 없음
M6 sudo 활용
M7 Cargo.toml 정렬 유지
M9 git 영구 미사용
M11 매 라운드 LANG.md 정독
M13 LANG.md 무수정
M15 Cost trait 교체 가능, polytime 인자로 선택
M16 .poly 전용 + libc 호출 없음
M17 동적 링킹 없음 (eDMA/epipe 대체)
M18 wasm-direct-core 확장 가능
M8 wasm-direct-core 문법·스타일 동일 (contrib 30 디렉토리 rustfmt 편차 0)
M14 polytime 실행·오프로딩 전 구간 (--test polytime 5/5)
M19 스타일 준수 우선 (동일 근거)
L1 H/W-friendly 고정폭 ISA
L3 eBPF partially compatible (polyasm-runtime/src/ebpf.rs strict 13종)
L4 Verilog partially compatible (polyasm-runtime/tests/verilog_differential.rs 7종, 3보드)
L5 PTX partially compatible (NVVM->llc->ptxas cubin)
L6 DPU partially compatible (DPA C 커널 실행, P4)
W1 고정 가상 페이지 선형 게스트 메모리
W2 export/import 삭제, epipe/eDMA syscall
W3 고성능·이식성 동시 달성 (게이트 portable 레코드 tier-1 4레인, 10 타깃 방출)
W4 그래프 단위 오프로딩 Always<StaticMemory>
W5 no_std core+alloc
W6 hint 3종
C1 독자적 바이트코드
C2 WASM 단방향 변환
C3 조건부 eBPF/Verilog 변환 Always<EBPF>
C4 Rust 상호 변환 + 디버그 정보 (cargo_recovery 38/38)
C6 Rust 전용 개발 (동일, pulley i128 store offset 교정으로 FuelExhausted 해소)
C5 cranelift 전용, LLVM 은 브릿지만
C7 x86_64/aarch64/riscv64
C8 C/C++ 소스 컴파일 + #include 바이트 동일 복원
C9 cranelift 그래프 최적화 철학
C10 FERIVer 대비 우수 성능 (252샘플 최소치가 공표 peak 초과)
C11 machine/compiler/runtime hint
C12 FPGA 기판별 target (3보드 clock·cycle·atomic 상이)
C13 Cloud-native 통합 텔레메트리 (polyasm-cli/src 61종, tests/polytime.rs 5종)
C14 auto trait Always<T, Arch=Current>
C15 중복은 macro 로 대체
C16 툴체인 결합, 쉘스크립트 없음
C17 함수/closure 간 static·runtime tick 비교
C18 raw pointer 코드 kernel·user eBPF 컴파일 (양 레인 폴백 없이 실행)
C19 closure/stmt/fn 별 Always 자동 구현
C20 Wasm 가드 제거 tick 감소 (명령수 동일)
C21 Verilog 에뮬레이터 무외부 라이브러리
C22 eBPF userland 런타임 무외부 라이브러리
C23 polytime 다중 장치 자동 배치 (죽은 native 후보 170개 제거)
C24 CDL/epipe 시나리오 다기기 실행 (validate.sh: measurements=6 unavailable=0, observed_bytes=5, terminal=success, optimal=true proof=ExhaustiveFixedCharge regions=4047, gen-2 internal-wasm-region-v1 선택; backend_regions=0 은 execution.rs:220 이 PortableFallback 리전을 선택 레인과 무관하게 포터블로 보내 PolyasmMachine 을 찍고 evidence.rs:451 이 InternalWasm 만 세는 구조적 귀결)
C25 eBPF 조건 튜토리얼 및 README 링크
C26 Send/Sync 형 미충족 에러 메세지
C27 명시적 endian, native endian 금지 (jiff 거부 확인)

## 구현중 - 벤치마크

## 구현중 - 상시준수

M12 사용자 준수조건 준수 (:: prefix 위반 0(vendored 제외), validate.sh bench 전환, benchmarks/ 4종이 production·release 기록)

## 미구현 - 벤치마크

L2 WASM-compatible 게이트웨이 E2E (log-filter·S3·q6 게스트 빌드 완료, 게이트웨이 E2E 미측정)

## 미구현 - 상시준수

M4 완성 결과만 보고
M10 .rs 독립 단위 분리 (pulley/model.rs pub(super) 필드 0, 파일 간 glob 42, super:: reach-in 53)
