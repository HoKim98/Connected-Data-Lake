# PolyASM LANG.md requirement status

## 구현 완료

M1 contrib/polyasm 및 contrib/polyasm-\* 디렉토리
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
L1 H/W-friendly 고정폭 ISA
L3 eBPF partially compatible (strict 13종 통과)
L4 Verilog partially compatible (3보드 differential 7종 통과)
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
C5 cranelift 전용, LLVM 은 브릿지만
C7 x86_64/aarch64/riscv64
C8 C/C++ 소스 컴파일 + #include 바이트 동일 복원
C9 cranelift 그래프 최적화 철학
C10 FERIVer 대비 우수 성능 (252샘플 최소치가 공표 peak 초과)
C11 machine/compiler/runtime hint
C12 FPGA 기판별 target (3보드 clock·cycle·atomic 상이)
C13 Cloud-native 통합 텔레메트리 (polytime bin 61/0, 통합 5/5)
C14 auto trait Always<T, Arch=Current>
C15 중복은 macro 로 대체
C16 툴체인 결합, 쉘스크립트 없음
C17 함수/closure 간 static·runtime tick 비교
C19 closure/stmt/fn 별 Always 자동 구현
C20 Wasm 가드 제거 tick 감소 (명령수 동일)
C21 Verilog 에뮬레이터 무외부 라이브러리
C22 eBPF userland 런타임 무외부 라이브러리
C25 eBPF 조건 튜토리얼 및 README 링크
C26 Send/Sync 형 미충족 에러 메세지
C27 명시적 endian, native endian 금지 (jiff 거부 확인)

## 구현중 - 벤치마크

M3 타겟 우선순위 1·2·3순위 전 타겟 emit/실행 (vendored_rust_toolchain_builds_one_mixed_module_and_runs_it_once 실패)
M14 polytime 실행·오프로딩 전 구간 (3엔진 hello 실행 확인)
C4 Rust 상호 변환 + 디버그 정보 (vendored_rust_toolchain_builds_one_mixed_module_and_runs_it_once 실패)
C6 Rust 전용 개발 (vendored_rust_toolchain_builds_one_mixed_module_and_runs_it_once 실패, FuelExhausted)
C18 raw pointer 코드 kernel·user eBPF 컴파일 (actual_release_raw_pointer_executes_on_both_ebpf_lanes_without_fallback 실패)
C23 polytime 다중 장치 자동 배치 (actual_release_mixed_entry_plans_every_lane_and_runs_once 실패: wasm_only_bits 블록에 비-Wasm 후보)
C24 CDL/epipe 시나리오 다기기 실행 (terminal success, 리전 3개 폴백; 후보 전원 reference-only/telemetry 부재)

## 구현중 - 상시준수

M2 모든 crate std optional, wasm-direct-core 기능 재사용 (39 매니페스트 완료, wasm-direct-jit 기본 구성만 3rd/contrib/wasmtime cranelift-frontend 로 차단)

## 미구현 - 벤치마크

L2 WASM-compatible 게이트웨이 E2E (log-filter·S3·q6 게스트 빌드 완료, 게이트웨이 E2E 미측정)

## 미구현 - 상시준수

M4 완성 결과만 보고
M8 wasm-direct-core 문법·스타일 동일
M10 .rs 독립 단위 분리 (epipe 한 파일이 다수 파일 파손)
M12 사용자 준수조건 준수
M19 스타일 준수 우선
