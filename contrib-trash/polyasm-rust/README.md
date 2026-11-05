# polyasm-rust

`polyasm-rustc`가 `libpolyasm_rust`를 동적 로딩한다. 단일 Cargo 패키지가 드라이버와 동적 라이브러리를 제공한다. 드라이버와 확장은 같은 Rust 컴파일러 빌드의 `rustc_private` ABI를 사용한다. 기본 확장 파일의 존재 여부로 확장 콜백과 Rust 기본 콜백을 선택한다.

표준 `rustc`는 공통 연결부의 기본 동작을 사용한다. 확장 드라이버는 PolyASM 타겟, `Always` 판정, GIST, 전용 intrinsic, 코드 생성과 라이브러리 소스를 등록한다.

설치 루트는 원본 호스트 라이브러리를 보관한다. 확장은 `lib/polyasm-rust/toolchain`의 전용 라이브러리를 선택한다. `rustc-mainstream`과 기본 확장 파일이 빠진 드라이버는 원본 호스트 라이브러리를 사용한다. `--sysroot`는 사용자가 지정한 라이브러리 경로를 선택한다.

## 구성

| 위치 | 역할 |
| --- | --- |
| `src/driver.rs`, `src/bin/polyasm-rustc.rs` | 동적 로딩, 컴파일러 콜백, 옵션 설정 |
| `src/analysis`, `src/checks.rs`, `src/providers.rs` | `Always`, 속성 판정, 컴파일러 질의 연결 |
| `src/gist`, `src/session.rs` | GIST 및 동반 컴파일 |
| `src/llvm`, `src/clif`, `src/ssa.rs` | LLVM·Cranelift 코드 생성과 이미지 출력 |
| `targets` | PolyASM 타겟 정의 |
| `sysroot`, `src/sysroot.rs` | `FileLoader`를 통한 표준 라이브러리 소스 확장 |
| `build.py` | 컴파일러, 확장, 표준 라이브러리 빌드와 설치 |

LLVM·Cranelift의 기본 코드 생성기는 `3rd/rust`에서 가져온다. Cranelift와 Pulley의 외부 소스는 `3rd/wasmtime`, 메모리 할당기는 `3rd/dlmalloc-rs`를 사용한다.

공유 Cranelift는 Rust 기본 백엔드가 요구하는 `0.137`을 사용한다. `3rd/wasmtime`의 프로젝트 변경과 컴파일러용 Pulley 변경을 같은 소스에 통합한다.

## Rust 공통 연결부의 이유

기존 `rustc_driver::Callbacks`, 질의 공급자 교체, `Config::extra_symbols`, `FileLoader`, 타겟 JSON과 `CodegenBackend`를 사용한다. 아래 연결부는 각 컴파일 단계의 내부 결정에 확장을 연결한다.

| 컴파일러 영역 | 공통 연결부 | 기본 동작 |
| --- | --- | --- |
| `rustc_interface`, `rustc_driver_impl` | 드라이버의 타겟 정의·목록 출력과 세션 설정 전달 | 기본 타겟 선택·출력과 세션 생성 |
| `rustc_session`, `rustc_data_structures` | 타입별 확장 데이터, cfg 구성, 문법 허용 정책 | 빈 데이터와 기존 문법·cfg |
| `rustc_ast_passes` | auto trait의 제네릭 허용 정책 | 기존 제네릭 제한 |
| `rustc_attr_parsing`, `rustc_passes` | 확장 lang item을 진단 항목에 연결하고 적용 위치 지정 | 기존 속성과 lang item 처리 |
| `rustc_middle` | 기본값을 가진 공통 훅과 컴파일 세션 내부 캐시 | 기본 질의와 기본 훅 |
| `rustc_next_trait_solver`, `rustc_trait_selection` | 외부 trait의 판정·유보·진단과 dyn 호환성 정책 | 기존 trait solver |
| `rustc_hir_analysis`, `rustc_hir_typeck` | 외부 intrinsic 시그니처, trait 구현 정책, 의무 수집 | 기존 시그니처와 의무 수집 |
| `rustc_const_eval` | 확장 타입의 상수 표현 정규화 | 입력 타입 유지 |
| `rustc_mir_transform` | shim 준비와 인라이닝 정책, 최적화 진입점 공개 | 기존 MIR 처리 |
| `rustc_monomorphize` | 추가 루트·참조, 함수 실체화, linkage 정책 | 기존 수집과 배치 |
| `rustc_ty_utils` | 확장 호출 규약의 ABI 조정 | 기존 ABI 계산 |
| `rustc_codegen_ssa` | 호출·속성·모듈 설정·LTO 연결과 사용 API 공개 | 기본 코드 생성 설정 |
| `rustc_codegen_llvm` | 호출·intrinsic·속성 연결과 사용 API 공개 | LLVM 기본 구현 |
| `rustc_codegen_cranelift` | 타겟·하강·IR 처리 연결과 사용 API 공개 | Cranelift 기본 구현 |

전용 기능 이름, 판정 알고리즘, intrinsic 구현과 타겟별 정책은 이 crate가 소유한다. Rust의 부트스트랩과 표준 라이브러리 소스는 원본 구성을 사용한다. 빌더는 별도 소스 경로에서 원본 부트스트랩을 실행하고, 확장 드라이버가 라이브러리 소스를 읽으며 전용 변경을 적용한다.

## 빌드

```sh
python3 contrib/polyasm-rust/build.py all
```

`POLYASM_STAGE0_RUSTC`와 `POLYASM_STAGE0_CARGO`로 부트스트랩 도구를 지정한다. `--compiler`, `--cargo`, `--jobs`, `--lanes`, `--targets`, `--output`으로 구성을 지정한다. 개별 작업은 `compiler`, `extension`, `library`, `install`이다.

설치 이름은 `polyasm-stage1-llvm`과 `polyasm-stage1-cranelift`이다. 설치본은 호스트·PolyASM·WebAssembly 라이브러리와 동적 확장을 함께 제공한다. LLVM과 컴파일러가 같은 공유 LLVM을 사용한다.

`RUSTC_EXTENSION`은 로딩할 동적 라이브러리를 지정한다. `POLYASM_RUST_ROOT`는 타겟과 라이브러리 확장 자료의 경로를 지정한다. `POLYASM_CODEGEN_BACKEND`는 PolyASM의 기본 코드 생성기를 지정한다.
