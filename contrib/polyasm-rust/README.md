# polyasm-rust

Rust 컴파일러의 PolyASM 확장이다. 공개 항목은 `rustc_driver::Callbacks`를
구현하는 `PolyasmRust` 하나이고, 이 확장을 링크한 컴파일러가 모든 컴파일에 이
콜백을 건다.

## 역할

- 모든 컴파일이 제네릭 auto trait을 받아들인다. `polyasm` crate의 `Always`와
  `NotAlways`가 PolyASM 타겟에서 lang item `polyasm_always`,
  `polyasm_compiler_counterexample`로 이 trait을 선언한다.
- `polyasm-unknown-unknown`, `polyasm32-unknown-unknown`,
  `polyasm64-unknown-unknown`은 WebAssembly의 32, 32, 64비트 배치 위에 선
  PolyASM 타겟이다. `target_abi`는 `polyasm`이고, LLVM은 객체 자리에 bitcode를
  쓴다. PolyASM 컴파일은 루프의 벡터화와 부분, 런타임 unrolling을 기계에 맡기고,
  기계가 emit 때 각 루프를 제 프로세서에 맞게 쓴다. 상수 반복 횟수의 루프는
  비용 600 안에서 모두 펼친다.
- `bin`과 `cdylib`만으로 이루어진 PolyASM 컴파일은 컴파일러의 LTO로
  `compiler_builtins`와 `no_builtins` crate까지 crate 그래프 전체를 한 모듈로
  모은다. `polytime::Runtime`이 `polytime-frontend-llvm`,
  `polytime-plugin-bounds`, `polytime-plugin-cost`, `polytime-plugin-fuel`,
  `polytime-plugin-loops`, `polytime-backend-aot`, `polytime-machine-polyasm`의
  조합으로 그 모듈을 `.poly` 이미지로 쓴다. 이미지는 컴파일이 fat LTO를 돌 때
  나오고, `[cdylib, rlib]` crate의 이미지는 `cargo rustc --crate-type cdylib`이
  쓴다.
- `require_always`, `require_not_always`, `require_statement` 표지는 몸체와
  속성을 하나씩 가리킨다. 컴파일러는 그 몸체를 내보낸 레코드로 남기고, 그
  레코드를 담은 모듈마다 같은 조합을 돌려, plugin이 세운 속성이 표지의 속성과
  어긋나는 자리에서 빌드를 멈춘다. 모든 판정은 `polytime-plugin-*`에 있다.
- 모든 컴파일은 `extern "polyasm" fn`, 곧 확장 명령어셋의 함수에 weak 심볼을
  준다. 그 몸체는 기계가 엔진으로 쓰는 함수 곁에서 대체 구현으로 선다. 이
  함수는 crate가 주는 심볼과 `core::polyasm::extension`이 주는 네임스페이스와
  네임을 갖고, `#[no_mangle]`, `#[export_name]`을 단 함수와 네임스페이스와
  네임을 빠뜨린 함수에서 빌드가 멈춘다.

## 빌드

```sh
python3 contrib/polyasm-rust/build.py all
```

`compiler`는 `3rd/rust`의 stage 1 컴파일러를, `extension`은 그 컴파일러의
라이브러리 위에서 이 crate를 빌드하고, `all`은 둘을 차례로 돌린다. `--compiler`와
`--cargo`의 기본값은 `POLYASM_STAGE0_RUSTC`와 `POLYASM_STAGE0_CARGO`이다.
`--command check`는 `extension`을 `cargo check`로 돌린다.
