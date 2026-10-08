# Furiosa builder 실행 조건

`fxb build <model> <out.fxb>`(SDK3 `furiosa-llm 2026.3.0`)는 config의 architecture로 model registry 항목을 고르고, 커널마다 `furiosa-tcc --stdin --target-npu renegade-8pe`를 실행한다. registry 밖의 architecture는 오류로 끝나고, 등록된 architecture의 다른 크기는 가장 가까운 항목의 bucket preset과 parallel config를 쓴다.

## C 컴파일 단계

`furiosa-tcc`는 PE C 본문을 `aarch64-linux-gnu-gcc -r -nostdlib -static -xc - -lpe -std=c11`로 컴파일한다. 컴파일러는 PATH에서 찾고, 본문은 `assert.h`, `string.h`, `stdint.h`와 tcc가 임시 디렉터리에 쓰는 `pe.h`, `printf.h`, `span.h`, `tuc.h`, `libpe.a`를 읽는다. cross gcc가 PATH 밖에 있으면 spawn이 ENOENT를 내고 `rlir_to_edf/c_compiler.rs:53`이 `Compilation failed: No such file or directory (os error 2)`로 끝난다.

Ubuntu noble의 cross package를 `dpkg -x`로 푼 디렉터리가 이 조건을 채운다. gcc driver는 자기 위치 기준으로 `cc1`, `as`, `ld`, aarch64 libc header를 찾고, binutils는 같은 트리의 공유 라이브러리를 `LD_LIBRARY_PATH`로 읽는다.

| 항목            | 값                                                                                                                                                                                                                                                    |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| package         | `gcc-aarch64-linux-gnu cpp-aarch64-linux-gnu gcc-13-aarch64-linux-gnu cpp-13-aarch64-linux-gnu gcc-13-aarch64-linux-gnu-base binutils-aarch64-linux-gnu libgcc-13-dev-arm64-cross libc6-dev-arm64-cross libc6-arm64-cross linux-libc-dev-arm64-cross` |
| NPU host 위치   | `/mnt/build/toolchains/aarch64-linux-gnu`                                                                                                                                                                                                             |
| PATH            | `<위치>/usr/bin`                                                                                                                                                                                                                                      |
| LD_LIBRARY_PATH | `<위치>/usr/lib/x86_64-linux-gnu`                                                                                                                                                                                                                     |

## 컴파일 캐시

`furiosa-tcc --cache-root $HOME/.cache/furiosa/compiler`는 입력 key마다 `key.bin`과 `output.bin`을 쓴다. 실패한 컴파일도 `output.bin`에 상태 1과 오류 문자열로 남고, 같은 입력은 tcc 실행 대신 그 오류를 돌려준다. 오류 문자열 `c_compiler.rs:53`을 담은 항목을 지우면 다음 build가 다시 컴파일한다.

## config 입력

kernel generator는 registry 항목의 기본 config에 입력 config의 키를 덮어쓴다. 기본 config 밖의 키(`_name_or_path`, `rope_parameters`, `head_dim` 등)는 `KeyError: Invalid config override key`로 끝난다. transformers 5 직렬화 config(`rope_parameters`)는 오류로 끝나고, transformers 4 직렬화 config(`rope_scaling`, `rope_theta`)는 통과한다.

## 자원

커널 하나의 tcc는 최대 상주 메모리 5-8 GiB를 쓴다(O0 5.1 GiB, O3 7.6 GiB). `--concurrency`는 host의 가용 메모리를 이 값으로 나눈 수 이하로 둔다. llama 항목의 bucket preset은 O3에서 59 kernel, O0에서 9 kernel이다.

```sh
T=/mnt/build/toolchains/aarch64-linux-gnu/usr
PATH=$T/bin:/mnt/build/venvs/furiosa-llm-2026.3.0/bin:$PATH LD_LIBRARY_PATH=$T/lib/x86_64-linux-gnu fxb build <model> out.fxb --concurrency 8
```
