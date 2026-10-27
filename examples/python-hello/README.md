# Python: 인사

```sh
just example python-hello
```

[guest/main.py](guest/main.py)는 `examples/python/runner`가 PolyASM RustPython
인터프리터 (`contrib/wasm-direct-python`)로 wasm-direct 위에서 `__main__`으로
실행하는 Python 파일입니다. 인사, `sys.platform` (`polyasm`), `sys.argv`, 함수와
클래스의 결과, `json` 왕복 결과를 출력합니다.

runner는 인터프리터 이미지를 LLVM lane (`polyasm-stage1-llvm`)으로 빌드하고,
RustPython 표준 라이브러리와 이 디렉터리를 wasm-direct-fs 저장소로 가져온 다음
`wasm-direct --edma-kind blocking run --namespace python --name run`으로
실행합니다. 다른 Python 파일도 같은 runner로 실행합니다.

```sh
just example python --script path/to/program.py arg1 arg2
just example python-hello --backend llvm --toolchain polyasm-stage1-llvm
```
