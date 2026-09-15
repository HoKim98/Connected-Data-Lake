# Polytime 브라우저 GUI

```sh
just example-web polyverse
```

출력된 localhost 주소를 WebGPU 지원 브라우저에서 엽니다. 기본값은 RGBA 팔레트입니다.
같은 네 가지 Rust guest를 선택할 수 있습니다.

```sh
just example-web polyverse gradient
just example-web polyverse curve
just example-web polyverse pulse
```

runner가 Rust guest → PolyASM → WGSL 빌드를 준비하고 HTTP 서버를 실행합니다.
브라우저는 실제 생성된 shader로 canvas를 그립니다. 네이티브 예제와 같은 guest와
Polytime GUI 변환 경로를 사용합니다. `--listen` 또는 `.env`의
`EXAMPLE_POLYVERSE_LISTEN`으로 주소를 변경할 수 있습니다.
