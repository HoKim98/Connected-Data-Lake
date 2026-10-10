# Polytime 브라우저 GUI

```sh
just example-web polyverse
```

기록된 localhost 주소를 WebGPU 지원 브라우저에서 엽니다. 기본값은 RGBA 팔레트이며,
인자로 같은 네 가지 Rust guest 가운데 하나를 고릅니다.

```sh
just example-web polyverse gradient
just example-web polyverse curve
just example-web polyverse pulse
```

runner가 Rust guest → PolyASM → WGSL 빌드를 준비하고 HTTP 서버를 실행합니다.
브라우저는 실제 생성된 shader로 canvas를 그립니다. 네이티브 예제와 같은 guest와
Polytime GUI 변환 경로를 사용합니다. 주소는 `--listen` 또는 `.env`의
`EXAMPLE_POLYVERSE_LISTEN`으로 지정합니다.
