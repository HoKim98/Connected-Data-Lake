# Polyverse

Polyverse는 PolyASM으로 만든 화면을 `wgpu`로 그립니다. 같은 fragment
산출물을 데스크톱 창, 브라우저 canvas, 서버의 텍스처에 사용할 수 있습니다.

기본 facade는 `no_std`입니다. 창이 필요한 프로그램은 `window` feature를,
이미 wgpu 엔진이 있는 프로그램은 `render` feature를 켭니다. wgpu와 winit이
필요한 호스트 기능은 해당 feature에서만 연결됩니다.

## 창 열기

컴파일러가 만든 `FragmentShader`를 `shader`에 넣습니다. Polyverse 사용자
코드에는 `Emitter`가 필요하지 않습니다.

```rust,ignore
let session = polyverse::window::run(polyverse::window::View {
    shader,
    title: "Polyverse".into(),
    width: 960.try_into()?,
    height: 540.try_into()?,
    fallback_adapter: false,
    frame_limit: None,
})?;
```

네이티브에서는 메인 스레드에서 호출하며 창을 닫을 때 반환합니다. 프로세스에서
창 이벤트 루프는 한 번 생성합니다. WebAssembly에서는 canvas를 문서에
추가한 뒤 즉시 반환하고 브라우저 이벤트 루프에서 초기화와 렌더링을 진행합니다.
`session.status()`로 `Starting`, `Running`, `Closed`, `Failed`를 확인합니다.
브라우저는 WebGPU를 지원하고 보안 컨텍스트에서 실행되어야 합니다.

`frame_limit: Some(3.try_into()?)`는 실제로 세 프레임을 표시한 뒤 종료합니다.
자동 실행 검증에서는 이 옵션으로 창을 닫습니다.

## 기존 wgpu 엔진에 넣기

파이프라인은 한 번만 만듭니다.

```rust,ignore
let renderer = polyverse::render::Renderer::prepare(polyverse::render::Prepare {
    engine,
    shader,
    format,
}).await?;
```

각 프레임은 앱이 가진 command encoder와 texture view에 기록합니다. GPU
결과를 CPU로 복사하거나 매 프레임 셰이더를 다시 컴파일하지 않습니다.

```rust,ignore
renderer.draw(polyverse::render::Draw {
    encoder: &mut encoder,
    target: &texture_view,
    clear: polyverse::render::wgpu::Color::BLACK,
});
```

`renderer.engine()`의 device와 queue를 사용해 계산 작업과 렌더링을 같은
submission에 모을 수 있습니다. 브라우저와 서버가 동일한 compute artifact와
invocation 데이터를 사용할 수 있으며, 네트워크 전송과 클러스터 작업 배치는
호출 앱이 담당합니다.

## 검증

```sh
cargo test -p polyverse-render
cargo test -p polyverse-window --test presentation
cargo check -p polyverse --features window --target wasm32-unknown-unknown
```

렌더링 테스트는 Mesa CPU Vulkan으로 서로 다른 크기의 텍스처에 그린 모든
픽셀을 비교합니다. 창 테스트는 `Xvfb`가 필요하며 실제 X11 surface에 세
프레임을 표시합니다. 이는 드라이버 실행 검증이며 GPU 성능 측정은 아닙니다.

브라우저에서 실제 WebGPU 계산과 canvas 표시까지 검사하려면
[브라우저 시험 절차](../polyasm-examples/README.md#브라우저-webgpu)를 따릅니다.
위 `cargo check` 명령은 타겟 컴파일만 검사합니다.
