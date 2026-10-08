# Polyverse

Polyverse는 PolyASM으로 만든 화면을 `wgpu`로 그립니다. 같은 fragment
산출물을 데스크톱 창, 브라우저 canvas, 서버의 텍스처에 사용합니다.

기본 facade는 `no_std`입니다. 창을 여는 프로그램은 `window` feature를,
이미 wgpu 엔진을 가진 프로그램은 `render` feature를 켭니다. wgpu와 winit을
쓰는 호스트 기능은 해당 feature에서 연결됩니다.

## 창 열기

컴파일러가 만든 `FragmentShader`를 `shader`에 넣습니다. Polyverse 사용자
코드는 `FragmentShader` 하나로 동작합니다.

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

네이티브에서는 메인 스레드에서 호출하며 창을 닫을 때 반환합니다. 프로세스는
창 이벤트 루프를 한 번 생성합니다. WebAssembly에서는 canvas를 문서에 추가한
뒤 즉시 반환하고 브라우저 이벤트 루프에서 초기화와 렌더링을 진행합니다.
`session.status()`는 `Starting`, `Running`, `Closed`, `Failed`를 알려 줍니다.
브라우저는 WebGPU를 갖추고 보안 컨텍스트에서 실행됩니다.

`frame_limit: Some(3.try_into()?)`는 세 프레임을 표시한 뒤 창을 닫습니다.

## 기존 wgpu 엔진에 넣기

파이프라인은 한 번 만듭니다.

```rust,ignore
let renderer = polyverse::render::Renderer::prepare(polyverse::render::Prepare {
    engine,
    shader,
    format,
}).await?;
```

각 프레임은 앱이 가진 command encoder와 texture view에 기록합니다. 프레임은
GPU 안에서 끝나고, 셰이더는 준비 단계에서 한 번 컴파일됩니다.

```rust,ignore
renderer.draw(polyverse::render::Draw {
    encoder: &mut encoder,
    target: &texture_view,
    clear: polyverse::render::wgpu::Color::BLACK,
});
```

`renderer.engine()`의 device와 queue로 계산 작업과 렌더링을 같은 submission에
모읍니다. 브라우저와 서버는 동일한 compute artifact와 invocation 데이터를
사용하며, 네트워크 전송과 클러스터 작업 배치는 호출 앱이 담당합니다.

## 빌드

```sh
cargo check -p polyverse --features window
cargo check -p polyverse --features window --target wasm32-unknown-unknown
```
