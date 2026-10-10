# Shared web support

```sh
just example-web base
```

인자를 생략하면 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

`wasm-direct-example-web` is the Rust HTTP/WebSocket transport the web example
runners share. The sibling examples own their guest code, runner entrypoints
and browser assets; `runner/` serves a ready page on a loopback address.
