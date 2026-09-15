# Shared web support

```sh
just example-web base
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.


Rust HTTP/WebSocket transport shared by the web example runners. This is a
library (`example-web`), not an executable example. The sibling examples own
their guest code, runner entrypoints and browser assets.

```sh
cargo test -p example-web
```
