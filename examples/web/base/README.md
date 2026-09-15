# Shared web support

Rust HTTP/WebSocket transport shared by the web example runners. This is a
library (`example-web`), not an executable example. The sibling examples own
their guest code, runner entrypoints and browser assets.

```sh
cargo test -p example-web
```
