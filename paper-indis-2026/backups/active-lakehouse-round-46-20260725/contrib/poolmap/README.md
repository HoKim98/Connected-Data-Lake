# PoolMap

Pre-allocated page-friendly storage for a uniform data type.

[![Crates.io][crates-badge]][crates-url]
[![Build Status][ci-badge]][ci-url]

[crates-badge]: https://img.shields.io/crates/v/poolmap
[crates-url]: https://crates.io/crates/poolmap

[Documentation](https://docs.rs/poolmap)

## Compare with the others

| Feature              | [dashmap](https://github.com/xacrimon/dashmap) | [mapx2](https://github.com/fabianmurariu/mapx2) | [scc](https://github.com/wvwwvwwv/scalable-concurrent-containers) | [slab](https://github.com/tokio-rs/slab) | poolmap  |
| -------------------- | ---------------------------------------------- | ----------------------------------------------- | ----------------------------------------------------------------- | ---------------------------------------- | -------- |
| Bypass the kernel    | N/A                                            | N/A                                             | No                                                                | N/A                                      | **Yes**  |
| Concurrent I/O       | **Yes**                                        | **Yes _(diskdashmap)_**                         | **Yes**                                                           | No                                       | **Yes**  |
| Direct I/O buffer    | No                                             | No                                              | No                                                                | **Yes _(w/ custom Allocators)_**         | **Yes**  |
| Block device support | No                                             | **Yes**                                         | No                                                                | No                                       | **Yes**  |
| Mmap backend support | No                                             | No                                              | No                                                                | No                                       | **Yes**  |
| Compact              | _TBD_                                          | _TBD_                                           | **Yes**                                                           | **Yes**                                  | _TBD_    |
| Reserve              | **Yes**                                        | No                                              | **Yes**                                                           | **Yes**                                  | _TBD_    |
| Disk Efficiency      | _TBD_                                          | _TBD_                                           | _TBD_                                                             | _TBD_                                    | _TBD_    |
| Hierarchical Map     | Self                                           | Self                                            | Self                                                              | Self                                     | Built-in |

## Usage

To use `poolmap`, first add this to your `Cargo.toml`:

```toml
[dependencies]
poolmap = "0.1"
```

Next, add this to your crate:

```rust
use poolmap::PoolMap;

let mut map = PoolMap::new();

```

See [documentation](https://docs.rs/poolmap) for more details.

## License

This project is licensed under the [MIT license](/LICENSE-MIT).

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in `poolmap` by you, shall be licensed as MIT,
without any additional terms or conditions.
