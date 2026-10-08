# wasm-direct-x11

An X11 client for wasm-direct guests.

The crate is `#![no_std]` with `alloc`, and it builds for polyasm32 and every
target that `wasm-direct-core` builds for. The X server connection runs over
the wasm-direct socket host calls (`connect_tcp`, `send`, `recv`). The guest
hands in the display name and the Xauthority path from its own input, and the
Xauthority file and `/etc/hosts` arrive through the fs host calls. One guest inside one `wasm-direct run` process opens a window
on the X server, draws frames into it, and reads the keyboard and the pointer.

## Modules

| Module    | Role                                                                                                                                                                                                                   |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `display` | `Display::discover`: the display name and the Xauthority path the guest hands in (`-display` / `-xauth` style values), host resolution (dotted quad, `localhost`, `/etc/hosts`), MIT-MAGIC-COOKIE-1 choice, `read_all` |
| `wire`    | Connection setup (byte order `'l'`, protocol 11.0), request encoding, a receive buffer that splits the stream into replies, errors and events, resource id allocation                                                  |
| `session` | `WindowSpec`, `Session` (window, frames, input events, close), `Event`, `Stats`                                                                                                                                        |
| `keysym`  | X11 keysym constants (`keysymdef.h` values) and the server keymap (keycode to keysym)                                                                                                                                  |

## Usage

```rust
use wasm_direct_core::result::Result;
use wasm_direct_x11::{Display, Event, Session, WindowSpec};

async fn run(display: Option<&str>, xauth: Option<&str>) -> Result<()> {
    // `-display` / `-xauth` style values from the guest's own input.
    let Some(display) = Display::discover(display, xauth).await? else {
        return Ok(()); // an empty display name turns the screen path off
    };

    let mut spec = WindowSpec::new("my guest", 320, 200);
    spec.instance = "myguest";
    spec.class = "MyGuest";
    spec.scale = 2; // window size = picture size x 2
    spec.aspect = Some((4, 3)); // a 320x200 frame as a 4:3 picture
    spec.relative_pointer = false; // true: relative pointer, warped to the centre
    let mut session = Session::open(&display, &spec).await?;

    loop {
        session.present_indexed(&pixels, &palette, 320, 200)?;
        for event in session.step().await? {
            match event {
                Event::Key { keysym, shifted, pressed } => {}
                Event::Button { index, pressed } => {} // 1 left, 2 middle, 3 right, 4 and 5 wheel
                Event::Motion { dx, dy } => {} // window pixels
                Event::Focus(focused) => {}
                Event::Resize { width, height } => {}
                Event::Close => {}
            }
        }
        if session.is_closed() {
            break;
        }
    }
    let stats = session.close().await;
    Ok(())
}
```

| Item                                                           | Description                                                                                                                                                                |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Display::discover(display, xauth) -> Result<Option<Display>>` | The display name, its TCP address (`6000 + N`), the Xauthority path and the cookie. Answers `Ok(None)` when `display` is empty                                             |
| `Display::describe()`                                          | One console line: `DISPLAY :N -> 127.0.0.1:600N, MIT-MAGIC-COOKIE-1 (16 bytes) from PATH`                                                                                  |
| `WindowSpec`                                                   | `title` (`WM_NAME`, `_NET_WM_NAME`), `instance` and `class` (`WM_CLASS`), `width` and `height` (frame size and minimum window size), `aspect`, `scale`, `relative_pointer` |
| `Session::open(&Display, &WindowSpec) -> Result<Session>`      | Connect, authorize, create the window, register `WM_DELETE_WINDOW`, map the window                                                                                         |
| `present_indexed(pixels, palette, width, height)`              | An 8-bit palette index frame. The palette holds 4 bytes (R, G, B, spare) or 3 bytes (R, G, B) per entry                                                                    |
| `present_rgba(pixels, width, height)`                          | An RGBA frame of 4 bytes per pixel; the alpha byte stays unread                                                                                                            |
| `step() -> Result<Vec<Event>>`                                 | Sends the queued requests and one sync request, reads the replies, and answers the events in arrival order                                                                 |
| `take_notes()`                                                 | Setup summary lines (server, visual, RENDER, window, keymap) and X11 error packet lines                                                                                    |
| `stats()`, `close() -> Stats`                                  | Frames presented, uploads, rows sent, bytes sent and received, key events, X11 errors                                                                                      |
| `read_all(path)`                                               | A whole-file read over the fs host calls with an explicit close                                                                                                            |

## Errors

Every fallible call answers `wasm_direct_core::result::Result`, and every
failure is a `wasm_direct_core::error::Error` built with `error!` / `bail!`.
The value keeps the `ErrorKind`, and the words of the failure go to the log
of `wasm-direct-core`: `tracing` when that feature is on, `stderr` on a `std`
build.

| Kind                | Failure                                                                                                                                        |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `InvalidInput`      | A `DISPLAY` outside `HOST:N` / `:N`, a screen number past the server's screens, a short frame, an X11 error reply                              |
| `NotFound`          | A display host outside loopback, dotted quads and `/etc/hosts`                                                                                 |
| `ConnectionRefused` | A failed connect (with the `ssh -Y -C` and `-listen tcp` hint), and every setup failure of `Session::open` (with the `Display::describe` line) |
| `PermissionDenied`  | `Conn::setup` on a server that asks for further authentication                                                                                 |
| `ConnectionAborted` | The X server closed the connection                                                                                                             |
| `UnexpectedEof`     | A short X11 packet                                                                                                                             |
| `WriteZero`         | A send that delivered part of the output buffer                                                                                                |
| `Unsupported`       | A server whose visuals and pixmap formats lie outside TrueColor at 16, 24 or 32 bits                                                           |

## Frame transport

- A frame enters a pixmap of the frame size through PutImage (ZPixmap). Only
  the changed row range travels; a frame with a new palette and the first
  frame of a fresh pixmap send every row. Requests split under the server's
  maximum request length.
- A server with RENDER 0.6 or later: the pixmap picture carries the nearest
  filter and a scaling transform, and a Composite draws it onto the window
  picture. The link carries the changed rows of the frame at its own size.
- Other servers: the CPU scales stripes and PutImage sends them straight
  into the window.
- A resized window keeps the picture aspect (`aspect`, the frame ratio by
  default), centres the picture and fills the rest with black.
- Visual: the root visual when it is TrueColor or DirectColor, otherwise a
  TrueColor visual of depth 24, 32 or 16 with its own colormap. Pixels follow
  the 16/24/32-bit formats and the server image byte order (LSBFirst,
  MSBFirst), and a depth 32 visual receives full alpha bits.
- A `present_*` call with a new frame size or format (indexed, RGBA) creates
  the pixmap and the picture at the new size.
- An Expose draws the stored frame onto the window.
- `step()` sends one GetInputFocus request and keeps at most two sync
  requests in flight, and this round trip paces the frames to the link.

## Input

- Keys: the server keymap (GetKeyboardMapping) turns a keycode into a keysym.
  `Event::Key` carries the plain level in `keysym` and the Shift level in
  `shifted`. Every keyboard layout and keycode set (evdev, xfree86, XQuartz,
  VcXsrv) arrives as keysyms.
- The session turns on XKB detectable autorepeat. On a server that declines
  it, the session drops release/press pairs with equal timestamps. Repeated
  presses of a held key stay inside the session, and a release carries the
  keysyms of its press.
- A layout change (MappingNotify, XkbMapNotify) reloads the server keymap.
- FocusOut answers `Event::Focus(false)` followed by a release for every held
  key and button.
- Pointer: `Event::Button` carries the X button number, and `Event::Motion`
  sums consecutive motion into one pixel step. With `relative_pointer = true`
  every motion reports, and a pointer outside the middle half of the window
  warps back to the centre; the warp's own motion moves the reference point
  alone. With `relative_pointer = false` motion reports while a button is
  held.
- A window close (`WM_DELETE_WINDOW`, DestroyNotify) answers one
  `Event::Close` and turns `is_closed()` true.

## Descriptors

On io-uring eDMA, the drop of an owning wrapper waits forever. The crate holds
the socket and every file as a raw descriptor and closes each one explicitly
through the host call on every path.

- `Session::open` closes the socket on every failure after the connect and
  then answers the error.
- `Session::close().await` sends the output buffer and closes the socket. The
  X server then frees the window and every other resource. A guest calls it
  on every exit path.
- `read_all` opens the file, reads it to the end with `pread`, and closes it.
  `/proc` files report size 0, so the read runs to the end of the file.

## X11 forwarding over ssh

- `ssh -Y -C host` hands the shell `DISPLAY=localhost:10.0`, and sshd
  forwards TCP 127.0.0.1:6010 to the X server of the PC. The launcher writes
  `-display $DISPLAY -xauth ${XAUTHORITY:-$HOME/.Xauthority}` into the
  guest's input. Xauthority gains a
  `<host>/unix:10` Local entry, and the crate picks that cookie.
- Cookie order: for a loopback server, Local (this host name), then Internet
  127.0.0.1, then the other entries with the same number (Wild included). For
  a remote server, the Internet entry of its address, then the other remote
  entries; this host's Local and loopback entries stay out.
- `-C` compression shrinks the PutImage row traffic.
- Unix socket names such as `:0` and `unix:0` connect over loopback TCP, so
  the X server runs with `-listen tcp`. The connect error names both paths:
  an `ssh -Y -C` login and `-listen tcp`.
- X servers on the PC: MobaXterm (X11 forwarding on) or VcXsrv (XLaunch
  "Multiple windows") on Windows, XQuartz on macOS, the desktop X server on
  Linux.
- A host name in the display name resolves through `/etc/hosts`. Other names
  travel as a dotted quad, `A.B.C.D:N`.

## Manifest

```toml
[dependencies]
wasm-direct-x11 = { workspace = true }
```

The crate is a member of the repository root cargo workspace, and the root
`[workspace.dependencies]` entry `wasm-direct-x11 = { path = "contrib/wasm-direct-x11" }`
hands it to every dependent. `Cargo.toml` follows the pattern of
`crates/wasm-direct-core`: every `[package]` field is `{ workspace = true }`,
`[lints] workspace = true`, and every dependency is
`{ workspace = true, features = [...] }`.

Allocation comes from the `alloc` feature of `wasm-direct-core`, which owns
the global allocator. The crate asks `wasm-direct-core` for `alloc`,
`builtins-fs` and `builtins-socket`, and every build of it, guest or host,
stays `no_std` and takes `panic_impl` and the allocator from
`wasm-direct-core`. The opt-in feature `std = ["wasm-direct-core/std"]` hands
both to a consumer that links `std` as a library, through the
`foreign-lang-items` feature of `wasm-direct-core`.

## Build

```sh
# From the repository root: the host build
cargo check -p wasm-direct-x11

# From the repository root: the polyasm32 guest build
CARGO_PROFILE_RELEASE_PANIC=abort \
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p wasm-direct-x11 \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
```
