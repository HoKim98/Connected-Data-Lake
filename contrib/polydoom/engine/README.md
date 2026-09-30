# polydoom-engine

`polydoom-engine` is the DOOM game engine that polydoom runs on the `polyasm32-unknown-unknown`
target. It is a vendored copy of the `rust_doomgeneric` engine crate from Doom2Rust.

## Attribution

- Upstream: <https://github.com/voelklmichael/Doom2Rust> (`rust-doomgeneric/engine`),
  snapshot of commit `d415340af8`, by Michael Voelkl.
- Doom2Rust ports doomgeneric (<https://github.com/ozkl/doomgeneric>), which derives from the
  id Software DOOM source release (linuxdoom 1.10) and Chocolate Doom.
- DOOM source code: Copyright (C) 1993-1996 id Software, Inc. Chocolate Doom: Copyright (C)
  2005-2014 Simon Howard and contributors.
- License: GNU General Public License, version 2 (`GPL-2.0-only`). The full license text is in
  [`LICENSE`](LICENSE). This crate and every program built from it carry the same license.

## Local changes

- Package name `polydoom-engine`, library name `polydoom_engine`, member of the standalone
  `contrib/polydoom` cargo workspace.
- The WAD directory checksum used for network game handshakes is removed, together with its checksum
  crate dependency; polydoom runs single player.
- The in-crate check modules and the golden frame comparison module are removed.
- Lump and texture lookup tables use bucket/key naming.
- `RPlaneState::default` builds its visplane array with `core::array::from_fn`, which the
  polyasm32 cranelift backend compiles cleanly.
- `doomgeneric_tick` runs two public halves, `doomgeneric_tic` (`TryRunTics` and the sound
  update) and `doomgeneric_render` (`D_Display`), so a backend places each half on its own.
- The column and span drawers (`colfunc`, `basecolfunc`, `fuzzcolfunc`, `transcolfunc`,
  `spanfunc`) are `ColumnDrawer` / `SpanDrawer` enums dispatched by `match`, so every drawer is
  a direct call.
- `render_player_view` and `D_Display` drop vanilla's `NetUpdate` polls: the platform clock
  holds still while a frame draws, so those polls build zero tics, and `try_run_tics` builds
  every tic.

Gameplay, rendering, sound and music code match upstream.
