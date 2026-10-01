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

- Package name `polydoom-engine`, library name `polydoom_engine`, member of the repository root
  cargo workspace. `Cargo.toml` follows the `crates/wasm-direct-core` pattern and names
  `license = "GPL-2.0-only"` itself; every other package field comes from the workspace.
- `src/lib.rs` follows the `crates/wasm-direct-core` crate-root layout: a crate doc, private
  modules grouped under subsystem comments, and one `pub use self::{...}` re-export block.
- The WAD directory checksum used for network game handshakes is removed, together with its checksum
  crate dependency; polydoom runs single player.
- The in-crate check modules and the golden frame comparison module are removed.
- Lump and texture lookup tables use bucket/key naming.
- `doomgeneric_tick` runs two public halves, `doomgeneric_tic` (`TryRunTics` and the sound
  update) and `doomgeneric_render` (`D_Display`), so a backend places each half on its own.
- The column and span drawers (`colfunc`, `basecolfunc`, `fuzzcolfunc`, `transcolfunc`,
  `spanfunc`) are `ColumnDrawer` / `SpanDrawer` enums dispatched by `match`, so every drawer is
  a direct call.
- `render_player_view` and `D_Display` drop vanilla's `NetUpdate` polls: the platform clock
  holds still while a frame draws, so those polls build zero tics, and `try_run_tics` builds
  every tic.
- Mouse input: `DoomPlatform::get_mouse` hands the frontend's buttons and motion to `i_input`,
  which posts them as `EvType::Mouse` events.
- Renamed identifiers: `confirm_nightmare`, `controlsmode`, `min_lower_texture_height` and
  `accel_stage` carry new names for the upstream nightmare prompt, controls mode, lower texture
  height and intermission speed-up fields. The unused key `derive` entries and one unused
  `p_mobj` field are removed.
- Quit: `i_quit` runs the exit handlers once and sets `ISystemState::quit_requested`, and the
  frontend ends the run on that flag. Vanilla exits the process at these points: the ENDOOM
  handler returns at once, and `G_CheckDemoStatus` prints its timedemo or recorded-demo line and
  calls `i_quit`. A timedemo end also sets `GGameState::timedemo_finished`, so the frontend
  tells a finished timedemo from a quit.
- Screen melt: `D_Display` starts the melt, and each later frame draws one melt step and skips
  the tic half until the melt ends, as Chocolate Doom's `D_RunFrame` runs it
  (`DMainState::wipe_active`).

The rest of the gameplay, rendering, sound and music code matches upstream.
