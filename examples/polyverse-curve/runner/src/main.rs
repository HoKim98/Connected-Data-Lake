//! Opens the Polyverse window that draws the curve shader.

/// Runs the curve shader in the Polyverse window until it closes.
fn main() -> std::io::Result<()> {
    wasm_direct_example_base::gui::run("curve")
}
