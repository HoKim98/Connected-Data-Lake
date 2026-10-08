//! Opens the Polyverse window that draws the pulse shader.

/// Runs the pulse shader in the Polyverse window until it closes.
fn main() -> std::io::Result<()> {
    wasm_direct_example_base::gui::run("pulse")
}
