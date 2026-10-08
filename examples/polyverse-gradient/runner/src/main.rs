//! Opens the Polyverse window that draws the gradient shader.

/// Runs the gradient shader in the Polyverse window until it closes.
fn main() -> std::io::Result<()> {
    wasm_direct_example_base::gui::run("gradient")
}
