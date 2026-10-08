//! Standard input and standard output through the wasm-direct-core pipes,
//! shared by the works of this guest and of the guests built on it.

use alloc::vec::Vec;

use ::wasm_direct_core::{
    builtins, error::bail, primitive::U64Primitive, result::Result,
};

use crate::consts::stdio::INPUT_CHUNK;

/// Reads standard input to its end.
pub async fn read_input() -> Result<Vec<u8>> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, INPUT_CHUNK, false).await? > 0 {}
    Ok(input)
}

/// Writes every byte to standard output.
pub async fn write_output(bytes: &[u8]) -> Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let count = rest.len().to_u64();
        let written = builtins::pipe::write(rest, 1, count, false).await?;
        let Some(next) = usize::try_from(written)
            .ok()
            .filter(|&written| written > 0)
            .and_then(|written| rest.get(written..))
        else {
            bail!(WriteZero, "standard output took zero bytes")
        };
        rest = next;
    }
    Ok(())
}
