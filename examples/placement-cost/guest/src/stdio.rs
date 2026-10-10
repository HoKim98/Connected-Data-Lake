//! Standard input and standard output through the wasm-direct-core pipes,
//! for the works of this guest and of the guests built on it.

use alloc::vec::Vec;

use wasm_direct_core::{
    builtins, error::bail, primitive::U64Primitive, result::Result,
};

use crate::consts::stdio::{INPUT_CHUNK, NEWLINE};

/// Reads standard input to its end.
pub async fn read_input() -> Result<Vec<u8>> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, INPUT_CHUNK, false).await? > 0 {}
    Ok(input)
}

/// Writes `line` and a newline to standard output.
pub async fn write_line(line: &[u8]) -> Result<()> {
    let mut bytes = Vec::with_capacity(line.len() + 1);
    bytes.extend_from_slice(line);
    bytes.push(NEWLINE);
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let written =
            builtins::pipe::write(rest, 1, rest.len().to_u64(), false).await?;
        let Some(next) = usize::try_from(written)
            .ok()
            .filter(|&written| written > 0)
            .and_then(|written| rest.get(written..))
        else {
            bail!(WriteZero, "standard output takes every byte of a line")
        };
        rest = next;
    }
    Ok(())
}
