//! Canonical graph and compiler-authored debug binding validation.

extern crate alloc;

use crate::{
    error::{Error, ErrorKind, Result},
    graph::Module,
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

define_canonical_module! {
    visibility = pub(super);
    debug = remove;
}

pub(super) fn validate_typed_debug(
    module: &Module,
    require_profile: bool,
) -> Result<()> {
    if require_profile && module.debug.is_none() {
        return Err(Error::new(ErrorKind::InvalidEntry));
    }
    for (function_index, function) in module.functions.iter().enumerate() {
        let error = || {
            Error::new(ErrorKind::InvalidEntry)
                .at_function_index(function_index)
        };
        if require_profile && function.debug_scopes.is_empty() {
            return Err(error());
        }
        for (scope_index, scope) in function.debug_scopes.iter().enumerate() {
            match (scope_index, scope.parent) {
                (0, None) => {}
                (0, Some(_)) | (_, None) => return Err(error()),
                (_, Some(parent)) if parent.to_usize() >= scope_index => {
                    return Err(error());
                }
                _ => {}
            }
        }
        let code_len =
            function.blocks.iter().try_fold(0_u32, |total, block| {
                let instructions = u32::try_from(block.instructions.len())
                    .map_err(|_| error())?;
                total
                    .checked_add(instructions)
                    .and_then(|value| value.checked_add(1))
                    .ok_or_else(error)
            })?;
        for variable in &function.debug_variables {
            if variable.name.is_empty()
                || variable.scope.to_usize() >= function.debug_scopes.len()
                || variable.register.is_some_and(|register| {
                    register.to_usize() >= function.registers.len()
                })
                || variable.ranges.is_empty()
            {
                return Err(error());
            }
            let mut previous_end = None;
            for range in &variable.ranges {
                if range.start >= range.end
                    || range.end > code_len
                    || previous_end.is_some_and(|end| range.start < end)
                {
                    return Err(error());
                }
                previous_end = Some(range.end);
            }
        }
    }
    Ok(())
}
