//! Byte-pair merging of a single pre-tokenized byte sequence.
//!
//! Whitespace, Unicode segmentation and added-token rules belong to the model's
//! pre-tokenizer. The model's IDs come from one pre-tokenized piece per call.

use core::ops::Range;

use wasm_direct_core::math::consts::{ONE, ZERO};

/// Merge a pre-tokenized piece in caller-owned workspace. Arrays have const
/// capacity; slices have runtime capacity. The returned prefix contains only
/// `Some` byte ranges, in input order, and the remaining slots are `None`.
/// Capacity covers the unmerged byte count. A short workspace stays intact
/// and the rank callback stays idle.
///
/// `rank(left, right)` returns the merge priority (smaller first), or `None`
/// when the pair stays apart. It answers stably. Equal priorities select the
/// leftmost pair; every disjoint occurrence of that same pair merges together
/// before rescanning. The algorithm stays allocation-free.
pub fn merge<'a>(
    input: &[u8],
    workspace: &'a mut [Option<Range<usize>>],
    mut rank: impl FnMut(&[u8], &[u8]) -> Option<usize>,
) -> Option<&'a [Option<Range<usize>>]> {
    if workspace.len() < input.len() {
        return None;
    }
    workspace.fill(None);
    for (index, slot) in workspace.iter_mut().take(input.len()).enumerate() {
        *slot = Some(index..index + ONE);
    }
    let mut count = input.len();
    while count > ONE {
        let mut best: Option<(usize, usize)> = None;
        for index in ZERO..count - ONE {
            let left = workspace[index].as_ref()?;
            let right = workspace[index + ONE].as_ref()?;
            if let Some(priority) =
                rank(&input[left.clone()], &input[right.clone()])
                && best.is_none_or(|(_, previous)| priority < previous)
            {
                best = Some((index, priority));
            }
        }
        let Some((index, _)) = best else { break };
        let left = &input[workspace[index].clone()?];
        let right = &input[workspace[index + ONE].clone()?];
        let mut read = ZERO;
        let mut write = ZERO;
        while read < count {
            let mut span = workspace[read].clone()?;
            read += ONE;
            if read < count && &input[span.clone()] == left {
                let next = workspace[read].as_ref()?;
                if &input[next.clone()] == right {
                    span.end = next.end;
                    read += ONE;
                }
            }
            workspace[write] = Some(span);
            write += ONE;
        }
        workspace[write..count].fill(None);
        count = write;
    }
    Some(&workspace[..count])
}
