//! Byte-pair merging of a single pre-tokenized byte sequence.
//!
//! Whitespace, Unicode segmentation and added-token rules belong to the model's
//! pre-tokenizer. Calling this on a whole sentence need not reproduce its IDs.

use core::ops::Range;
use wasm_direct_core::math::consts::{ONE, ZERO};

/// Merge a pre-tokenized piece in caller-owned workspace. Arrays have const
/// capacity; slices have runtime capacity. The returned prefix contains only
/// `Some` byte ranges, in input order, and the remaining slots are `None`.
/// Capacity must cover the unmerged byte count. Insufficient capacity leaves
/// workspace unchanged and does not invoke the rank callback.
///
/// `rank(left, right)` returns the merge priority (smaller first), or `None`
/// when the pair cannot merge. It must return stable answers. Equal priorities
/// select the leftmost pair; all non-overlapping occurrences of that same pair
/// merge together before rescanning. The algorithm allocates nothing.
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
            {
                if best.is_none_or(|(_, previous)| priority < previous) {
                    best = Some((index, priority));
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priorities_repeated_pairs_and_overlap() {
        let mut workspace = [const { None }; 8];
        let spans = merge(b"ababab", &mut workspace, |left, right| {
            match (left, right) {
                (b"a", b"b") => Some(2),
                (b"ab", b"ab") => Some(0),
                _ => None,
            }
        })
        .unwrap();
        assert_eq!(spans, &[Some(0..4), Some(4..6)]);
        assert!(workspace[2..].iter().all(Option::is_none));
        let spans = merge(b"aaaaa", &mut workspace, |left, right| {
            (left == b"a" && right == b"a").then_some(0)
        })
        .unwrap();
        assert_eq!(spans, &[Some(0..2), Some(2..4), Some(4..5)]);
        let spans = merge(b"abc", &mut workspace, |_, _| Some(0)).unwrap();
        assert_eq!(spans, &[Some(0..3)]);
    }

    #[test]
    fn byte_boundaries_empty_and_capacity() {
        let mut workspace = [const { None }; 8];
        let input = "한".as_bytes();
        let spans = merge(input, &mut workspace[..], |_, _| None).unwrap();
        assert_eq!(spans, &[Some(0..1), Some(1..2), Some(2..3)]);
        let before = workspace.clone();
        assert!(merge(b"too large", &mut workspace, |_, _| panic!()).is_none());
        assert_eq!(workspace, before);
        assert!(
            merge(b"", &mut workspace, |_, _| panic!())
                .unwrap()
                .is_empty()
        );
        assert!(workspace.iter().all(Option::is_none));
    }
}
