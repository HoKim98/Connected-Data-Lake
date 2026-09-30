//! Text compaction for raw AArch64 images.
//!
//! The raw lowering materializes every immediate as `movz` plus three
//! `movk`. After a `movz`, a `movk xd, #0, lsl #s` in the same straight-line
//! sequence rewrites a half that already holds zero, so the pass drops it.
//! In DOOM-sized closures these words are about a quarter of the text.
//!
//! The lowered code region holds instructions only (the dispatcher's
//! guest-PC table follows it), and its PC-relative instructions are `b`,
//! `bl`, `b.cond` and `adr`. The pass re-encodes each of them against the
//! new layout, rebuilds the dispatch table with moved text offsets, and
//! rewrites the two immediates that hold text offsets: the dispatcher
//! offset in the entry prologue and the table offset at the dispatcher.
//! Any other PC-relative form leaves the image unchanged.
//!
//! A second rule folds the status check after every call
//! (`movz x9, #0; cmp w0, w9; b.eq continue`) into `cbz w0, continue`;
//! x9 is the emitter's scratch register, written before every read.

use polytime_machine_host::raw::Aarch64Image;

const MOVZ_MASK: u32 = 0xff80_0000;
const MOVZ_X: u32 = 0xd280_0000;
const MOVK_X: u32 = 0xf280_0000;

fn rd(word: u32) -> u32 {
    word & 0x1f
}

fn is_movz(word: u32) -> bool {
    word & MOVZ_MASK == MOVZ_X
}

fn is_movk(word: u32) -> bool {
    word & MOVZ_MASK == MOVK_X
}

fn is_zero_high_movk(word: u32) -> bool {
    is_movk(word) && (word >> 21) & 3 != 0 && (word >> 5) & 0xffff == 0
}

#[derive(Clone, Copy)]
enum Relative {
    /// `b` / `bl`: imm26.
    Branch26,
    /// `b.cond`, `cbz`, `cbnz`: imm19 at bit 5.
    Conditional19,
    /// `adr`: immlo/immhi, byte displacement.
    Address21,
}

fn relative(word: u32) -> Option<Relative> {
    if word & 0x7c00_0000 == 0x1400_0000 {
        return Some(Relative::Branch26);
    }
    if word & 0xff00_0010 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
        return Some(Relative::Conditional19);
    }
    if word & 0x9f00_0000 == 0x1000_0000 {
        return Some(Relative::Address21);
    }
    None
}

/// Forms this pass declines to move: tbz/tbnz, ldr literal, adrp.
fn unsupported_relative(word: u32) -> bool {
    word & 0x7e00_0000 == 0x3600_0000
        || word & 0x3b00_0000 == 0x1800_0000
        || word & 0x9f00_0000 == 0x9000_0000
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    i64::from(((value << shift) as i32) >> shift)
}

/// Byte displacement of one PC-relative word.
fn displacement(word: u32, kind: Relative) -> i64 {
    match kind {
        Relative::Branch26 => sign_extend(word & 0x03ff_ffff, 26) * 4,
        Relative::Conditional19 => sign_extend((word >> 5) & 0x7_ffff, 19) * 4,
        Relative::Address21 => {
            let low = (word >> 29) & 3;
            let high = (word >> 5) & 0x7_ffff;
            sign_extend((high << 2) | low, 21)
        }
    }
}

fn with_displacement(word: u32, kind: Relative, bytes: i64) -> Option<u32> {
    match kind {
        Relative::Branch26 => {
            let units = bytes / 4;
            (-(1 << 25)..(1 << 25)).contains(&units).then(|| (word & 0xfc00_0000) | (units as u32 & 0x03ff_ffff))
        }
        Relative::Conditional19 => {
            let units = bytes / 4;
            (-(1 << 18)..(1 << 18))
                .contains(&units)
                .then(|| (word & 0xff00_001f) | ((units as u32 & 0x7_ffff) << 5))
        }
        Relative::Address21 => (-(1 << 20)..(1 << 20)).contains(&bytes).then(|| {
            let value = bytes as u32 & 0x1f_ffff;
            (word & 0x9f00_001f) | ((value & 3) << 29) | (((value >> 2) & 0x7_ffff) << 5)
        }),
    }
}

/// Reads a `movz` + three `movk` sequence into one register at `at` (word index).
fn read_immediate(words: &[u32], at: usize) -> Option<(u32, u64)> {
    let head = *words.get(at)?;
    if !is_movz(head) || (head >> 21) & 3 != 0 {
        return None;
    }
    let register = rd(head);
    let mut value = u64::from((head >> 5) & 0xffff);
    for half in 1..4 {
        let word = *words.get(at + half)?;
        if !is_movk(word) || rd(word) != register || (word >> 21) & 3 != half as u32 {
            return None;
        }
        value |= u64::from((word >> 5) & 0xffff) << (16 * half);
    }
    Some((register, value))
}

fn write_immediate(words: &mut [u32], at: usize, value: u64) {
    for half in 0..4 {
        let word = &mut words[at + half];
        *word = (*word & !(0xffff << 5)) | ((((value >> (16 * half)) & 0xffff) as u32) << 5);
    }
}

/// Words of the entry prologue before the dispatcher-offset immediate.
const PROLOGUE_IMMEDIATE_WORD: usize = 6;

/// Drops redundant zero `movk` words and relinks the image. Returns the
/// number of bytes removed; an image with an unexpected layout stays as is.
pub fn compact(image: &mut Aarch64Image) -> usize {
    let table = image.indirect_index_offset;
    if table % 4 != 0 || table > image.text.len() || image.entry_offset != 0 {
        return 0;
    }
    let mut words: Vec<u32> = image.text[..table]
        .chunks_exact(4)
        .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect();
    let count = words.len();
    // Entry prologue: `adr x22, 0` at word 5, then the dispatcher offset in x9.
    let Some((9, dispatcher)) = read_immediate(&words, PROLOGUE_IMMEDIATE_WORD) else {
        return 0;
    };
    let dispatcher_word = (dispatcher / 4) as usize;
    if dispatcher % 4 != 0 || dispatcher_word >= count {
        return 0;
    }
    let Some((9, index)) = read_immediate(&words, dispatcher_word) else {
        return 0;
    };
    if index as usize != table {
        return 0;
    }
    // Every word some transfer, table row or record entry lands on.
    let mut landed = vec![false; count + 1];
    landed[0] = true;
    landed[dispatcher_word] = true;
    for &(_, offset) in &image.records {
        if let Some(slot) = landed.get_mut(offset / 4) {
            *slot = true;
        }
    }
    for &(_, offset) in &image.indirect_entries {
        if let Some(slot) = landed.get_mut(offset / 4) {
            *slot = true;
        }
    }
    for (at, &word) in words.iter().enumerate() {
        if unsupported_relative(word) {
            return 0;
        }
        if let Some(kind) = relative(word) {
            let target = at as i64 * 4 + displacement(word, kind);
            if target < 0 || target % 4 != 0 || target as usize / 4 > count {
                return 0;
            }
            landed[target as usize / 4] = true;
        }
    }
    // Words the pass keeps; the two offset immediates stay whole.
    let mut keep = vec![true; count];
    let mut chained = vec![false; count];
    for at in 0..count {
        let word = words[at];
        let fixed = (PROLOGUE_IMMEDIATE_WORD..PROLOGUE_IMMEDIATE_WORD + 4).contains(&at)
            || (dispatcher_word..dispatcher_word + 4).contains(&at);
        if is_movz(word) {
            chained[at] = true;
            continue;
        }
        if at == 0 || landed[at] || !is_movk(word) || !chained[at - 1] || rd(words[at - 1]) != rd(word) {
            continue;
        }
        chained[at] = true;
        if is_zero_high_movk(word) && !fixed {
            keep[at] = false;
        }
    }
    // Status checks after calls: `movz x9, #0` (+ dropped movk), `cmp w0, w9`,
    // `b.eq continue`, `ret` become `cbz w0, continue`, `ret`.
    for at in 0..count.saturating_sub(6) {
        let status = words[at] == 0xd280_0009
            && keep[at]
            && !keep[at + 1]
            && !keep[at + 2]
            && !keep[at + 3]
            && words[at + 4] == 0x6b09_001f
            && !landed[at + 4]
            && !landed[at + 5]
            && words[at + 5] & 0xff00_001f == 0x5400_0000
            && words[at + 6] == 0xd65f_03c0;
        if status {
            keep[at] = false;
            keep[at + 4] = false;
            words[at + 5] = (words[at + 5] & 0x00ff_ffe0) | 0x3400_0000;
        }
    }
    // New word index of every old word (and of the code end).
    let mut moved = vec![0_usize; count + 1];
    let mut next = 0;
    for at in 0..count {
        moved[at] = next;
        if keep[at] {
            next += 1;
        }
    }
    moved[count] = next;
    let mut out = Vec::with_capacity(next);
    for at in 0..count {
        if !keep[at] {
            continue;
        }
        let word = words[at];
        let word = match relative(word) {
            Some(kind) => {
                let target = (at as i64 * 4 + displacement(word, kind)) as usize / 4;
                let bytes = (moved[target] as i64 - moved[at] as i64) * 4;
                match with_displacement(word, kind, bytes) {
                    Some(word) => word,
                    None => return 0,
                }
            }
            None => word,
        };
        out.push(word);
    }
    let new_dispatcher = moved[dispatcher_word];
    let new_table = (out.len() * 4).next_multiple_of(16);
    write_immediate(&mut out, moved[PROLOGUE_IMMEDIATE_WORD], (new_dispatcher * 4) as u64);
    write_immediate(&mut out, new_dispatcher, new_table as u64);
    let mut text: Vec<u8> = out.iter().flat_map(|word| word.to_le_bytes()).collect();
    text.resize(new_table, 0);
    let relocate = |offset: usize| moved[(offset / 4).min(count)] * 4;
    let mut entries: Vec<(u64, usize)> =
        image.indirect_entries.iter().map(|&(pc, offset)| (pc, relocate(offset))).collect();
    entries.sort_unstable_by_key(|(pc, _)| *pc);
    for &(pc, offset) in &entries {
        text.extend_from_slice(&pc.to_le_bytes());
        text.extend_from_slice(&(offset as u64).to_le_bytes());
    }
    let removed = image.text.len().saturating_sub(text.len());
    image.text = text;
    image.indirect_index_offset = new_table;
    image.indirect_entries = entries;
    for record in &mut image.records {
        record.1 = relocate(record.1);
    }
    removed
}
