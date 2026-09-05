//! Counting one `.poly` in the words the format itself names, so that two of
//! them can be told apart by a row name.
//!
//! # The question this answers
//!
//! Two images run at different speeds and every reading of *why* has been
//! taken off the machine code they were turned into: a disassembly of the
//! `.so` counted an x86 pattern, and a pattern is a word the machine's
//! encoder owns and this format never said. Ten such counts were plausible
//! and wrong, and each was wrong in a way only a denominator caught.
//!
//! A `.poly` is a closed set of rows, a closed set of register files and a
//! closed set of immediate fills. Those are words the registry declares, so a
//! count over them cannot be short by a row somebody added and cannot name a
//! thing the format has no word for. Two such counts subtract, and what
//! survives the subtraction is the answer in the form it has to be given:
//! **`Xmov` stands N times here and M times there**, never "a pattern moved".
//!
//! # The axes, and why each is one
//!
//! * **records** and **steps** — the two sizes. A pair of images agreeing on
//!   every other axis and disagreeing here has gained or lost a body, which
//!   no per-row reading would separate from a body that merely changed.
//! * **rows** — one count per [`Opcode`]. The axis every other one is a
//!   projection of, and the only one that answers in a name a reader can take
//!   back to the registry.
//! * **banks** — one count per [`Bank`], over the slots a step actually
//!   filled. Not the row's declaration summed, because a row may leave a slot
//!   the schema names empty on the wire, and a reading that summed the
//!   declaration would count a register nothing wrote.
//! * **fills** — one count per [`Immediate`]. What a machine does with the
//!   bytes above the field, which is the one thing two rows sharing a schema
//!   and a width can still disagree about.
//! * **magnitudes** — one count per [`Magnitude`], over the number a step
//!   really carries. Two images may spell the same rows and hand them
//!   different constants, and that is a difference in what runs.
//! * **transitions** — one count per [`Pair`] of steps standing next to each
//!   other **inside one record**. The axis that moves when nothing else does:
//!   a reordering keeps every row count and changes what follows what.
//!
//! # Why a record is opened rather than announced
//!
//! A transition is only a transition within one body, and a caller that had
//! to remember to say "a new record starts here" would eventually forget and
//! the census would carry a pair that never stood in any image. So a record
//! is a **borrow**: [`Census::record`] hands back a [`Recording`] that holds
//! the step standing before, and the pair can only be formed from two steps
//! given to the same borrow. Forgetting is not spelled.
//!
//! # Why counts travel in pairs and no difference is signed
//!
//! [`Counts`] carries what each side counted and never their subtraction. A
//! signed delta answers `0` for "both counted seventeen" and for "neither
//! spells this row", and those are different readings of an image; and a
//! reader wanting the subtraction has both numbers. The one thing this module
//! promises is that a key stands in a [`Difference`] **only** where the two
//! sides disagree, so an empty axis is an axis the two images agree on.

extern crate alloc;

use alloc::collections::BTreeMap;

use crate::{
    bank::Bank, decode::Fields, executable::Opcode, immediate::Immediate,
};

/// The narrowest signed field of the format's four the number one step
/// carries fits in.
///
/// A reading of the value and never of the row: `Xconst64` handed the number
/// three answers [`Magnitude::Eight`] here, because eight bits is what the
/// number needs and the schema's eight bytes are what the wire spends. The
/// schema is already the **rows** axis, so a second reading of it would be a
/// second spelling of a count this census already has.
///
/// Signed throughout, including for the field a row fills with zeroes: the
/// question is how many bits the number occupies, one of them is a sign, and
/// a reader comparing two images wants the same ruler held against both.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Magnitude {
    /// The number fits in eight bits.
    Eight,

    /// The number needs more than eight bits and fits in sixteen.
    Sixteen,

    /// The number needs more than sixteen bits and fits in thirty-two.
    ThirtyTwo,

    /// The number needs more than thirty-two bits.
    SixtyFour,
}

impl Magnitude {
    /// Answers the narrowest of the four one number fits in.
    ///
    /// Written as one match over three conversions rather than as a chain of
    /// comparisons against bounds, so the bounds are the standard library's
    /// own and no limit is spelled here. A limit spelled here would be a
    /// second statement of what a signed field holds.
    #[inline]
    #[must_use]
    pub fn holding(value: i64) -> Self {
        match (
            i8::try_from(value),
            i16::try_from(value),
            i32::try_from(value),
        ) {
            (Ok(_), _, _) => Self::Eight,
            (_, Ok(_), _) => Self::Sixteen,
            (_, _, Ok(_)) => Self::ThirtyTwo,
            _ => Self::SixtyFour,
        }
    }
}

/// Two rows that stood next to each other inside one record.
///
/// Named `lhs` and `rhs` and never `from` and `to`, because a transition here
/// is an adjacency in the encoded order and not a claim that control reaches
/// one from the other: a branch and the step after it are a pair here and are
/// not a pair a run necessarily walks.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pair {
    /// The row standing first.
    pub lhs: Opcode,

    /// The row standing directly after it in the same record.
    pub rhs: Opcode,
}

/// What each of two censuses counted for one key of one axis.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// What the left census counted.
    pub lhs: u64,

    /// What the right census counted.
    pub rhs: u64,
}

impl Counts {
    /// Answers whether the two sides counted the same thing.
    #[inline]
    #[must_use]
    pub const fn agree(&self) -> bool {
        self.lhs == self.rhs
    }
}

/// One whole `.poly`, counted on every axis this module names.
///
/// Filled by handing it one record at a time through [`Census::record`] and
/// one step at a time through [`Recording::step`], so the only thing a
/// producer of the census has to be able to do is walk what it already holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Census {
    banks: BTreeMap<Bank, u64>,
    fills: BTreeMap<Immediate, u64>,
    magnitudes: BTreeMap<Magnitude, u64>,
    records: u64,
    rows: BTreeMap<Opcode, u64>,
    steps: u64,
    transitions: BTreeMap<Pair, u64>,
}

impl Census {
    /// A census that has read nothing.
    ///
    /// A `const` and not a constructor, because there is nothing to hand one
    /// and a `fn new` taking no argument is a name standing where a value
    /// serves.
    pub const EMPTY: Self = Self {
        banks: BTreeMap::new(),
        fills: BTreeMap::new(),
        magnitudes: BTreeMap::new(),
        records: 0,
        rows: BTreeMap::new(),
        steps: 0,
        transitions: BTreeMap::new(),
    };

    /// Answers how many slots naming each register file the image filled.
    #[inline]
    pub fn banks(&self) -> impl Iterator<Item = (Bank, u64)> + '_ {
        self.banks.iter().map(|(bank, count)| (*bank, *count))
    }

    /// Answers how many steps carry an immediate of each fill.
    #[inline]
    pub fn fills(&self) -> impl Iterator<Item = (Immediate, u64)> + '_ {
        self.fills.iter().map(|(fill, count)| (*fill, *count))
    }

    /// Answers how many immediates fall in each magnitude.
    #[inline]
    pub fn magnitudes(&self) -> impl Iterator<Item = (Magnitude, u64)> + '_ {
        self.magnitudes
            .iter()
            .map(|(magnitude, count)| (*magnitude, *count))
    }

    /// Opens one record and hands back the borrow its steps are counted
    /// through.
    ///
    /// The record is counted the moment it opens, so a body of no steps is a
    /// body this census has seen. An image that lost such a body differs here
    /// and nowhere else, which is exactly the reading that would be missing
    /// if a record were counted from its first step.
    #[inline]
    pub fn record(&mut self) -> Recording<'_> {
        self.records = self.records.saturating_add(1);
        Recording {
            census: self,
            standing: None,
        }
    }

    /// Answers how many records the image carries.
    #[inline]
    #[must_use]
    pub const fn records(&self) -> u64 {
        self.records
    }

    /// Answers how many steps spell each row.
    ///
    /// The axis a reading is reported in. A row no step spells is absent and
    /// never a zero, so what this yields is the image's own alphabet.
    #[inline]
    pub fn rows(&self) -> impl Iterator<Item = (Opcode, u64)> + '_ {
        self.rows.iter().map(|(opcode, count)| (*opcode, *count))
    }

    /// Answers how many steps the image carries in all.
    #[inline]
    #[must_use]
    pub const fn steps(&self) -> u64 {
        self.steps
    }

    /// Answers how many times each adjacent pair of rows stands.
    #[inline]
    pub fn transitions(&self) -> impl Iterator<Item = (Pair, u64)> + '_ {
        self.transitions.iter().map(|(pair, count)| (*pair, *count))
    }
}

/// One record of a census, open for its steps.
///
/// Holds the row standing before the next one, which is the whole reason a
/// record is a borrow: the field cannot outlive the record, so no transition
/// can be formed across a record boundary.
#[derive(Debug)]
pub struct Recording<'a> {
    census: &'a mut Census,
    standing: Option<Opcode>,
}

impl Recording<'_> {
    /// Counts one step on every axis it speaks to.
    ///
    /// The step is a [`Fields`], which is this format's own name for what a
    /// decoder read for one row, so nothing here is a second reading of the
    /// wire and a producer holding a decoded image hands over what it already
    /// has.
    pub fn step(&mut self, step: &Fields<'_>) {
        self.census.steps = self.census.steps.saturating_add(1);
        counted(self.census.rows.entry(step.opcode).or_insert(0));
        for (slot, file) in
            step.registers.iter().zip(step.opcode.banks().slots())
        {
            let (Some(_), Some(file)) = (slot, file) else {
                continue;
            };
            counted(self.census.banks.entry(*file).or_insert(0));
        }
        if let Some(fill) = step.opcode.immediate() {
            counted(self.census.fills.entry(fill).or_insert(0));
            let magnitude = Magnitude::holding(carried(Carried {
                fill,
                step,
            }));
            counted(self.census.magnitudes.entry(magnitude).or_insert(0));
        }
        if let Some(lhs) = self.standing {
            let pair = Pair {
                lhs,
                rhs: step.opcode,
            };
            counted(self.census.transitions.entry(pair).or_insert(0));
        }
        self.standing = Some(step.opcode);
    }
}

/// One step and the fill its row declares for the field it carries.
///
/// A struct because the two travel together and the reading depends on both:
/// the field a number is read out of is chosen by the fill, and a caller that
/// had the two as loose arguments could pass the fill of one row beside the
/// fields of another and get a number the image does not hold.
struct Carried<'a, 'b> {
    /// How the row fills the bytes above its immediate.
    fill: Immediate,

    /// The step whose immediate is read.
    step: &'a Fields<'b>,
}

/// Answers the number one step's immediate carries, widened to the ruler the
/// magnitude axis is measured with.
///
/// Which of the two immediate fields is read is the registry's own answer and
/// not a guess off the schema: `Xadd64U32` and `Xband64S32` are one schema,
/// one field width and two readings of the same four bytes, and only the
/// fill separates them.
fn carried(carried: Carried<'_, '_>) -> i64 {
    let Carried { fill, step } = carried;
    match fill {
        Immediate::Signed => step.immediate,
        Immediate::Unsigned => i64::from(step.auxiliary),
    }
}

/// Advances one count by one.
///
/// A named call and not an expression at each site, so the four axes counted
/// per step advance by one statement and a site that advanced by something
/// else would have to say so.
#[inline]
fn counted(count: &mut u64) {
    *count = count.saturating_add(1);
}

/// The two censuses a reading is taken between.
///
/// Named `lhs` and `rhs` for the reason every pair in this crate is: the two
/// are the same kind of thing and a positional pair lets a caller hand them
/// over the wrong way round, which negates every count in the answer without
/// changing its shape.
pub struct Compared<'a> {
    /// The census on the left of the reading.
    pub lhs: &'a Census,

    /// The census on the right of the reading.
    pub rhs: &'a Census,
}

/// Everything two censuses disagree about, and nothing they agree on.
///
/// A key stands in one of these maps **only** where the two sides counted
/// differently, which is what makes [`Difference::agrees`] a canary rather
/// than a summary: two spellings of one image answer an empty difference on
/// every axis, and one row changed answers a difference on that row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    banks: BTreeMap<Bank, Counts>,
    fills: BTreeMap<Immediate, Counts>,
    magnitudes: BTreeMap<Magnitude, Counts>,
    records: Counts,
    rows: BTreeMap<Opcode, Counts>,
    steps: Counts,
    transitions: BTreeMap<Pair, Counts>,
}

impl Difference {
    /// Answers whether the two censuses agree on every axis.
    ///
    /// The positive canary's whole statement. Two censuses of one image
    /// answer `true`, and anything at all that moved answers `false`.
    #[inline]
    #[must_use]
    pub fn agrees(&self) -> bool {
        self.records.agree()
            && self.steps.agree()
            && self.banks.is_empty()
            && self.fills.is_empty()
            && self.magnitudes.is_empty()
            && self.rows.is_empty()
            && self.transitions.is_empty()
    }

    /// Answers the register files the two disagree on.
    #[inline]
    pub fn banks(&self) -> impl Iterator<Item = (Bank, Counts)> + '_ {
        self.banks.iter().map(|(bank, counts)| (*bank, *counts))
    }

    /// Answers the immediate fills the two disagree on.
    #[inline]
    pub fn fills(&self) -> impl Iterator<Item = (Immediate, Counts)> + '_ {
        self.fills.iter().map(|(fill, counts)| (*fill, *counts))
    }

    /// Answers the magnitudes the two disagree on.
    #[inline]
    pub fn magnitudes(
        &self,
    ) -> impl Iterator<Item = (Magnitude, Counts)> + '_ {
        self.magnitudes
            .iter()
            .map(|(magnitude, counts)| (*magnitude, *counts))
    }

    /// Answers what each side counted for records.
    #[inline]
    #[must_use]
    pub const fn records(&self) -> Counts {
        self.records
    }

    /// Answers the rows the two disagree on, by name.
    ///
    /// **The answer the whole module exists for.** A reader takes an
    /// [`Opcode`] straight back to the registry, and the two counts beside it
    /// say which way it moved.
    #[inline]
    pub fn rows(&self) -> impl Iterator<Item = (Opcode, Counts)> + '_ {
        self.rows.iter().map(|(opcode, counts)| (*opcode, *counts))
    }

    /// Answers what each side counted for steps.
    #[inline]
    #[must_use]
    pub const fn steps(&self) -> Counts {
        self.steps
    }

    /// Answers the adjacent row pairs the two disagree on.
    #[inline]
    pub fn transitions(&self) -> impl Iterator<Item = (Pair, Counts)> + '_ {
        self.transitions.iter().map(|(pair, counts)| (*pair, *counts))
    }
}

/// Answers everything two censuses disagree about.
///
/// One walk per axis, and each walk visits the union of the two sides' keys:
/// a row only the right image spells stands here as `lhs` of nothing and
/// `rhs` of its count, which is the reading a walk over the left side alone
/// would drop entirely — and a dropped row is the whole class of mistake the
/// hand-written censuses beside this one kept making.
#[must_use]
pub fn compared(compared: Compared<'_>) -> Difference {
    let Compared { lhs, rhs } = compared;
    Difference {
        banks: parted(&lhs.banks, &rhs.banks),
        fills: parted(&lhs.fills, &rhs.fills),
        magnitudes: parted(&lhs.magnitudes, &rhs.magnitudes),
        records: Counts {
            lhs: lhs.records,
            rhs: rhs.records,
        },
        rows: parted(&lhs.rows, &rhs.rows),
        steps: Counts {
            lhs: lhs.steps,
            rhs: rhs.steps,
        },
        transitions: parted(&lhs.transitions, &rhs.transitions),
    }
}

/// Answers the keys of one axis the two sides count differently.
///
/// A key absent from a side is counted zero there, which is what absence
/// means for a frequency and is not a reserved number: nothing is looked up
/// by it and no reader can mistake it for a name.
fn parted<Key: Copy + Ord>(
    lhs: &BTreeMap<Key, u64>,
    rhs: &BTreeMap<Key, u64>,
) -> BTreeMap<Key, Counts> {
    let mut held = BTreeMap::new();
    for (key, count) in lhs {
        let counts = Counts {
            lhs: *count,
            rhs: rhs.get(key).map_or(0, |held| *held),
        };
        if !counts.agree() {
            held.insert(*key, counts);
        }
    }
    for (key, count) in rhs {
        let counts = Counts {
            lhs: lhs.get(key).map_or(0, |held| *held),
            rhs: *count,
        };
        if !counts.agree() {
            held.insert(*key, counts);
        }
    }
    held
}
