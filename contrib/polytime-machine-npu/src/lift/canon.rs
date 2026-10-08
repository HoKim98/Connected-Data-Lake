//! Canonical forms of raised nests.
//!
//! Two nests that compute the same thing over different buffers, at other
//! program counters or with other value numbers read the same here: loop
//! counters are named by nesting depth, value terms and bases by the order
//! they first appear in, and accesses in program order. The text is what the
//! compile cache and the tuning store key one nest by.

use std::{collections::BTreeMap, fmt::Write as _};

use crate::lift::{
    access::{Affine, Base, Term},
    raise::{CellForm, Combiner, Nest, Raised, Trip},
};

/// The renaming one canonical text is written under.
#[derive(Default)]
struct Names {
    values: BTreeMap<u32, usize>,
    bases: BTreeMap<String, usize>,
    depths: BTreeMap<u32, usize>,
}

impl Names {
    fn value(&mut self, value: u32) -> usize {
        let next = self.values.len();
        *self.values.entry(value).or_insert(next)
    }

    fn base(&mut self, base: &Base) -> String {
        let spelled = match base {
            Base::Argument(bank, register) => format!("{bank:?}{register}"),
            Base::Stack => "stack".to_owned(),
            Base::Image(_) => "image".to_owned(),
            Base::Loaded(value) => format!("loaded{value}"),
            Base::Returned(value) => format!("returned{value}"),
            Base::Carried(value) => format!("carried{value}"),
            Base::Computed(value) => format!("computed{value}"),
        };
        let kind = match base {
            Base::Argument(..) => "arg",
            Base::Stack => "stack",
            Base::Image(_) => "image",
            Base::Loaded(_) => "loaded",
            Base::Returned(_) => "returned",
            Base::Carried(_) => "carried",
            Base::Computed(_) => "computed",
        };
        let next = self.bases.len();
        let ordinal = *self.bases.entry(spelled).or_insert(next);
        format!("{kind}{ordinal}")
    }

    fn affine(&mut self, affine: &Affine) -> String {
        let mut text = format!("{}", affine.constant);
        let mut terms: Vec<(String, i64)> = affine
            .terms
            .iter()
            .map(|(term, &coefficient)| match term {
                Term::Counter(id) => (
                    format!(
                        "d{}",
                        self.depths.get(id).copied().unwrap_or(usize::MAX)
                    ),
                    coefficient,
                ),
                Term::Value(value) => {
                    (format!("s{}", self.value(*value)), coefficient)
                }
            })
            .collect();
        terms.sort();
        for (name, coefficient) in terms {
            let _ = write!(text, "{coefficient:+}{name}");
        }
        text
    }
}

fn nest(
    names: &mut Names,
    nest: &Nest,
    all: &[Nest],
    depth: usize,
    text: &mut String,
) {
    names.depths.insert(nest.id, depth);
    let pad = "  ".repeat(depth);
    let trip = match &nest.trip {
        Trip::Counted {
            first,
            step,
            compare,
            bound,
        } => format!(
            "({}){step:+}*d{depth} {compare:?} ({})",
            names.affine(first),
            names.affine(bound)
        ),
        Trip::Searched => "searched".to_owned(),
    };
    let _ = writeln!(text, "{pad}nest d{depth} {:?} trip {trip}", nest.class);
    let mut reductions: Vec<String> = nest
        .reductions
        .iter()
        .map(|reduction| match reduction.combiner {
            Combiner::Op(op) => format!(
                "{op:?}{}",
                if reduction.mask.is_some() {
                    " masked"
                } else {
                    ""
                }
            ),
            Combiner::Wide => "add128".to_owned(),
            Combiner::Choose(compare) => format!("choose {compare:?}"),
        })
        .collect();
    reductions.sort();
    for reduction in reductions {
        let _ = writeln!(text, "{pad}  reduce {reduction}");
    }
    for best in &nest.bests {
        let _ = writeln!(
            text,
            "{pad}  best {:?} carrying {}",
            best.compare,
            best.carried.len()
        );
    }
    if !nest.delayed.is_empty() {
        let _ = writeln!(text, "{pad}  delayed {}", nest.delayed.len());
    }
    for cell in &nest.frame {
        let base = names.base(&cell.base);
        let index = names.affine(&cell.index);
        let form = match cell.form {
            CellForm::Induction(step) => format!("induction {step:+}"),
            CellForm::Delayed => "delayed".to_owned(),
            CellForm::Reduction(Combiner::Op(op)) => format!("reduce {op:?}"),
            CellForm::Reduction(Combiner::Wide) => "reduce add128".to_owned(),
            CellForm::Reduction(Combiner::Choose(compare)) => {
                format!("reduce choose {compare:?}")
            }
            CellForm::Recurrence => "recurrence".to_owned(),
        };
        let _ = writeln!(text, "{pad}  cell {base} [{index}] {form}");
    }
    let mut converts: Vec<String> = nest
        .converts
        .iter()
        .map(|(_, convert)| format!("{}>{}", convert.from, convert.to))
        .collect();
    converts.sort();
    converts.dedup();
    for convert in converts {
        let _ = writeln!(text, "{pad}  convert {convert}");
    }
    for access in &nest.accesses {
        // An access of an inner nest is written there.
        let inner = all.iter().any(|other| {
            other.parent == Some(nest.id)
                && other.accesses.iter().any(|held| held.at == access.at)
        });
        if inner {
            continue;
        }
        let base = names.base(&access.base);
        let index = names.affine(&access.index);
        let _ = writeln!(
            text,
            "{pad}  {} {}x{:?} {base} [{index}]{}{}",
            if access.write { "store" } else { "load" },
            access.bytes,
            access.element,
            if access.indirect { " indirect" } else { "" },
            if access.predicated { " predicated" } else { "" }
        );
    }
    let mut calls: Vec<String> = nest
        .calls
        .iter()
        .map(|(effect, count)| format!("{effect:?}x{count}"))
        .collect();
    calls.sort();
    if !calls.is_empty() {
        let _ = writeln!(text, "{pad}  calls {}", calls.join(" "));
    }
    for child in all.iter().filter(|other| other.parent == Some(nest.id)) {
        self::nest(names, child, all, depth + 1, text);
    }
}

/// The canonical text of every outermost nest of one raised record.
pub fn canonical(raised: &Raised) -> Vec<String> {
    raised
        .nests
        .iter()
        .filter(|nest| nest.parent.is_none())
        .map(|outer| {
            let mut names = Names::default();
            let mut text = String::new();
            nest(&mut names, outer, &raised.nests, 0, &mut text);
            text
        })
        .collect()
}
