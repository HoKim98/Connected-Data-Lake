use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashSet},
};
fn minimum(p: usize, b: usize, w: [usize; 2], reserve: usize) -> Option<usize> {
    let mut todo = BinaryHeap::from([Reverse((0usize, 0usize, 0u32))]);
    let mut seen = HashSet::new();
    while let Some(Reverse((cost, produced, mask))) = todo.pop() {
        if cost > reserve || !seen.insert((produced, mask)) {
            continue;
        }
        if produced == b {
            return Some(cost);
        }
        let occupied = (0..produced)
            .filter(|i| mask & (3u32 << (2 * i)) != 0)
            .count();
        if occupied < p {
            todo.push(Reverse((
                cost,
                produced + 1,
                mask | (3u32 << (2 * produced)),
            )))
        }
        for bit in 0..produced * 2 {
            if mask & (1u32 << bit) != 0 {
                todo.push(Reverse((
                    cost + w[bit % 2],
                    produced,
                    mask & !(1u32 << bit),
                )))
            }
        }
    }
    None
}
fn main() {
    #[derive(clap::Parser)]
    struct Args {}
    let _ = <Args as clap::Parser>::parse();
    let mut cases = 0;
    for p in 1usize..=3 {
        for b in 1usize..=6 {
            for w in [[1, 1], [1, 8], [3, 5]] {
                let bound = b.saturating_sub(p) * (w[0] + w[1]);
                assert_eq!(minimum(p, b, w, usize::MAX), Some(bound));
                assert_eq!(minimum(p, b, w, bound), Some(bound));
                if bound > 0 {
                    assert_eq!(minimum(p, b, w, bound - 1), None)
                }
                cases += 1;
            }
        }
    }
    println!(
        "{cases} exhaustive finite allocation/copy state spaces match the lower bound and exact reserve threshold; this check complements the algebraic proof."
    );
}
