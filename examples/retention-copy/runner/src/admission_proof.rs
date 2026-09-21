use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashSet},
};
fn minimum(p: usize, w: &[[usize; 2]], reserve: usize) -> Option<usize> {
    let mut todo = BinaryHeap::from([Reverse((0usize, 0usize, 0u32))]);
    let mut seen = HashSet::new();
    while let Some(Reverse((cost, produced, mask))) = todo.pop() {
        if cost > reserve || !seen.insert((produced, mask)) {
            continue;
        }
        if produced == w.len() {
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
            )));
        }
        for bit in 0..produced * 2 {
            if mask & (1u32 << bit) != 0 {
                todo.push(Reverse((
                    cost + w[bit / 2][bit % 2],
                    produced,
                    mask & !(1u32 << bit),
                )));
            }
        }
    }
    None
}
fn greedy(p: usize, w: &[[usize; 2]]) -> usize {
    let mut pool: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
    let mut copied = 0;
    for v in w {
        if pool.len() == p {
            copied += pool.pop().unwrap().0;
        }
        pool.push(Reverse(v[0] + v[1]));
    }
    copied
}
fn main() {
    #[derive(clap::Parser)]
    struct Args {}
    let _ = <Args as clap::Parser>::parse();
    let mut cases = 0;
    let choices = [[1, 1], [1, 8], [3, 5]];
    for p in 1usize..=3 {
        for b in 1usize..=5 {
            for mut code in 0..3usize.pow(b as u32) {
                let mut weights = Vec::new();
                for _ in 0..b {
                    weights.push(choices[code % 3]);
                    code /= 3;
                }
                let mut prefix: Vec<_> =
                    weights[..b - 1].iter().map(|v| v[0] + v[1]).collect();
                prefix.sort_unstable();
                let bound = prefix.into_iter().take(b.saturating_sub(p)).sum();
                assert_eq!(
                    greedy(p, &weights),
                    bound,
                    "greedy: {p} {weights:?}"
                );
                assert_eq!(
                    minimum(p, &weights, bound),
                    Some(bound),
                    "feasible: {p} {weights:?}"
                );
                if bound > 0 {
                    assert_eq!(
                        minimum(p, &weights, bound - 1),
                        None,
                        "lower: {p} {weights:?}"
                    );
                }
                cases += 1;
            }
        }
    }
    println!(
        "{cases} heterogeneous input sequences: individual-view exhaustive search agrees with causal group selection and the exact reserve boundary."
    );
}
