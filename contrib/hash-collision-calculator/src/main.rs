use std::{
    collections::BTreeMap,
    ops::{AddAssign, Div},
};

use clap::Parser;
use rand::{RngExt, distr::Uniform, rng};

#[derive(Debug, Default)]
struct UnitStat<T = usize> {
    total: T,
}

impl<T> AddAssign for UnitStat<T>
where
    T: AddAssign,
{
    fn add_assign(&mut self, rhs: Self) {
        self.total += rhs.total
    }
}

impl Div<usize> for UnitStat {
    type Output = UnitStat<f64>;

    fn div(self, rhs: usize) -> Self::Output {
        let Self { total } = self;
        let rhs = rhs as f64;
        UnitStat {
            total: (total as f64) / rhs,
        }
    }
}

#[derive(Debug)]
struct IterStat {
    #[allow(dead_code)]
    unit: UnitStat<f64>,
    usage: f64,
}

#[derive(Clone, Debug, Parser)]
struct Args {
    #[arg(long, default_value_t = 1)]
    depth_size: usize,

    #[arg(long, default_value_t = 1_000)]
    num_iter: usize,

    #[arg(long)]
    page_size: usize,

    #[arg(long)]
    pool_size: usize,
}

#[derive(Debug, Default)]
struct Page {
    children: BTreeMap<usize, Page>,
    count: usize,
}

impl Args {
    fn invoke(&self) -> UnitStat {
        let &Self {
            depth_size,
            num_iter: _,
            page_size,
            pool_size,
        } = self;

        let mut rng = rng();
        let high = page_size / depth_size;
        let distr = Uniform::new(0, high).unwrap();

        let mut page = Page::default();
        'main: loop {
            let mut page = &mut page;
            page.count += 1;
            for depth in 0..depth_size {
                let sample = rng.sample(distr);
                page = page.children.entry(sample).or_default();
                if depth + 1 == depth_size && page.count == pool_size {
                    break 'main;
                }
                page.count += 1;
            }
        }
        UnitStat { total: page.count }
    }

    fn invoke_iter(&self) -> IterStat {
        let &Self {
            depth_size,
            num_iter,
            page_size,
            pool_size,
        } = self;

        let mut total = UnitStat::default();
        for _ in 0..num_iter {
            total += self.invoke();
        }
        let unit = total / num_iter;
        let usage =
            unit.total / (page_size.pow(depth_size as _) * pool_size) as f64;
        IterStat { unit, usage }
    }
}

fn main() {
    let args = Args::parse();

    let IterStat { unit: _, usage } = args.invoke_iter();
    let usage = 100.0 * usage;
    println!("Usage: {usage}%")
}
