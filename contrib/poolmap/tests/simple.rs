use std::{collections::HashMap, rc::Rc};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use poolmap::SimplePoolMap;
use rand::{RngExt, distr::Uniform, rng};

const BATCH_SIZE: usize = 1000;
const CAPACITY: usize = 10000 * BATCH_SIZE;

type Samples = Rc<Vec<(usize, Foo)>>;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Foo {
    age: u8,
    year: u16,
    month: u8,
    day: u8,
}

fn create_samples() -> Samples {
    let mut rng = rng();
    let distr_u8 = Uniform::new_inclusive(u8::MIN, u8::MAX).unwrap();
    let distr_u16 = Uniform::new_inclusive(u16::MIN, u16::MAX).unwrap();

    let samples = (0..BATCH_SIZE)
        .map(|index| {
            let key = index;
            let value = Foo {
                age: rng.sample(distr_u8),
                year: rng.sample(distr_u16),
                month: rng.sample(distr_u8),
                day: rng.sample(distr_u8),
            };
            (key, value)
        })
        .collect();
    Rc::new(samples)
}

fn bench_simple_pool_map(c: &mut Criterion) {
    // Create a new map
    let map = SimplePoolMap::new(CAPACITY);

    // Create a new samples
    let samples = create_samples();

    // Store the samples into the map
    c.bench_function("bench_simple_pool_map_insert", |b| {
        let setup = || samples.clone();
        let routine = |samples: Samples| {
            for &(key, value) in samples.iter() {
                map.try_insert(key, value).expect("hash error");
            }
        };
        let size = BatchSize::SmallInput;
        b.iter_batched(setup, routine, size)
    });

    // Get the samples from the map
    c.bench_function("bench_simple_pool_map_get", |b| {
        let setup = || samples.clone();
        let routine = |samples: Samples| {
            for (key, value) in samples.iter() {
                let borrowed = map.get(key).expect("missing value");
                debug_assert_eq!(*value, *borrowed);
            }
        };
        let size = BatchSize::SmallInput;
        b.iter_batched(setup, routine, size)
    });

    // Remove the samples from the map
    c.bench_function("bench_simple_pool_map_remove", |b| {
        let setup = || samples.clone();
        let routine = |samples: Samples| {
            for (key, _) in samples.iter() {
                map.remove(key);
            }
        };
        let size = BatchSize::SmallInput;
        b.iter_batched(setup, routine, size)
    });
}

fn bench_std_hashmap(c: &mut Criterion) {
    // Create a new map
    let mut map = HashMap::with_capacity(CAPACITY);

    // Create a new samples
    let samples = create_samples();

    // Store an entry into the map
    c.bench_function("bench_std_hashmap_insert", |b| {
        let setup = || samples.clone();
        let routine = |samples: Samples| {
            for &(key, value) in samples.iter() {
                map.insert(key, value);
            }
        };
        let size = BatchSize::SmallInput;
        b.iter_batched(setup, routine, size)
    });

    // Get the samples from the map
    c.bench_function("bench_std_hashmap_get", |b| {
        let setup = || samples.clone();
        let routine = |samples: Samples| {
            for (key, value) in samples.iter() {
                let borrowed = map.get(key).expect("missing value");
                debug_assert_eq!(*value, *borrowed);
            }
        };
        let size = BatchSize::SmallInput;
        b.iter_batched(setup, routine, size)
    });

    // Remove the samples from the map
    c.bench_function("bench_std_hashmap_remove", |b| {
        let setup = || samples.clone();
        let routine = |samples: Samples| {
            for (key, _) in samples.iter() {
                map.remove(key);
            }
        };
        let size = BatchSize::SmallInput;
        b.iter_batched(setup, routine, size)
    });
}

criterion_group!(benches, bench_simple_pool_map, bench_std_hashmap);
criterion_main!(benches);
