use std::{collections::HashMap, fmt, marker::PhantomData};

use wasmtime::{Result, component::Resource};

use crate::error::RuntimeError;

#[derive(Debug, Default)]
pub(crate) struct Seed(u32);

impl Seed {
    #[inline]
    fn clear(&mut self) {
        self.0 = Default::default()
    }

    fn generate(&mut self) -> u32 {
        let id = self.0;
        self.0 = self.0.wrapping_add(1);
        id
    }
}

pub(crate) struct Map<R, V> {
    data: HashMap<u32, V>,
    resource: PhantomData<R>,
    seed: Seed,
}

impl<R, V> fmt::Debug for Map<R, V>
where
    V: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Map")
            .field("data", &self.data)
            .field("seed", &self.seed)
            .finish()
    }
}

impl<R, V> Default for Map<R, V> {
    fn default() -> Self {
        Self {
            data: Default::default(),
            resource: Default::default(),
            seed: Default::default(),
        }
    }
}

impl<R, V> Map<R, V>
where
    R: 'static,
{
    pub(crate) fn clear(&mut self) {
        self.data.clear();
        self.seed.clear();
    }

    fn generate(&mut self) -> u32 {
        loop {
            let rep = self.seed.generate();
            if !self.data.contains_key(&rep) {
                break rep;
            }
        }
    }

    #[inline]
    #[track_caller]
    pub(crate) fn get(&self, rep: &Resource<R>) -> &V {
        let rep = rep.rep();
        self.get_raw(rep)
    }

    #[track_caller]
    pub(crate) fn get_raw(&self, rep: u32) -> &V {
        match self.data.get(&rep) {
            Some(value) => value,
            None => panic!("{}", RuntimeError::MissingResource(rep)),
        }
    }

    #[track_caller]
    pub(crate) fn get_disjoint_mut<const N: usize>(&mut self, reps: [&u32; N]) -> [&mut V; N] {
        let values = self.data.get_disjoint_mut(reps);
        values.map(|value| match value {
            Some(value) => value,
            None => panic!("{}", RuntimeError::MissingResourceMulti),
        })
    }

    // #[inline]
    // #[track_caller]
    // pub(crate) fn get_mut(&mut self, rep: &Resource<R>) -> &mut V {
    //     let rep = rep.rep();
    //     self.get_mut_raw(rep)
    // }

    #[track_caller]
    pub(crate) fn get_mut_raw(&mut self, rep: u32) -> &mut V {
        match self.data.get_mut(&rep) {
            Some(value) => value,
            None => panic!("{}", RuntimeError::MissingResource(rep)),
        }
    }

    #[inline]
    #[track_caller]
    pub(crate) fn insert(&mut self, value: V) -> Resource<R> {
        self.insert_dyn(value)
    }

    #[inline]
    #[track_caller]
    pub(crate) fn insert_dyn<T>(&mut self, value: V) -> Resource<T>
    where
        T: 'static,
    {
        let rep = self.insert_raw(value);
        Resource::new_own(rep)
    }

    #[track_caller]
    pub(crate) fn insert_raw(&mut self, value: V) -> u32 {
        let rep = self.generate();
        match self.data.insert(rep, value) {
            Some(_) => panic!("{}", RuntimeError::ConflictedResource(rep)),
            None => rep,
        }
    }

    #[inline]
    #[track_caller]
    pub(crate) fn remove(&mut self, rep: Resource<R>) -> V {
        let rep = rep.rep();
        self.remove_raw(rep)
    }

    #[track_caller]
    pub(crate) fn remove_raw(&mut self, rep: u32) -> V {
        match self.data.remove(&rep) {
            Some(value) => value,
            None => panic!("{}", RuntimeError::MissingResource(rep)),
        }
    }

    #[track_caller]
    pub(crate) fn remove_drop(&mut self, rep: Resource<R>) -> Result<()> {
        self.remove(rep);
        Ok(())
    }
}
