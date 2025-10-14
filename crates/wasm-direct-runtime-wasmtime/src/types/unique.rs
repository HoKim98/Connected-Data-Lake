use std::{fmt, marker::PhantomData};

use wasm_direct_bindgen_abi_wasmtime::bindings::core::error::{Error, ErrorKind, IoErrorKind};
use wasmtime::component::Resource;

use crate::error::RuntimeError;

pub(crate) struct Unique<R, V> {
    data: Option<V>,
    resource: PhantomData<R>,
}

impl<R, V> fmt::Debug for Unique<R, V>
where
    V: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unique").field("data", &self.data).finish()
    }
}

impl<R, V> Default for Unique<R, V> {
    fn default() -> Self {
        Self {
            data: Default::default(),
            resource: Default::default(),
        }
    }
}

impl<R, V> Unique<R, V>
where
    R: 'static,
{
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.data = None
    }

    #[track_caller]
    pub(crate) fn get(&self, rep: &Resource<R>) -> &V {
        let rep = rep.rep();
        self.get_raw(rep)
    }

    #[track_caller]
    pub(crate) fn get_raw(&self, rep: u32) -> &V {
        debug_assert_eq!(rep, 0);

        match self.data.as_ref() {
            Some(value) => value,
            None => panic!("{}", RuntimeError::MissingResource(rep)),
        }
    }

    #[track_caller]
    pub(crate) fn get_mut(&mut self, rep: &Resource<R>) -> &mut V {
        let rep = rep.rep();
        debug_assert_eq!(rep, 0);

        self.get_mut_raw()
    }

    #[track_caller]
    pub(crate) fn get_mut_raw(&mut self) -> &mut V {
        match self.data.as_mut() {
            Some(value) => value,
            None => panic!("{}", RuntimeError::MissingResourceUnique),
        }
    }

    #[track_caller]
    pub(crate) fn insert(&mut self, value: V) -> Resource<R> {
        match self.data.as_ref() {
            Some(_) => {
                let error = Error {
                    kind: ErrorKind::Io(IoErrorKind::AddrInUse),
                    message: Some("resource is already defined".into()),
                };
                panic!("{error}");
            }
            None => {
                self.data = Some(value);
                let rep = 0;
                Resource::new_own(rep)
            }
        }
    }

    // #[track_caller]
    // pub(crate) fn remove(&mut self, rep: Resource<R>) -> V {
    //     debug_assert_eq!(rep.rep(), 0);
    //     let _ = rep;
    //     self.remove_raw()
    // }

    // #[track_caller]
    // pub(crate) fn remove_drop(&mut self, rep: Resource<R>) -> Result<()> {
    //     self.remove(rep);
    //     Ok(())
    // }

    #[inline]
    #[track_caller]
    pub(crate) fn remove_raw(&mut self) -> V {
        self.data.take().expect("Already dropped")
    }
}
