extern crate alloc;

use core::marker::Tuple;

use alloc::{collections::BTreeMap, string::String};

use crate::result::Result;

use super::{func::Func, types::KnownTypeTuple};

/// A host linker.
pub trait Linker {
    /// Adds a type-erased host function.
    fn add_func(&mut self, name: &str, func: Func) -> Result<()>;

    /// Adds a type-erased host function reference.
    fn add_func_ref(&mut self, name: &str, func: &Func) -> Result<()>;

    /// Adds a type-erased static host function.
    #[inline]
    fn add_func_static(
        &mut self,
        name: &str,
        func: &'static Func,
    ) -> Result<()> {
        self.add_func_ref(name, func)
    }

    /// Adds a typed host function.
    #[inline]
    fn wrap_func<const ARGS: usize, const OUTPUT: usize, Args, F>(
        &mut self,
        name: &str,
        f: F,
    ) -> Result<()>
    where
        Args: KnownTypeTuple<ARGS> + Tuple,
        F: Fn<Args> + Send + Sync + 'static,
        F::Output: KnownTypeTuple<OUTPUT>,
    {
        self.add_func(name, Func::wrap(f))
    }
}

/// A generic host linker.
#[derive(Clone, Debug, Default)]
pub struct GenericLinker {
    pub(crate) funcs: BTreeMap<String, Func>,
}

impl Linker for GenericLinker {
    #[inline]
    fn add_func(&mut self, name: &str, func: Func) -> Result<()> {
        self.funcs.insert(name.into(), func);
        Ok(())
    }

    #[inline]
    fn add_func_ref(&mut self, name: &str, func: &Func) -> Result<()> {
        self.add_func(name, func.clone())
    }

    #[inline]
    fn add_func_static(
        &mut self,
        name: &str,
        func: &'static Func,
    ) -> Result<()> {
        self.add_func(name, func.clone())
    }
}

/// Links a runtime ABI.
pub(crate) fn link<T>(linker: &mut T) -> Result<()>
where
    T: Linker,
{
    {
        let name = "wasm-direct::runtime::abort";
        let f = super::abi::abort;
        linker.wrap_func(name, f)?
    }
    {
        let name = "wasm-direct::runtime::current::abort";
        let f = super::abi::abort_current;
        linker.wrap_func(name, f)?
    }
    {
        let name = "wasm-direct::runtime::current::id";
        let f = super::abi::id;
        linker.wrap_func(name, f)?
    }
    {
        let name = "wasm-direct::runtime::current::wake";
        let f = super::abi::wake_current;
        linker.wrap_func(name, f)?
    }
    {
        let name = "wasm-direct::runtime::current::will-abort";
        let f = super::abi::will_abort;
        linker.wrap_func(name, f)?
    }
    {
        let name = "wasm-direct::runtime::current::will-wake";
        let f = super::abi::will_wake;
        linker.wrap_func(name, f)?
    }
    {
        let name = "wasm-direct::runtime::is-terminated";
        let f = super::abi::is_terminated;
        linker.wrap_func(name, f)?
    }
    {
        let name = "wasm-direct::runtime::wake";
        let f = super::abi::wake;
        linker.wrap_func(name, f)?
    }
    Ok(())
}
