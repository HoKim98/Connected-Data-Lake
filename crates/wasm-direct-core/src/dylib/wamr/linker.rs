extern crate alloc;

use alloc::vec::Vec;
use core::{
    fmt,
    marker::{PhantomData, Tuple},
    mem,
};

use wamr::runtime::RuntimeBuilder;

use crate::{
    result::Result,
    runtime::{self, Func, KnownTypeTuple, PointerWidth},
};

struct WasmFunc {
    func: Func,
}

/// A generic WebAssembly host linker.
pub struct WasmLinker<P> {
    builder: RuntimeBuilder,
    functions: Vec<Func>,
    pointer_width: PhantomData<P>,
}

impl<P> fmt::Debug for WasmLinker<P> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.functions.fmt(f)
    }
}

impl<P> Default for WasmLinker<P> {
    #[inline]
    fn default() -> Self {
        Self {
            builder: Default::default(),
            functions: Default::default(),
            pointer_width: Default::default(),
        }
    }
}

impl<P> WasmLinker<P> {
    #[inline]
    pub(super) fn into_inner(self) -> RuntimeBuilder {
        self.builder
    }
}

impl<P> runtime::Linker for WasmLinker<P>
where
    P: PointerWidth,
{
    #[inline]
    fn add_func(&mut self, name: &str, func: Func) -> Result<()> {
        // register
        let ptr = func.as_ptr().cast_mut();
        let builder = mem::take(&mut self.builder);
        self.builder = builder.register_host_function(name, ptr);

        // hold lifetime
        self.functions.push(func);
        Ok(())
    }

    #[inline]
    fn add_func_ref(&mut self, name: &str, func: &Func) -> Result<()> {
        self.add_func(name, func.clone())
    }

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

impl runtime::GenericLinker {
    /// Converts it to a `wamr` linker.
    pub(super) fn to_wamr<'a, P>(&self) -> Result<WasmLinker<P>>
    where
        P: PointerWidth,
    {
        let runtime::GenericLinker { funcs } = self;

        // Link builtin externs
        let mut linker = WasmLinker::default();
        crate::edma::link(&mut linker)?;

        // Convert functions
        for (name, func) in funcs {
            runtime::Linker::add_func_ref(&mut linker, name, func)?
        }

        // Complete
        Ok(linker)
    }
}
