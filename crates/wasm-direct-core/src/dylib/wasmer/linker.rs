extern crate alloc;

use alloc::{rc::Rc, vec::Vec};
use core::{
    cell::UnsafeCell,
    fmt,
    marker::{PhantomData, Tuple},
    mem,
};

use wasmer::{
    AsStoreRef, Function, FunctionEnv, FunctionEnvMut, FunctionType, Imports,
    Memory, MemoryView, RuntimeError, Store, Type, Value,
};

use crate::{
    primitive::{
        BigPrimitive, Primitive, ShortPrimitive, SignedPrimitive,
        UnsignedPrimitive,
    },
    result::Result,
    runtime::{
        self, Func, GenericType, KnownTypeTuple, PointerWidth, PrimitiveType,
    },
};

#[inline]
fn mlock<F, R>(view: &MemoryView<'_>, f: F) -> R
where
    F: FnOnce() -> R,
{
    let base = view.data_ptr().cast_const();
    let size = view.data_size().to_usize();
    let align = 0x10000; // 64Ki
    // SAFETY: Valid memory layout
    let layout =
        unsafe { super::super::abi::GuestLayout::new_unchecked(size, align) };

    super::super::abi::CURRENT_GUEST
        .with(f)
        .memory(base, layout)
        .call()
}

#[derive(Clone)]
pub(super) struct Env {
    memory: Rc<UnsafeCell<mem::MaybeUninit<Memory>>>,
}

impl Default for Env {
    #[inline]
    fn default() -> Self {
        Self {
            memory: Rc::new(UnsafeCell::new(mem::MaybeUninit::uninit())),
        }
    }
}

unsafe impl Send for Env {}

impl Env {
    #[inline]
    fn memory(&self) -> &Memory {
        unsafe { self.memory.as_ref_unchecked().assume_init_ref() }
    }

    #[inline]
    pub(super) fn set_memory(&mut self, memory: Memory) {
        unsafe { self.memory.as_mut_unchecked().write(memory) };
    }
}

#[inline]
fn read<P>(
    view: &MemoryView<'_>,
    ty: GenericType,
    src: &Value,
    dst: *mut u8,
) -> ::core::result::Result<(), RuntimeError>
where
    P: PointerWidth,
{
    match ty {
        GenericType::Primitive(ty) => match ty {
            PrimitiveType::Bool => {
                let src: u8 = (src.unwrap_i32() != 0).into();
                unsafe { dst.cast::<u8>().write(src) };
                Ok(())
            }
            PrimitiveType::I32 => {
                let src = src.unwrap_i32();
                unsafe { dst.cast::<i32>().write(src) };
                Ok(())
            }
            PrimitiveType::I64 => {
                let src = src.unwrap_i64();
                unsafe { dst.cast::<i64>().write(src) };
                Ok(())
            }
            PrimitiveType::I128 => {
                let src = src.unwrap_v128().to_signed();
                unsafe { dst.cast::<i128>().write(src) };
                Ok(())
            }
            PrimitiveType::U32 => {
                let src = src.unwrap_i32().to_unsigned();
                unsafe { dst.cast::<u32>().write(src) };
                Ok(())
            }
            PrimitiveType::U64 => {
                let src = src.unwrap_i64().to_unsigned();
                unsafe { dst.cast::<u64>().write(src) };
                Ok(())
            }
            PrimitiveType::U128 => {
                let src = src.unwrap_v128();
                unsafe { dst.cast::<u128>().write(src) };
                Ok(())
            }
        },
        GenericType::ConstPtr | GenericType::MutPtr => {
            let base = view.data_ptr().expose_provenance();
            let len = view.data_size().to_usize();

            // Boundary check
            let guest = read_wasm(P::PRIMITIVE, src);
            if guest >= len {
                return Err(RuntimeError::new(
                    "invalid guest pointer conversion",
                ));
            }

            // Copy
            let host = base.saturating_add(guest);
            unsafe { dst.cast::<usize>().write(host) };
            Ok(())
        }
    }
}

#[inline]
fn read_native(ty: PrimitiveType, src: *const u8) -> usize {
    match ty {
        PrimitiveType::Bool => {
            let ptr = src.cast::<bool>();
            unsafe { u8::from(*ptr).to_usize() }
        }
        PrimitiveType::I32 => {
            let ptr = src.cast::<i32>();
            unsafe { (*ptr).to_usize() }
        }
        PrimitiveType::I64 => {
            let ptr = src.cast::<i64>();
            unsafe { (*ptr).to_usize() }
        }
        PrimitiveType::U32 => {
            let ptr = src.cast::<u32>();
            unsafe { (*ptr).to_usize() }
        }
        PrimitiveType::U64 => {
            let ptr = src.cast::<u64>();
            unsafe { (*ptr).to_usize() }
        }
        PrimitiveType::I128 | PrimitiveType::U128 => {
            panic!("128-bit pointer width is not supported on this machine")
        }
    }
}

#[inline]
fn read_wasm(ty: PrimitiveType, src: &Value) -> usize {
    match ty {
        PrimitiveType::Bool => {
            let src: u8 = (src.unwrap_i32() != 0).into();
            src.to_usize()
        }
        PrimitiveType::I32 | PrimitiveType::U32 => {
            let src = src.unwrap_i32();
            src.to_usize()
        }
        PrimitiveType::I64 | PrimitiveType::U64 => {
            let src = src.unwrap_i64();
            src.to_usize()
        }
        PrimitiveType::I128 | PrimitiveType::U128 => {
            panic!("128-bit pointer width is not supported on this machine")
        }
    }
}

#[inline]
fn write<P>(
    view: &MemoryView<'_>,
    ty: GenericType,
    src: *const u8,
) -> ::core::result::Result<Value, RuntimeError>
where
    P: PointerWidth,
{
    match ty {
        GenericType::Primitive(ty) => match ty {
            PrimitiveType::Bool => {
                let ptr = src.cast::<bool>();
                let src = unsafe { Value::I32((*ptr).into()) };
                Ok(src)
            }
            PrimitiveType::I32 => {
                let ptr = src.cast::<i32>();
                let src = unsafe { Value::I32(*ptr) };
                Ok(src)
            }
            PrimitiveType::I64 => {
                let ptr = src.cast::<i64>();
                let src = unsafe { Value::I64(*ptr) };
                Ok(src)
            }
            PrimitiveType::I128 => {
                let ptr = src.cast::<i128>();
                let src = unsafe { Value::V128((*ptr).to_unsigned()) };
                Ok(src)
            }
            PrimitiveType::U32 => {
                let ptr = src.cast::<u32>();
                let src = unsafe { Value::I32((*ptr).to_signed()) };
                Ok(src)
            }
            PrimitiveType::U64 => {
                let ptr = src.cast::<u64>();
                let src = unsafe { Value::I64((*ptr).to_signed()) };
                Ok(src)
            }
            PrimitiveType::U128 => {
                let ptr = src.cast::<u128>();
                let src = unsafe { Value::V128(*ptr) };
                Ok(src)
            }
        },
        GenericType::ConstPtr | GenericType::MutPtr => {
            let base = view.data_ptr().expose_provenance();
            let len = view.data_size().to_usize();

            // Boundary check
            let host = read_native(P::PRIMITIVE, src);
            if host < base || host >= base.saturating_add(len) {
                return Err(RuntimeError::new(
                    "invalid host pointer conversion",
                ));
            }

            // Copy
            let guest = base.saturating_sub(host);
            write_wasm(P::PRIMITIVE, guest)
        }
    }
}

/// Places a host-side offset in the value slot the signature declares.
///
/// The offset is a [`usize`], and only the 64-bit and 128-bit slots hold one
/// whole on every machine this builds for. The two 32-bit slots narrow, so an
/// offset past what they carry is refused here: written through, it would
/// name a different byte of guest memory than the one the host meant, and the
/// guest would read it as an address the host never hands over.
#[inline]
fn write_wasm(
    ty: PrimitiveType,
    src: usize,
) -> ::core::result::Result<Value, RuntimeError> {
    match ty {
        PrimitiveType::Bool => Ok(Value::I32((src != 0).into())),
        PrimitiveType::I32 => match src.try_to_i32() {
            Some(src) => Ok(Value::I32(src)),
            None => Err(RuntimeError::new(
                "host pointer beyond a 32-bit signed value",
            )),
        },
        PrimitiveType::I64 => Ok(Value::I64(i64::from_usize(src))),
        PrimitiveType::I128 => {
            Ok(Value::V128(i128::from_usize(src).to_unsigned()))
        }
        PrimitiveType::U32 => match src.try_to_u32() {
            Some(src) => Ok(Value::I32(src.to_signed())),
            None => Err(RuntimeError::new(
                "host pointer beyond a 32-bit unsigned value",
            )),
        },
        PrimitiveType::U64 => Ok(Value::I64(u64::from_usize(src).to_signed())),
        PrimitiveType::U128 => Ok(Value::V128(u128::from_usize(src))),
    }
}

const impl From<PrimitiveType> for Type {
    #[inline]
    fn from(value: PrimitiveType) -> Self {
        match value {
            PrimitiveType::Bool | PrimitiveType::I32 | PrimitiveType::U32 => {
                Self::I32
            }
            PrimitiveType::I64 | PrimitiveType::U64 => Self::I64,
            PrimitiveType::I128 | PrimitiveType::U128 => Self::V128,
        }
    }
}

/// A generic WebAssembly host linker.
pub struct WasmLinker<'a, P> {
    imports: Imports,
    env: FunctionEnv<Env>,
    store: &'a mut Store,
    pointer_width: PhantomData<P>,
}

impl<P> fmt::Debug for WasmLinker<'_, P> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.imports.fmt(f)
    }
}

impl<P> WasmLinker<'_, P> {
    #[inline]
    pub(super) fn into_inner(self) -> (FunctionEnv<Env>, Imports) {
        (self.env, self.imports)
    }
}

impl<P> runtime::Linker for WasmLinker<'_, P>
where
    P: PointerWidth,
{
    #[inline]
    fn add_func(&mut self, name: &str, func: Func) -> Result<()> {
        self.add_func_ref(name, &func)
    }

    #[inline]
    fn add_func_ref(&mut self, name: &str, func: &Func) -> Result<()> {
        struct AssertSync<T>(T);

        unsafe impl<T> Send for AssertSync<T> {}

        unsafe impl<T> Sync for AssertSync<T> {}

        impl<Args: Tuple, T> FnOnce<Args> for AssertSync<T>
        where
            T: FnOnce<Args>,
        {
            type Output = T::Output;

            #[inline]
            extern "rust-call" fn call_once(self, args: Args) -> Self::Output {
                self.0.call_once(args)
            }
        }

        impl<Args: Tuple, T> FnMut<Args> for AssertSync<T>
        where
            T: FnMut<Args>,
        {
            #[inline]
            extern "rust-call" fn call_mut(
                &mut self,
                args: Args,
            ) -> Self::Output {
                self.0.call_mut(args)
            }
        }

        impl<Args: Tuple, T> Fn<Args> for AssertSync<T>
        where
            T: Fn<Args>,
        {
            #[inline]
            extern "rust-call" fn call(&self, args: Args) -> Self::Output {
                self.0.call(args)
            }
        }

        // Unwrap
        let f = func.as_inner().clone();
        let args = func.args().clone();
        let output = func.output().clone();

        let type_params: Vec<_> = args
            .types()
            .iter()
            .map(|ty| ty.ty().to_primitive::<P>().into())
            .collect();

        let type_results: Vec<_> = output
            .types()
            .iter()
            .map(|ty| ty.ty().to_primitive::<P>().into())
            .collect();

        let ty = FunctionType::new(type_params, type_results);

        let bar = func.bar();
        let func =
            AssertSync(move |env: FunctionEnvMut<Env>, params: &[Value]| {
                // Access to the memory
                let memory = env.data().memory();
                let store = env.as_store_ref();
                let view = memory.view(&store);

                // Load arguments
                let types = args.types();
                for (index, src) in params.iter().enumerate().take(types.len())
                {
                    let ty = types[index].ty();
                    let offset = types[index].offset();
                    let dst = unsafe { bar.as_mut_ptr().byte_add(offset) };
                    read::<P>(&view, ty, src, dst)?
                }

                // Call
                let f = || f(bar.as_mut_ptr());
                mlock(&view, f);

                // Store outputs
                // NOTE: the linear memory is pinned
                let types = output.types();
                let mut results = Vec::with_capacity(types.len());
                for arg in types {
                    let ty = arg.ty();
                    let offset = arg.offset();
                    // SAFETY: The output buffer is filled.
                    let src = unsafe { bar.as_ptr().byte_add(offset) };
                    let dst = write::<P>(&view, ty, src)?;
                    results.push(dst)
                }

                // Complete
                Ok(results)
            });

        // Link
        let store = &mut self.store;
        let env = &self.env;
        let func = Function::new_with_env(store, env, ty, func);

        let namespace = "env"; // static
        self.imports.define(namespace, name, func);
        Ok(())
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
        let params = Args::GENERIC;
        let params = params.map(|ty| ty.to_primitive::<P>().into()).to_vec();

        let results = F::Output::GENERIC;
        let results = results.map(|ty| ty.to_primitive::<P>().into()).to_vec();

        let ty = ::wasmer::FunctionType::new(params, results);

        let func = move |env: FunctionEnvMut<Env>, params: &[Value]| {
            // Access to the memory
            let memory = env.data().memory();
            let store = env.as_store_ref();
            let view = memory.view(&store);

            // Load arguments
            let mut args = mem::MaybeUninit::<Args>::uninit();
            for (index, src) in params.iter().enumerate().take(ARGS) {
                let ty = Args::GENERIC[index];
                let offset = Args::OFFSETS[index];
                let dst =
                    unsafe { args.as_mut_ptr().cast::<u8>().byte_add(offset) };
                read::<P>(&view, ty, src, dst)?
            }

            // Call
            let args = unsafe { args.assume_init() };
            let f = || f.call(args);
            let output = mem::MaybeUninit::new(mlock(&view, f));

            // Store outputs
            // NOTE: the linear memory is pinned
            let mut results = Vec::with_capacity(OUTPUT);
            for index in 0..OUTPUT {
                let ty = F::Output::GENERIC[index];
                let offset = F::Output::OFFSETS[index];
                // SAFETY: The output buffer is filled.
                let src =
                    unsafe { output.as_ptr().cast::<u8>().byte_add(offset) };
                let dst = write::<P>(&view, ty, src)?;
                results.push(dst)
            }

            // Complete
            Ok(results)
        };

        // Link
        let store = &mut self.store;
        let env = &self.env;
        let func = Function::new_with_env(store, env, ty, func);

        let namespace = "env"; // static
        self.imports.define(namespace, name, func);
        Ok(())
    }
}

impl runtime::GenericLinker {
    /// Converts it to a `wasmer` linker.
    pub(super) fn to_wasmer<'a, P>(
        &self,
        store: &'a mut Store,
    ) -> Result<WasmLinker<'a, P>>
    where
        P: PointerWidth,
    {
        let runtime::GenericLinker { funcs } = self;

        let value = Default::default();
        let env = FunctionEnv::new(store, value);

        // Link builtin externs
        let mut linker = WasmLinker {
            imports: Default::default(),
            env,
            store,
            pointer_width: PhantomData,
        };
        crate::edma::link(&mut linker)?;

        // Convert functions
        for (name, func) in funcs {
            runtime::Linker::add_func_ref(&mut linker, name, func)?
        }

        // Complete
        Ok(linker)
    }
}
