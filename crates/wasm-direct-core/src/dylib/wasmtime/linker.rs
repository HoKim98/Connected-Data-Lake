use core::{
    fmt,
    marker::{PhantomData, Tuple},
    mem,
};

use wasmtime::{
    AsContext, AsContextMut, Caller, Engine, Error, FuncType, Linker, Memory,
    ValRaw, ValType,
};

use crate::{
    error::error,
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
fn get_memory<T>(
    caller: &mut Caller<'_, T>,
    have_pointers: bool,
) -> mem::MaybeUninit<Memory> {
    let mut memory = mem::MaybeUninit::uninit();
    if have_pointers {
        memory.write(
            caller
                .get_export("memory")
                .expect("missing `memory` export")
                .into_memory()
                .expect("invalid `memory` export"),
        );
    }
    memory
}

#[inline]
fn mlock<P, F, R>(
    store: &impl AsContext,
    memory: &mem::MaybeUninit<Memory>,
    have_pointers: bool,
    f: F,
) -> R
where
    F: FnOnce() -> R,
    P: PointerWidth,
{
    if have_pointers {
        // SAFETY: The memory is initialized.
        let memory = unsafe { memory.assume_init_ref() };
        let base = memory.data_ptr(store);
        let size = memory.data_size(store).to_usize();
        let align = memory.page_size(store).to_usize();
        // SAFETY: Valid memory layout
        let layout = unsafe {
            super::super::abi::GuestLayout::new_unchecked(size, align)
        };

        super::super::abi::CURRENT_GUEST
            .with(f)
            .memory(base, layout)
            .call()
    } else {
        f()
    }
}

#[inline]
fn read<P>(
    context: impl AsContext,
    memory: &mem::MaybeUninit<Memory>,
    ty: GenericType,
    src: &ValRaw,
    dst: *mut u8,
) -> ::wasmtime::Result<()>
where
    P: PointerWidth,
{
    match ty {
        GenericType::Primitive(ty) => match ty {
            PrimitiveType::Bool => {
                let src: u8 = (src.get_i32() != 0).into();
                unsafe { dst.cast::<u8>().write(src) };
                Ok(())
            }
            PrimitiveType::I32 => {
                let src = src.get_i32();
                unsafe { dst.cast::<i32>().write(src) };
                Ok(())
            }
            PrimitiveType::I64 => {
                let src = src.get_i64();
                unsafe { dst.cast::<i64>().write(src) };
                Ok(())
            }
            PrimitiveType::I128 => {
                let src = src.get_v128().to_signed();
                unsafe { dst.cast::<i128>().write(src) };
                Ok(())
            }
            PrimitiveType::U32 => {
                let src = src.get_u32();
                unsafe { dst.cast::<u32>().write(src) };
                Ok(())
            }
            PrimitiveType::U64 => {
                let src = src.get_u64();
                unsafe { dst.cast::<u64>().write(src) };
                Ok(())
            }
            PrimitiveType::U128 => {
                let src = src.get_v128();
                unsafe { dst.cast::<u128>().write(src) };
                Ok(())
            }
        },
        GenericType::ConstPtr | GenericType::MutPtr => {
            // SAFETY: The memory instance is defined.
            let memory = unsafe { memory.assume_init_ref() };
            let base = memory.data_ptr(&context).expose_provenance();
            let len = memory.data_size(context);

            // Boundary check
            let guest = read_wasm(P::PRIMITIVE, src);
            if guest >= len {
                return Err(Error::new(error!(
                    OutOfMemory,
                    "invalid guest pointer conversion"
                )));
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
fn read_wasm(ty: PrimitiveType, src: &ValRaw) -> usize {
    match ty {
        PrimitiveType::Bool => {
            let src: u8 = (src.get_i32() != 0).into();
            src.to_usize()
        }
        PrimitiveType::I32 => {
            let src = src.get_i32();
            src.to_usize()
        }
        PrimitiveType::I64 => {
            let src = src.get_i64();
            src.to_usize()
        }
        PrimitiveType::U32 => {
            let src = src.get_u32();
            src.to_usize()
        }
        PrimitiveType::U64 => {
            let src = src.get_u64();
            src.to_usize()
        }
        PrimitiveType::I128 | PrimitiveType::U128 => {
            panic!("128-bit pointer width is not supported on this machine")
        }
    }
}

#[inline]
fn write<P>(
    context: impl AsContext,
    memory: &mem::MaybeUninit<Memory>,
    ty: GenericType,
    src: *const u8,
    dst: &mut mem::MaybeUninit<ValRaw>,
) -> ::wasmtime::Result<()>
where
    P: PointerWidth,
{
    match ty {
        GenericType::Primitive(ty) => match ty {
            PrimitiveType::Bool => {
                let ptr = src.cast::<bool>();
                let src = unsafe { ValRaw::i32((*ptr).into()) };
                dst.write(src);
                Ok(())
            }
            PrimitiveType::I32 => {
                let ptr = src.cast::<i32>();
                let src = unsafe { ValRaw::i32(*ptr) };
                dst.write(src);
                Ok(())
            }
            PrimitiveType::I64 => {
                let ptr = src.cast::<i64>();
                let src = unsafe { ValRaw::i64(*ptr) };
                dst.write(src);
                Ok(())
            }
            PrimitiveType::I128 => {
                let ptr = src.cast::<i128>();
                let src = unsafe { ValRaw::v128((*ptr).to_unsigned()) };
                dst.write(src);
                Ok(())
            }
            PrimitiveType::U32 => {
                let ptr = src.cast::<u32>();
                let src = unsafe { ValRaw::u32(*ptr) };
                dst.write(src);
                Ok(())
            }
            PrimitiveType::U64 => {
                let ptr = src.cast::<u64>();
                let src = unsafe { ValRaw::u64(*ptr) };
                dst.write(src);
                Ok(())
            }
            PrimitiveType::U128 => {
                let ptr = src.cast::<u128>();
                let src = unsafe { ValRaw::v128(*ptr) };
                dst.write(src);
                Ok(())
            }
        },
        GenericType::ConstPtr | GenericType::MutPtr => {
            // SAFETY: The memory instance is defined.
            let memory = unsafe { memory.assume_init_ref() };
            let base = memory.data_ptr(&context).expose_provenance();
            let len = memory.data_size(context);

            // Boundary check
            let host = read_native(P::PRIMITIVE, src);
            if host < base || host >= base.saturating_add(len) {
                return Err(Error::new(error!(
                    OutOfMemory,
                    "invalid host pointer conversion"
                )));
            }

            // Copy
            let guest = base.saturating_sub(host);
            let src = write_wasm(P::PRIMITIVE, guest)?;
            dst.write(src);
            Ok(())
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
fn write_wasm(ty: PrimitiveType, src: usize) -> ::wasmtime::Result<ValRaw> {
    match ty {
        PrimitiveType::Bool => Ok(ValRaw::i32((src != 0).into())),
        PrimitiveType::I32 => match src.try_to_i32() {
            Some(src) => Ok(ValRaw::i32(src)),
            None => Err(Error::new(error!(
                OutOfMemory,
                "host pointer beyond a 32-bit signed value: {src}"
            ))),
        },
        PrimitiveType::I64 => Ok(ValRaw::i64(i64::from_usize(src))),
        PrimitiveType::I128 => {
            Ok(ValRaw::v128(i128::from_usize(src).to_unsigned()))
        }
        PrimitiveType::U32 => match src.try_to_u32() {
            Some(src) => Ok(ValRaw::u32(src)),
            None => Err(Error::new(error!(
                OutOfMemory,
                "host pointer beyond a 32-bit unsigned value: {src}"
            ))),
        },
        PrimitiveType::U64 => Ok(ValRaw::u64(u64::from_usize(src))),
        PrimitiveType::U128 => Ok(ValRaw::v128(u128::from_usize(src))),
    }
}

const impl From<PrimitiveType> for ValType {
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
#[derive(Clone)]
pub struct WasmLinker<P, T = ()> {
    inner: Linker<T>,
    pointer_width: PhantomData<P>,
}

impl<P, T> fmt::Debug for WasmLinker<P, T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl<P, T> WasmLinker<P, T> {
    /// Creates a new [`WasmLinker`].
    #[inline]
    fn new(engine: &Engine) -> Self {
        Self {
            inner: Linker::new(engine),
            pointer_width: PhantomData,
        }
    }

    #[inline]
    pub(super) const fn as_ref(&self) -> &Linker<T> {
        &self.inner
    }
}

impl<P, T> runtime::Linker for WasmLinker<P, T>
where
    P: PointerWidth,
    T: 'static,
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

        let type_params = args
            .types()
            .iter()
            .map(|ty| ty.ty().to_primitive::<P>().into());

        let type_results = output
            .types()
            .iter()
            .map(|ty| ty.ty().to_primitive::<P>().into());

        let engine = self.inner.engine();
        let ty = FuncType::new(engine, type_params, type_results);

        let bar = func.bar();
        let func = AssertSync(
            move |mut caller: Caller<'_, T>,
                  slots: &mut [mem::MaybeUninit<ValRaw>]| {
                // Access to the memory
                let memory = get_memory(&mut caller, args.have_pointers());
                let context = caller.as_context_mut();

                // Load arguments
                let types = args.types();
                for (index, src) in slots.iter().enumerate().take(types.len()) {
                    let ty = types[index].ty();
                    let offset = types[index].offset();
                    // SAFETY: The argument buffer is filled.
                    let src = unsafe { src.assume_init_ref() };
                    let dst = unsafe { bar.as_mut_ptr().byte_add(offset) };
                    read::<P>(&context, &memory, ty, src, dst)?
                }

                // Lock memory layout
                let mlock = |f| {
                    mlock::<P, _, _>(&context, &memory, args.have_pointers(), f)
                };

                // Call
                mlock(|| f(bar.as_mut_ptr()));

                // Store outputs
                // NOTE: the linear memory is pinned
                let types = output.types();
                for (index, dst) in
                    slots.iter_mut().enumerate().take(types.len())
                {
                    let ty = types[index].ty();
                    let offset = types[index].offset();
                    // SAFETY: The output buffer is filled.
                    let src = unsafe { bar.as_ptr().byte_add(offset) };
                    write::<P>(&context, &memory, ty, src, dst)?
                }

                // Complete
                Ok(())
            },
        );

        // Link
        let module = "env"; // static
        // SAFETY: Valid type
        unsafe { self.inner.func_new_unchecked(module, name, ty, func)? };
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
        let params = params.map(|ty| ty.to_primitive::<P>().into());

        let results = F::Output::GENERIC;
        let results = results.map(|ty| ty.to_primitive::<P>().into());

        let engine = self.inner.engine();
        let ty = ::wasmtime::FuncType::new(engine, params, results);

        let func =
            move |mut caller: Caller<'_, T>,
                  slots: &mut [mem::MaybeUninit<ValRaw>]| {
                // Access to the memory
                let memory = get_memory(&mut caller, Args::HAVE_POINTERS);
                let context = caller.as_context_mut();

                // Load arguments
                let mut args = mem::MaybeUninit::<Args>::uninit();
                for (index, src) in slots.iter().enumerate().take(ARGS) {
                    let ty = Args::GENERIC[index];
                    let offset = Args::OFFSETS[index];
                    // SAFETY: The argument buffer is filled.
                    let src = unsafe { src.assume_init_ref() };
                    let dst = unsafe {
                        args.as_mut_ptr().cast::<u8>().byte_add(offset)
                    };
                    read::<P>(&context, &memory, ty, src, dst)?
                }

                // Lock memory layout
                let mlock = |f| {
                    mlock::<P, _, _>(&context, &memory, Args::HAVE_POINTERS, f)
                };

                // Call
                let args = unsafe { args.assume_init() };
                let output = mem::MaybeUninit::new(mlock(|| f.call(args)));

                // Store outputs
                // NOTE: the linear memory is pinned
                for (index, dst) in slots.iter_mut().enumerate().take(OUTPUT) {
                    let ty = F::Output::GENERIC[index];
                    let offset = F::Output::OFFSETS[index];
                    // SAFETY: The output buffer is filled.
                    let src = unsafe {
                        output.as_ptr().cast::<u8>().byte_add(offset)
                    };
                    write::<P>(&context, &memory, ty, src, dst)?
                }

                // Complete
                Ok(())
            };

        // Link
        let module = "env"; // static
        // SAFETY: Valid type
        unsafe { self.inner.func_new_unchecked(module, name, ty, func)? };
        Ok(())
    }
}

impl runtime::GenericLinker {
    /// Converts it to a `wasmtime` linker.
    pub(super) fn to_wasmtime<P, T>(
        &self,
        engine: &Engine,
    ) -> Result<WasmLinker<P, T>>
    where
        P: PointerWidth,
        T: 'static,
    {
        let runtime::GenericLinker { funcs } = self;

        // Link builtin externs
        let mut linker = WasmLinker::new(engine);
        crate::edma::link(&mut linker)?;

        // Convert functions
        for (name, func) in funcs {
            runtime::Linker::add_func_ref(&mut linker, name, func)?
        }

        // Complete
        Ok(linker)
    }
}
