extern crate alloc;

use alloc::{rc::Rc, string::String, sync::Arc, vec::Vec};
use core::{
    alloc::Layout, cell::UnsafeCell, ffi::c_void, fmt, marker::PhantomData,
    mem, pin::Pin,
};
use pin_project::{pin_project, pinned_drop};
use wasmer::{
    FromToNativeWasmType, Instance, Memory, MemoryType, Module, Pages, Store,
    TypedFunction,
};

use crate::{primitive::ShortPrimitive, result::Result, runtime};

use super::super::{
    abi::{GuestFutureLayout, GuestPoll},
    handle::GuestWorkHandle,
};

/// A global WebAssembly work module.
pub struct WasmWorkModule<T> {
    pub(super) engine: super::WasmerEngine,
    pub(super) module: Module,
    pub(super) linker: runtime::GenericLinker,
    pub(super) pointer_width: PhantomData<T>,
}

impl<T> Clone for WasmWorkModule<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            engine: self.engine.clone(),
            module: self.module.clone(),
            linker: self.linker.clone(),
            pointer_width: PhantomData,
        }
    }
}

impl<T> fmt::Debug for WasmWorkModule<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmWorkModule")
            .field("engine", &self.engine)
            .field("module", &self.module)
            .field("linker", &self.linker)
            .finish()
    }
}

impl<T> WasmWorkModule<T> {
    /// Creates a new [`WasmWorkTemplate`].
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display, level = tracing::Level::WARN),
    ))]
    #[inline]
    pub fn get(
        &self,
        namespace: String,
        name: String,
    ) -> Result<WasmWorkTemplate<T>> {
        Ok(WasmWorkTemplate(Arc::new(WasmWorkTemplateInner {
            name,
            namespace,
            module: self.clone(),
        })))
    }

    /// Lists all available [`super::super::Symbol`]s.
    #[cfg(feature = "regex")]
    pub fn symbols(
        &self,
    ) -> impl Iterator<Item = super::super::Symbol<String>> {
        let re = super::super::get_symbol_regex();
        self.module
            .exports()
            .filter(|symbol| {
                matches!(symbol.ty(), ::wasmer::ExternType::Function(_))
            })
            .filter_map(move |symbol| {
                let haystack = symbol.name();
                let captures = re.captures(haystack)?;
                let namespace = captures.get(1)?;
                let name = captures.get(2)?;
                let kind = captures.get(3)?;
                if kind.as_str() != "start" {
                    return None;
                }
                Some(super::super::Symbol {
                    namespace: namespace.as_str().into(),
                    name: name.as_str().into(),
                })
            })
    }
}

/// A global WebAssembly work template.
#[derive(Clone, Debug)]
struct WasmWorkTemplateInner<T> {
    name: String,
    namespace: String,
    module: WasmWorkModule<T>,
}

/// A global WebAssembly work template.
#[derive(Clone)]
pub struct WasmWorkTemplate<T>(Arc<WasmWorkTemplateInner<T>>);

impl<T> fmt::Debug for WasmWorkTemplate<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmWorkTemplate")
            .field("name", &self.0.name)
            .field("namespace", &self.0.namespace)
            .field("module", &self.0.module)
            .finish()
    }
}

impl<T> WasmWorkTemplate<T> {
    /// Creates a new [`WasmWorkPool`] on the current thread.
    #[inline]
    pub fn create_pool(&self) -> WasmWorkPool<T>
    where
        T: ShortPrimitive + FromToNativeWasmType,
    {
        WasmWorkPool {
            pointer_width: PhantomData,
            store: Default::default(),
            template: self.clone(),
        }
    }
}

impl WasmWorkTemplate<u32> {
    /// Creates a new [`WasmWorkPool`] from a `wasm32` module.
    #[inline]
    pub fn create_pool_wasm32(&self) -> WasmWorkPool<u32> {
        self.create_pool()
    }
}

impl WasmWorkTemplate<u64> {
    /// Creates a new [`WasmWorkPool`] from a `wasm64` module.
    #[inline]
    pub fn create_pool_wasm64(&self) -> WasmWorkPool<u64> {
        self.create_pool()
    }
}

impl<T> WasmWorkTemplate<T>
where
    T: ShortPrimitive + FromToNativeWasmType + runtime::PointerWidth,
{
    /// Creates a new [`WasmWork`].
    pub fn instantiate(&self) -> Result<WasmWork<T>> {
        let engine = &self.0.module.engine.engine;
        let mut store = Store::new(engine.clone());
        let module = &self.0.module.module;

        // Import
        let linker = self.0.module.linker.to_wasmer::<T>(&mut store)?;
        let (env, mut imports) = linker.into_inner();

        // TODO: Use parameters from outer scope
        let min_pages = Pages(4096); // 256 MiB = 64 KiB wasm page * 4K
        let max_pages = Some(min_pages); // pin
        let shared = false; // single-thread

        // Pin memory
        let memory_type = MemoryType::new(min_pages, max_pages, shared);
        let memory = Memory::new(&mut store, memory_type)?;

        let ns = "env";
        let name = "memory";
        imports.define(ns, name, memory);

        // Instantiate
        let instance = Instance::new(&mut store, module, &imports)?;

        // Load the memory
        let exports = &instance.exports;
        let memory = exports
            .get_memory("memory")
            .expect("missing `memory` export")
            .clone();
        env.as_mut(&mut store).set_memory(memory.clone());

        // Allocate a temporary `memory layout` space
        let symbol_name = "wasm-direct::alloc::alloc";
        let func: TypedFunction<(T, T), T> =
            exports.get_typed_function(&store, symbol_name)?;

        let guest_layout = Layout::new::<GuestFutureLayout<T>>();
        let layout_ptr = func.call(
            &mut store,
            unsafe { T::from_usize_unchecked(guest_layout.size()) },
            unsafe { T::from_usize_unchecked(guest_layout.align()) },
        )?;

        // Allocate
        let namespace = &self.0.namespace;
        let name = &self.0.name;
        let kind = "alloc";
        let symbol_name = super::super::get_symbol(namespace, name, kind);
        let func: TypedFunction<T, T> =
            exports.get_typed_function(&store, &symbol_name)?;

        let ptr = func.call(&mut store, layout_ptr)?;
        let layout = unsafe {
            let view = memory.view(&store);
            let base = view.data_ptr();
            let ptr = base
                .byte_add(layout_ptr.to_usize())
                .cast::<GuestFutureLayout<T>>();
            (*ptr).to_native()
        };

        // Deallocate the temporary `memory layout` space
        let symbol_name = "wasm-direct::alloc::dealloc";
        let func: TypedFunction<(T, T, T), ()> =
            exports.get_typed_function(&store, symbol_name)?;

        func.call(
            &mut store,
            layout_ptr,
            unsafe { T::from_usize_unchecked(guest_layout.size()) },
            unsafe { T::from_usize_unchecked(guest_layout.align()) },
        )?;

        // Construct a vtable
        let vtable = WasmVTable {
            start: {
                let kind = "start";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                exports.get_typed_function(&store, &symbol_name)?
            },
            poll: {
                let kind = "poll";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                exports.get_typed_function(&store, &symbol_name)?
            },
            drop: {
                let kind = "drop";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                exports.get_typed_function(&store, &symbol_name)?
            },
            dealloc: {
                let kind = "dealloc";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                exports.get_typed_function(&store, &symbol_name)?
            },
        };

        // Complete
        Ok(WasmWork {
            memory,
            ptr,
            state: GuestPoll::Ready,
            store,
            layout,
            vtable,
        })
    }
}

#[derive(Default)]
struct WasmWorkStore<T>
where
    T: ShortPrimitive + FromToNativeWasmType,
{
    works: Vec<WasmWork<T>>,
}

/// A thread-local WebAssembly work pool.
pub struct WasmWorkPool<T>
where
    T: ShortPrimitive + FromToNativeWasmType,
{
    pointer_width: PhantomData<T>,
    store: Rc<UnsafeCell<WasmWorkStore<T>>>,
    template: WasmWorkTemplate<T>,
}

impl<T> WasmWorkPool<T>
where
    T: ShortPrimitive + FromToNativeWasmType + runtime::PointerWidth,
{
    /// Creates a new thread-local [`WasmWorkInstance`].
    pub fn instantiate(&mut self) -> Result<WasmWorkInstance<T>> {
        // SAFETY: The store is thread-local.
        let store = unsafe { self.store.as_mut_unchecked() };
        let work = match store.works.pop() {
            // Dequeue
            Some(work) => work,
            // Generate
            None => self.template.instantiate()?,
        };

        // Complete
        Ok(WasmWorkInstance {
            work: mem::MaybeUninit::new(work),
            store: self.store.clone(),
        })
    }
}

#[derive(Clone)]
struct WasmVTable<T> {
    start: TypedFunction<T, u32>,
    poll: TypedFunction<T, u32>,
    drop: TypedFunction<T, ()>,
    dealloc: TypedFunction<T, ()>,
}

/// A WebAssembly work instance.
pub struct WasmWork<T>
where
    T: ShortPrimitive + FromToNativeWasmType,
{
    memory: Memory,
    ptr: T,
    state: GuestPoll,
    store: Store,
    layout: GuestFutureLayout,
    vtable: WasmVTable<T>,
}

impl<T> WasmWork<T>
where
    T: ShortPrimitive + FromToNativeWasmType,
{
    #[inline]
    fn abort(&mut self) {
        if matches!(self.state, GuestPoll::Pending) {
            let store = &mut self.store;
            mem::drop(self.vtable.drop.call(store, self.ptr));
            self.state = GuestPoll::Pending
        }
    }

    #[inline]
    fn ptr(&self) -> *mut c_void {
        let base = self.memory.view(&self.store).data_ptr();
        unsafe { base.byte_add(self.ptr.to_usize()).cast::<c_void>() }
    }
}

impl<T> GuestWorkHandle for WasmWork<T>
where
    T: ShortPrimitive + FromToNativeWasmType,
{
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        &self.layout
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        unsafe { self.layout.params_unchecked(self.ptr()) }
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        unsafe { self.layout.ret_unchecked(self.ptr()) }
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        let store = &mut self.store;
        self.state = match self.vtable.start.call(store, self.ptr) {
            Ok(state) => state.into(),
            Err(error) => {
                cfg_select! {
                    feature = "tracing" => ::tracing::warn!(
                        "failed to start a wasm work: {error}"
                    ),
                    _ => crate::error::unsaid_error(error),
                }

                unsafe {
                    let ptr = self.layout.ret_unchecked(self.ptr());
                    super::super::handle::write_err_unchecked(ptr)
                }
                GuestPoll::Ready
            }
        };
        self.state
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        // Do nothing if the work is complete.
        if matches!(self.state, GuestPoll::Ready) {
            return GuestPoll::Ready;
        }

        let store = &mut self.store;
        self.state = match self.vtable.poll.call(store, self.ptr) {
            Ok(state) => state.into(),
            Err(error) => {
                cfg_select! {
                    feature = "tracing" => ::tracing::warn!(
                        "failed to poll a wasm work: {error}"
                    ),
                    _ => crate::error::unsaid_error(error),
                }

                unsafe {
                    let ptr = self.layout.ret_unchecked(self.ptr());
                    super::super::handle::write_err_unchecked(ptr)
                }
                GuestPoll::Ready
            }
        };
        self.state
    }
}

impl<T> Drop for WasmWork<T>
where
    T: ShortPrimitive + FromToNativeWasmType,
{
    #[inline]
    fn drop(&mut self) {
        // Abort
        self.abort();

        // Dealloc
        let store = &mut self.store;
        mem::drop(self.vtable.dealloc.call(store, self.ptr));
    }
}

/// A thread-local WebAssembly work instance.
#[pin_project(PinnedDrop)]
pub struct WasmWorkInstance<T>
where
    T: ShortPrimitive + FromToNativeWasmType,
{
    work: mem::MaybeUninit<WasmWork<T>>,
    store: Rc<UnsafeCell<WasmWorkStore<T>>>,
}

impl<T> GuestWorkHandle for WasmWorkInstance<T>
where
    T: ShortPrimitive + FromToNativeWasmType,
{
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        let work = unsafe { self.work.assume_init_ref() };
        work.layout()
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        let work = unsafe { self.work.assume_init_mut() };
        work.params()
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        let work = unsafe { self.work.assume_init_ref() };
        work.ret()
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        let work = unsafe { self.work.assume_init_mut() };
        work.start()
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        let work = unsafe { self.work.assume_init_mut() };
        work.poll()
    }
}

#[pinned_drop]
impl<T> PinnedDrop for WasmWorkInstance<T>
where
    T: ShortPrimitive + FromToNativeWasmType,
{
    #[inline]
    fn drop(self: Pin<&mut Self>) {
        // Abort
        let this = self.project();
        let mut work = unsafe { this.work.assume_init_read() };
        work.abort();

        // Enqueue
        // SAFETY: The store is thread-local.
        let store = unsafe { this.store.as_mut_unchecked() };
        store.works.push(work)
    }
}
