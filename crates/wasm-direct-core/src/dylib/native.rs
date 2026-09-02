extern crate alloc;

use alloc::{rc::Rc, string::String, sync::Arc, vec::Vec};
use core::{cell::UnsafeCell, ffi::c_void, fmt, mem, pin::Pin, ptr};

use libloading::os::unix::Library;
use pin_project::{pin_project, pinned_drop};

use super::{
    abi::{GuestFutureLayout, GuestPoll},
    handle::GuestWorkHandle,
};
use crate::{
    error::{bail, error},
    path::Path,
    result::Result,
};

/// A global native work module.
#[derive(Clone)]
pub struct NativeWorkModule {
    lib: Arc<Library>,
    #[cfg(all(feature = "builtins-fs", feature = "object"))]
    path: Arc<crate::path::PathBuf>,
}

impl fmt::Debug for NativeWorkModule {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.lib.fmt(f)
    }
}

impl NativeWorkModule {
    /// Creates a new [`NativeWorkModule`] with given file.
    ///
    /// # Safety
    ///
    /// When a library is loaded, initialization routines contained within it
    /// are executed. For the purposes of safety, the execution of these
    /// routines is conceptually the same calling an unknown foreign
    /// function and may impose arbitrary requirements on the caller for the
    /// call to be sound.
    ///
    /// Additionally, the callers of this function must also ensure that
    /// execution of the termination routines contained within the library
    /// is safe as well. These routines can run when the library is
    /// unloaded.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display, level = tracing::Level::WARN),
    ))]
    pub unsafe fn new(path: &Path) -> Result<Self> {
        let lib = match unsafe { Library::new(&**path) } {
            Ok(lib) => Arc::new(lib),
            Err(error) => {
                bail!(InvalidData, "invalid native module: {error:?}")
            }
        };
        Ok(Self {
            lib,
            #[cfg(all(feature = "builtins-fs", feature = "object"))]
            path: Arc::new(path.to_path_buf()),
        })
    }

    /// Creates a new [`NativeWorkTemplate`].
    ///
    /// # Safety
    ///
    /// Users of this API must specify the correct type of the functions loaded.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub unsafe fn get(
        &self,
        namespace: String,
        name: String,
    ) -> Result<NativeWorkTemplate> {
        #[cfg_attr(feature = "tracing", ::tracing::instrument(
            level = tracing::Level::INFO,
            skip(lib, namespace, name),
            err(Display, level = tracing::Level::DEBUG),
        ))]
        unsafe fn get_symbol(
            lib: &Library,
            namespace: &str,
            name: &str,
            kind: &str,
        ) -> Result<*const c_void> {
            let symbol_name = super::get_symbol(namespace, name, kind);
            match unsafe { lib.get::<*const ()>(&symbol_name) } {
                Ok(symbol) => Ok(symbol.into_raw() as *const c_void),
                Err(error) => Err(error!(
                    InvalidData,
                    "invalid {kind:?} symbol: {error:?}"
                )),
            }
        }

        #[allow(clippy::missing_transmute_annotations)]
        let vtable = NativeWorkVTable {
            alloc: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "alloc",
                )?)
            },
            start: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "start",
                )?)
            },
            poll: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "poll",
                )?)
            },
            drop: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "drop",
                )?)
            },
            dealloc: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "dealloc",
                )?)
            },
            manifest_ptr: unsafe {
                match get_symbol(&self.lib, &namespace, &name, "manifest-ptr") {
                    Ok(f) => Some(mem::transmute(f)),
                    Err(_) => None,
                }
            },
            manifest_len: unsafe {
                match get_symbol(&self.lib, &namespace, &name, "manifest-len") {
                    Ok(f) => Some(mem::transmute(f)),
                    Err(_) => None,
                }
            },
        };

        Ok(NativeWorkTemplate(Arc::new(NativeWorkTemplateInner {
            name,
            namespace,
            module: self.clone(),
            vtable,
        })))
    }

    /// Lists all available [`super::Symbol`]s.
    #[cfg(all(feature = "builtins-fs", feature = "object", feature = "regex"))]
    pub async fn symbols(&self) -> Result<Vec<super::Symbol<String>>> {
        use object::{File, Object, ObjectSymbol, SymbolKind};

        let data = crate::fs::read(&self.path).await?;
        let file = File::parse(data.as_slice())?;
        let re = super::get_symbol_regex();
        Ok(file
            .dynamic_symbols()
            .filter(|symbol| matches!(symbol.kind(), SymbolKind::Text))
            .filter_map(|symbol| {
                let haystack = symbol.name().ok()?;
                let captures = re.captures(haystack)?;
                let namespace = captures.get(1)?;
                let name = captures.get(2)?;
                let kind = captures.get(3)?;
                if kind.as_str() != "start" {
                    return None;
                }
                Some(super::Symbol {
                    namespace: namespace.as_str().into(),
                    name: name.as_str().into(),
                })
            })
            .collect())
    }
}

#[derive(Copy, Clone)]
struct NativeWorkVTable {
    alloc:
        extern "C" fn(*mut mem::MaybeUninit<GuestFutureLayout>) -> *mut c_void,
    start: extern "C" fn(*mut c_void) -> GuestPoll,
    poll: extern "C" fn(*mut c_void) -> GuestPoll,
    drop: extern "C" fn(*mut c_void),
    dealloc: extern "C" fn(*mut c_void),
    manifest_ptr: Option<extern "C" fn() -> *const u8>,
    manifest_len: Option<extern "C" fn() -> usize>,
}

#[derive(Clone)]
struct NativeWorkTemplateInner {
    name: String,
    namespace: String,
    #[allow(dead_code)]
    module: NativeWorkModule, // a lifetime holder
    vtable: NativeWorkVTable,
}

/// A global native work template.
#[derive(Clone)]
pub struct NativeWorkTemplate(Arc<NativeWorkTemplateInner>);

impl fmt::Debug for NativeWorkTemplate {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeWorkTemplate")
            .field("name", &self.0.name)
            .field("namespace", &self.0.namespace)
            .field("module", &self.0.module)
            .finish()
    }
}

impl NativeWorkTemplate {
    /// Creates a new [`NativeWorkPool`] on the current thread.
    #[inline]
    pub fn create_pool(&self) -> NativeWorkPool {
        NativeWorkPool {
            store: Default::default(),
            template: self.clone(),
        }
    }

    /// Creates a new [`NativeWork`].
    ///
    /// Answers a `Result` because the guest's allocator answers a null
    /// pointer where it has nothing to lend, and a null that is stored
    /// rather than read here reaches the host as an ordinary pointer and
    /// faults inside `dealloc`. The sibling engines already answer a
    /// `Result` here for the same reason.
    ///
    /// The layout is read only after the pointer is known to be real. A
    /// refusing allocator writes nothing into it, so reading it first would
    /// be reading what is never written.
    pub fn instantiate(&self) -> Result<NativeWork> {
        let vtable = self.0.vtable;

        // Allocate
        let mut layout = mem::MaybeUninit::uninit();
        let ptr = (vtable.alloc)(&mut layout);
        if ptr.is_null() {
            bail!(OutOfMemory, "the guest allocator lent no work state")
        }

        // SAFETY: the allocator wrote the layout on the path that answers a
        // pointer that is not null, and the null path returned above.
        let layout = unsafe { layout.assume_init() };

        // Complete
        Ok(NativeWork {
            ptr,
            state: GuestPoll::Ready,
            layout,
            vtable,
            module: self.0.module.clone(),
        })
    }
}

#[derive(Default)]
struct NativeWorkStore {
    works: Vec<NativeWork>,
}

/// A thread-local native work pool.
pub struct NativeWorkPool {
    store: Rc<UnsafeCell<NativeWorkStore>>,
    template: NativeWorkTemplate,
}

impl NativeWorkPool {
    /// Creates a new thread-local [`NativeWorkInstance`].
    ///
    /// Answers a `Result` because a pool that has nothing queued reaches the
    /// guest's allocator, and that allocator has a refusal to answer.
    pub fn instantiate(&mut self) -> Result<NativeWorkInstance> {
        // SAFETY: The store is thread-local.
        let store = unsafe { self.store.as_mut_unchecked() };
        let work = match store.works.pop() {
            // Dequeue
            Some(work) => work,
            // Generate
            None => self.template.instantiate()?,
        };

        // Complete
        Ok(NativeWorkInstance {
            work: mem::MaybeUninit::new(work),
            store: self.store.clone(),
        })
    }
}

/// A native work instance.
pub struct NativeWork {
    ptr: *mut c_void,
    state: GuestPoll,
    layout: GuestFutureLayout,
    vtable: NativeWorkVTable,
    #[allow(dead_code)]
    module: NativeWorkModule, // a lifetime holder
}

impl NativeWork {
    #[inline]
    fn abort(&mut self) {
        if matches!(self.state, GuestPoll::Pending) {
            (self.vtable.drop)(self.ptr);
            self.state = GuestPoll::Pending
        }
    }
}

impl GuestWorkHandle for NativeWork {
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        &self.layout
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        unsafe { self.layout.params_unchecked(self.ptr) }
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        unsafe { self.layout.ret_unchecked(self.ptr) }
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        self.state = (self.vtable.start)(self.ptr);
        self.state
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        // Do nothing if the work is already completed.
        if matches!(self.state, GuestPoll::Ready) {
            return GuestPoll::Ready;
        }

        let f = || (self.vtable.poll)(self.ptr);
        self.state = match crate::panic::try_catch_unwind(f) {
            Some(poll) => poll,
            None => GuestPoll::Trap,
        };
        self.state
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        match self.vtable.manifest_ptr {
            Some(f) => f(),
            None => ptr::null(),
        }
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        match self.vtable.manifest_len {
            Some(f) => f(),
            None => 0,
        }
    }
}

impl Drop for NativeWork {
    #[inline]
    fn drop(&mut self) {
        // Abort
        self.abort();

        // Dealloc
        (self.vtable.dealloc)(self.ptr)
    }
}

/// A thread-local native work instance.
#[pin_project(PinnedDrop)]
pub struct NativeWorkInstance {
    work: mem::MaybeUninit<NativeWork>,
    store: Rc<UnsafeCell<NativeWorkStore>>,
}

impl GuestWorkHandle for NativeWorkInstance {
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
        // Do nothing if the work is already completed.
        let work = unsafe { self.work.assume_init_mut() };
        work.poll()
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        // Do nothing if the work is already completed.
        let work = unsafe { self.work.assume_init_mut() };
        work.manifest_ptr()
    }
}

#[pinned_drop]
impl PinnedDrop for NativeWorkInstance {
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
