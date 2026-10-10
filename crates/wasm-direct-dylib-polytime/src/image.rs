//! The works of a native image, opened as a library or loaded in memory.
//!
//! Both compiled lanes enter the same image ABI: every work publishes its
//! `alloc`, `start`, `poll`, `drop`, `dealloc` and manifest entry points, and
//! the image publishes its two heap entries. The ahead-of-time lane keeps the
//! image as a shared object and the loader of this process opens it; the
//! just-in-time lane holds the image `polytime-backend-jit` loaded into this
//! process's memory, and reads every entry point off the symbol table that
//! backend answered. Everything a host does with a work is the same on both,
//! so the three types here carry either form under one name.

extern crate alloc;
extern crate std;

use alloc::{collections::BTreeMap, string::String, sync::Arc};
use core::{any::Any, ffi::c_void, mem};

use wasm_direct_core::{
    dylib::{
        abi::{GuestFutureLayout, GuestPoll},
        get_symbol,
        handle::GuestWorkHandle,
        native::{NativeWork, NativeWorkModule, NativeWorkTemplate, Reserved},
    },
    error::bail,
    result::Result,
};

/// One image, opened by the loader or loaded by the just-in-time form.
#[derive(Clone)]
pub(crate) enum Module {
    /// A shared object the loader of this process opened.
    Library(NativeWorkModule),
    /// Code `polytime-backend-jit` laid into this process's memory.
    Memory(Memory),
}

/// An image loaded in memory, and the symbols it defines.
#[derive(Clone)]
pub(crate) struct Memory {
    /// Every symbol of the image by name, at its address in this process.
    symbols: Arc<BTreeMap<String, usize>>,
    /// The mapping every address above stands in, kept standing.
    _image: Arc<dyn Any + Send + Sync>,
}

impl Memory {
    /// Holds one image the just-in-time form loaded.
    pub(crate) fn new(
        symbols: BTreeMap<String, usize>,
        image: Arc<dyn Any + Send + Sync>,
    ) -> Self {
        Self {
            symbols: Arc::new(symbols),
            _image: image,
        }
    }

    /// Answers where one symbol of the image stands.
    fn symbol(&self, name: &str) -> Result<usize> {
        match self.symbols.get(name) {
            Some(&address) => Ok(address),
            None => bail!(InvalidData, "the loaded image defines no {name}"),
        }
    }
}

/// The entry points one work publishes.
#[derive(Copy, Clone)]
pub(crate) struct Entries {
    alloc: Allocating,
    start: Polling,
    poll: Polling,
    drop: Releasing,
    dealloc: Releasing,
    manifest_ptr: Option<ManifestPointer>,
    manifest_len: Option<ManifestLength>,
}

/// The entry that reserves one work's state.
type Allocating =
    extern "C" fn(*mut mem::MaybeUninit<GuestFutureLayout>) -> *mut c_void;

/// The entry that starts or polls one work.
type Polling = extern "C" fn(*mut c_void) -> GuestPoll;

/// The entry that drops or frees one work's state.
type Releasing = extern "C" fn(*mut c_void);

/// The entry that answers where a work's manifest begins.
type ManifestPointer = extern "C" fn() -> *const u8;

/// The entry that answers how long a work's manifest is.
type ManifestLength = extern "C" fn() -> usize;

impl Module {
    /// Answers one work of this image by its namespace and name.
    ///
    /// # Safety
    ///
    /// Every symbol the image publishes under the work's names carries the
    /// work ABI.
    pub(crate) unsafe fn get(
        &self,
        namespace: String,
        name: String,
    ) -> Result<Template> {
        match self {
            Self::Library(module) => {
                // SAFETY: forwarded to this caller.
                unsafe { module.get(namespace, name) }.map(Template::Library)
            }
            Self::Memory(memory) => {
                let at = |kind: &str| {
                    memory.symbol(&get_symbol(&namespace, &name, kind))
                };
                let manifest = |kind: &str| {
                    memory
                        .symbols
                        .get(&get_symbol(&namespace, &name, kind))
                        .copied()
                };
                // SAFETY: every address is a function of the image this
                // caller vouches carries the work ABI.
                let entries = unsafe {
                    Entries {
                        alloc: mem::transmute::<usize, Allocating>(at(
                            "alloc",
                        )?),
                        start: mem::transmute::<usize, Polling>(at("start")?),
                        poll: mem::transmute::<usize, Polling>(at("poll")?),
                        drop: mem::transmute::<usize, Releasing>(at("drop")?),
                        dealloc: mem::transmute::<usize, Releasing>(at(
                            "dealloc",
                        )?),
                        manifest_ptr: manifest("manifest-ptr").map(|address| {
                            mem::transmute::<usize, ManifestPointer>(address)
                        }),
                        manifest_len: manifest("manifest-len").map(|address| {
                            mem::transmute::<usize, ManifestLength>(address)
                        }),
                    }
                };
                Ok(Template::Memory {
                    entries,
                    memory: memory.clone(),
                    reserved: None,
                })
            }
        }
    }
}

/// One work of an image, ready to be cut.
#[derive(Clone)]
pub(crate) enum Template {
    /// A work of a shared object.
    Library(NativeWorkTemplate),
    /// A work of an image loaded in memory.
    Memory {
        entries: Entries,
        memory: Memory,
        reserved: Option<Reserved>,
    },
}

impl Template {
    /// Answers this template kept standing over one reservation.
    #[must_use]
    pub(crate) fn holding(self, held: Reserved) -> Self {
        match self {
            Self::Library(template) => Self::Library(template.holding(held)),
            Self::Memory {
                entries, memory, ..
            } => Self::Memory {
                entries,
                memory,
                reserved: Some(held),
            },
        }
    }

    /// Cuts one work of this template.
    pub(crate) fn instantiate(&self) -> Result<Work> {
        match self {
            Self::Library(template) => {
                template.instantiate().map(Work::Library)
            }
            Self::Memory {
                entries,
                memory,
                reserved,
            } => {
                let mut layout = mem::MaybeUninit::uninit();
                let ptr = (entries.alloc)(&mut layout);
                if ptr.is_null() {
                    bail!(OutOfMemory, "the guest allocator lent no work state")
                }
                // SAFETY: the allocator writes the layout on every path that
                // answers a live pointer, and the path that answers null
                // returned above.
                let layout = unsafe { layout.assume_init() };
                Ok(Work::Memory {
                    ptr,
                    state: GuestPoll::Ready,
                    layout,
                    entries: *entries,
                    memory: memory.clone(),
                    _reserved: reserved.clone(),
                })
            }
        }
    }
}

/// One work cut from an image.
pub(crate) enum Work {
    /// A work of a shared object.
    Library(NativeWork),
    /// A work of an image loaded in memory.
    Memory {
        ptr: *mut c_void,
        state: GuestPoll,
        layout: GuestFutureLayout,
        entries: Entries,
        memory: Memory,
        _reserved: Option<Reserved>,
    },
}

impl Work {
    /// Answers one entry the image publishes, and the image that keeps it
    /// standing.
    ///
    /// # Safety
    ///
    /// `T` matches the ABI of the symbol named.
    pub(crate) unsafe fn image_symbol<T: Copy>(
        &self,
        name: &[u8],
    ) -> Result<(T, Module)> {
        match self {
            Self::Library(work) => {
                // SAFETY: forwarded to this caller.
                unsafe { work.image_symbol::<T>(name) }
                    .map(|(symbol, module)| (symbol, Module::Library(module)))
            }
            Self::Memory { memory, .. } => {
                let Ok(name) = core::str::from_utf8(name) else {
                    bail!(InvalidData, "an image entry name reads as no text")
                };
                let address = memory.symbol(name)?;
                if mem::size_of::<T>() != mem::size_of::<usize>() {
                    bail!(InvalidInput, "an image entry is read as no pointer")
                }
                // SAFETY: `T` is a pointer-sized function type this caller
                // vouches for, and the address is the symbol's.
                let symbol =
                    unsafe { mem::transmute_copy::<usize, T>(&address) };
                Ok((symbol, Module::Memory(memory.clone())))
            }
        }
    }
}

impl GuestWorkHandle for Work {
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        match self {
            Self::Library(work) => work.layout(),
            Self::Memory { layout, .. } => layout,
        }
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        match self {
            Self::Library(work) => work.params(),
            // SAFETY: the layout is the one the guest's allocator wrote for
            // this state block.
            Self::Memory { ptr, layout, .. } => unsafe {
                layout.params_unchecked(*ptr)
            },
        }
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        match self {
            Self::Library(work) => work.ret(),
            // SAFETY: as for the parameters.
            Self::Memory { ptr, layout, .. } => unsafe {
                layout.ret_unchecked(*ptr)
            },
        }
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        match self {
            Self::Library(work) => work.start(),
            Self::Memory {
                ptr,
                state,
                entries,
                ..
            } => {
                *state = (entries.start)(*ptr);
                *state
            }
        }
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        match self {
            Self::Library(work) => work.poll(),
            Self::Memory {
                ptr,
                state,
                entries,
                ..
            } => {
                if matches!(state, GuestPoll::Ready) {
                    return GuestPoll::Ready;
                }
                let (poll, at) = (entries.poll, *ptr);
                *state =
                    ::wasm_direct_core::panic::try_catch_unwind(|| poll(at))
                        .unwrap_or(GuestPoll::Trap);
                *state
            }
        }
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        match self {
            Self::Library(work) => work.manifest_ptr(),
            Self::Memory { entries, .. } => {
                entries.manifest_ptr.map_or(core::ptr::null(), |f| f())
            }
        }
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        match self {
            Self::Library(work) => work.manifest_len(),
            Self::Memory { entries, .. } => {
                entries.manifest_len.map_or(0, |f| f())
            }
        }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        if let Self::Memory {
            ptr,
            state,
            entries,
            ..
        } = self
        {
            if matches!(state, GuestPoll::Pending) {
                (entries.drop)(*ptr);
            }
            (entries.dealloc)(*ptr);
        }
    }
}
