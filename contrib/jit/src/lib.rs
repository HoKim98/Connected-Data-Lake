//! A Cranelift-backed JIT that emits one function, maps it executable and
//! publishes it to the platform unwinder and to a debugger.
//!
//! The emitted function is the smallest one that still exercises every step:
//! an `i32` addition. What the crate is for is the machinery around it. The
//! [`unwind`] registry publishes the System V frame descriptions so an unwind
//! can pass back through a JIT-emitted frame, and the GDB JIT interface below
//! names the mapped code so a backtrace resolves it to a symbol rather than
//! to a bare address.
#![feature(const_trait_impl)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

extern crate wasm_direct_core;

#[cfg(feature = "unwind")]
mod unwind;

use cranelift_codegen::{
    control::ControlPlane,
    ir::{AbiParam, InstBuilder, types},
    isa,
    settings::{self, Configurable},
};
use wasm_direct_core::{
    error::{bail, error},
    result::Result,
};

#[cfg(feature = "bench")]
unsafe extern "C" {
    /// The addition the benchmark compares the emitted one against.
    ///
    /// The reference is reached through C linkage rather than called
    /// directly, so the comparison pays the same indirect-call cost the
    /// JIT-emitted function pays and measures the emission rather than the
    /// call around it.
    unsafe fn native_add_c(a: i32, b: i32) -> i32;
}

#[cfg(feature = "bench")]
mod __impl {
    /// Defines the symbol the `extern` block above imports.
    ///
    /// The addition wraps because `iadd` carries no overflow check, so the
    /// reference has to wrap too for the two to answer alike on the
    /// `i32::MAX` inputs the benchmark uses.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn native_add_c(a: i32, b: i32) -> i32 {
        a.wrapping_add(b)
    }
}

/// Calls the reference addition through the same ABI the emitted one uses.
///
/// # Safety
///
/// Every pair of arguments is accepted; the `unsafe` is the ABI's, not this
/// body's.
#[cfg(feature = "bench")]
unsafe extern "C-unwind" fn native_add(a: i32, b: i32) -> i32 {
    // SAFETY: `native_add_c` is defined in this crate, reads no memory and
    // touches no global state, so any pair of arguments is accepted.
    unsafe { native_add_c(a, b) }
}

/// The ABI every addition in this crate is reached through.
///
/// `C-unwind` rather than `C`: an unwind starting below a JIT-emitted frame
/// has to pass back out through it, and a plain `C` boundary would abort
/// instead of letting it. That requirement is the whole reason [`unwind`]
/// exists.
#[cfg(feature = "std")]
type AddFn = unsafe extern "C-unwind" fn(i32, i32) -> i32;

/// Emits an `i32` addition, maps it executable and calls it.
///
/// # Errors
///
/// Answers whatever the host ISA lookup, the Cranelift compilation, the
/// executable mapping, the frame registration or the debugger registration
/// refuses with. Nothing here panics: a refusal at any step is answered as a
/// value.
///
/// Both registrations are bound after the mapping they describe and so are
/// dropped before it, which withdraws them while the code they name is still
/// mapped.
pub fn translate() -> Result<()> {
    let isa = host_isa()?;

    let mut ctx = ::cranelift_codegen::Context::new();
    let mut func_ctx = ::cranelift_frontend::FunctionBuilderContext::new();

    ctx.clear();
    ctx.func.signature.params.push(AbiParam::new(types::I32));
    ctx.func.signature.params.push(AbiParam::new(types::I32));
    ctx.func.signature.returns.push(AbiParam::new(types::I32));

    build_add(&mut ctx, &mut func_ctx)?;
    #[cfg(feature = "tracing")]
    ::tracing::debug!("generated IR:\n{}", &ctx.func);

    let mut ctrl_plane = ControlPlane::default();
    let compiled_code = ctx
        .compile(&*isa, &mut ctrl_plane)
        .map_err(|error| error!(Other, "failed to compile: {}", error.inner))?;

    #[cfg(feature = "unwind")]
    let unwind_info = system_v_unwind_info(&*isa, compiled_code)?;

    let code_bytes = compiled_code.code_buffer();
    let code_len = code_bytes.len();
    #[cfg(feature = "tracing")]
    ::tracing::debug!("machine code is {code_len} bytes");

    #[cfg(feature = "std")]
    {
        /// The name the emitted function is published to a debugger under.
        const FUNCTION_NAME: &str = "jit_add";

        let mut mmap = ::memmap2::MmapOptions::new()
            .len(code_len)
            .map_anon()
            .map_err(|error| {
            error!(Other, "failed to map {code_len} anonymous bytes: {error}")
        })?;
        mmap.copy_from_slice(code_bytes);
        let mmap_exec = mmap.make_exec().map_err(|error| {
            error!(Other, "failed to make the mapping executable: {error}")
        })?;

        let entry = mmap_exec.as_ptr();
        let entry_address = u64::try_from(entry.addr()).map_err(|error| {
            error!(Other, "the mapped address exceeds 64 bits: {error}")
        })?;
        let code_size = u64::try_from(code_len).map_err(|error| {
            error!(Other, "the code size exceeds 64 bits: {error}")
        })?;

        #[cfg(feature = "unwind")]
        let _frames = register_frames(&*isa, &unwind_info, entry_address)?;

        let _symbol =
            gdb::JitRegistration::new(FUNCTION_NAME, entry_address, code_size)?;
        install_panic_hook();

        // SAFETY: `mmap_exec` maps exactly the bytes Cranelift emitted for a
        // function of this signature, the mapping carries execute permission,
        // and it outlives every call made below.
        let sum_fn: AddFn = unsafe { ::core::mem::transmute(entry) };

        let a = i32::MAX;
        let b = i32::MAX;
        // SAFETY: the emitted body reads its two arguments and nothing else,
        // and the code it lives in is mapped for the whole of this call.
        let result = unsafe { sum_fn(a, b) };
        if result != a.wrapping_add(b) {
            bail!(
                Other,
                "the emitted body answered {result} where {a} + {b} wraps to \
                 {}",
                a.wrapping_add(b)
            )
        }
        #[cfg(feature = "tracing")]
        ::tracing::info!("{a} + {b} = {result}");

        #[cfg(feature = "bench")]
        benchmark(sum_fn, result);
    }

    Ok(())
}

/// Builds an ISA for the machine this build runs on.
///
/// `is_pic` and `unwind_info` are both on. The emitted code is mapped at an
/// address no loader chose, and the frame descriptions
/// [`register_frames`] publishes exist only where the ISA carries the ask.
///
/// # Errors
///
/// Answers [`ErrorKind::Unsupported`] when Cranelift carries no backend for
/// the host triple, and [`ErrorKind::InvalidInput`] when a flag it does carry
/// refuses the value set here.
///
/// [`ErrorKind::InvalidInput`]: wasm_direct_core::error::ErrorKind::InvalidInput
/// [`ErrorKind::Unsupported`]: wasm_direct_core::error::ErrorKind::Unsupported
fn host_isa() -> Result<isa::OwnedTargetIsa> {
    let mut flag_builder = settings::builder();
    let mut set = |name: &str, value: &str| {
        flag_builder.set(name, value).map_err(|error| {
            error!(InvalidInput, "flag `{name}` refused `{value}`: {error}")
        })
    };
    set("opt_level", "speed")?;
    set("is_pic", "true")?;
    set("unwind_info", "true")?;

    let host = ::target_lexicon::HOST;
    let isa_builder = isa::lookup(host.clone()).map_err(|error| {
        error!(Unsupported, "no backend for host `{host}`: {error}")
    })?;
    isa_builder
        .finish(settings::Flags::new(flag_builder))
        .map_err(|error| {
            error!(Other, "the host ISA refused its flags: {error}")
        })
}

/// Writes the body of the addition into the context's function.
///
/// # Errors
///
/// Answers [`ErrorKind::InvalidData`] when the entry block does not carry
/// exactly the two parameters the signature declares, which would mean the
/// signature and this body have drifted apart.
///
/// [`ErrorKind::InvalidData`]: wasm_direct_core::error::ErrorKind::InvalidData
fn build_add(
    ctx: &mut ::cranelift_codegen::Context,
    func_ctx: &mut ::cranelift_frontend::FunctionBuilderContext,
) -> Result<()> {
    let mut builder =
        ::cranelift_frontend::FunctionBuilder::new(&mut ctx.func, func_ctx);

    let block0 = builder.create_block();
    builder.append_block_params_for_function_params(block0);
    builder.switch_to_block(block0);
    builder.seal_block(block0);

    let &[val_a, val_b] = builder.block_params(block0) else {
        bail!(
            InvalidData,
            "the entry block carries {} parameters, not the two the \
signature declares",
            builder.block_params(block0).len(),
        )
    };

    let sum = builder.ins().iadd(val_a, val_b);
    builder.ins().return_(&[sum]);
    builder.finalize();
    Ok(())
}

/// Extracts the System V frame description Cranelift emitted for the code.
///
/// # Errors
///
/// Answers [`ErrorKind::Unsupported`] when the ISA describes no frames, or
/// describes them in a format other than System V's, which is the only one
/// [`unwind::UnwindRegistration`] publishes.
///
/// [`ErrorKind::Unsupported`]: wasm_direct_core::error::ErrorKind::Unsupported
#[cfg(feature = "unwind")]
fn system_v_unwind_info(
    isa: &dyn isa::TargetIsa,
    compiled_code: &::cranelift_codegen::CompiledCode,
) -> Result<::cranelift_codegen::isa::unwind::systemv::UnwindInfo> {
    use cranelift_codegen::isa::unwind::UnwindInfo;

    let info = compiled_code.create_unwind_info(isa).map_err(|error| {
        error!(Other, "the ISA refused to describe its frames: {error}")
    })?;
    match info {
        Some(UnwindInfo::SystemV(info)) => Ok(info),
        Some(_) => bail!(
            Unsupported,
            "the host ISA describes its frames in a format other than \
System V's",
        ),
        None => bail!(Unsupported, "the host ISA describes no frames"),
    }
}

/// Writes an `.eh_frame` section for the emitted code and publishes it.
///
/// # Errors
///
/// Answers [`ErrorKind::Unsupported`] when the host ISA carries no System V
/// CIE, and [`ErrorKind::Other`] when the frame table cannot be written.
/// Whatever [`unwind::UnwindRegistration::from_section`] refuses with is
/// answered unchanged.
///
/// # Ordering
///
/// The answer has to be bound after the mapping it describes, so that it is
/// dropped before the mapping is and withdraws every description while the
/// code those descriptions name is still mapped.
///
/// [`ErrorKind::Other`]: wasm_direct_core::error::ErrorKind::Other
/// [`ErrorKind::Unsupported`]: wasm_direct_core::error::ErrorKind::Unsupported
#[cfg(feature = "unwind")]
fn register_frames(
    isa: &dyn isa::TargetIsa,
    unwind_info: &::cranelift_codegen::isa::unwind::systemv::UnwindInfo,
    entry_address: u64,
) -> Result<unwind::UnwindRegistration> {
    /// The zero-length entry that closes an `.eh_frame` section.
    ///
    /// gimli writes the descriptions and stops; the terminator is what tells
    /// a walk of the section where the last entry ends, and both unwinders
    /// read past the end without it.
    const TERMINATOR: [u8; 4] = [0; 4];

    let mut table = ::gimli::write::FrameTable::default();
    let cie = isa.create_systemv_cie().ok_or_else(|| {
        error!(Unsupported, "the host ISA carries no System V CIE")
    })?;

    let cie_id = table.add_cie(cie);
    table.add_fde(
        cie_id,
        unwind_info.to_fde(::gimli::write::Address::Constant(entry_address)),
    );

    let mut writer = ::gimli::write::EhFrame(::gimli::write::EndianVec::new(
        ::gimli::LittleEndian,
    ));
    table.write_eh_frame(&mut writer).map_err(|error| {
        error!(Other, "failed to write the frame table: {error}")
    })?;

    let mut eh_frame = writer.0.into_vec();
    eh_frame.extend_from_slice(&TERMINATOR);
    #[cfg(feature = "tracing")]
    ::tracing::debug!(
        "publishing {} bytes of `{}`",
        eh_frame.len(),
        unwind::UnwindRegistration::SECTION_NAME,
    );

    unwind::UnwindRegistration::from_section(eh_frame)
}

/// The GDB JIT interface: a linked list of ELF images naming JIT-emitted
/// code, hanging off a fixed global descriptor.
///
/// A debugger walks the list every time a fixed function is called, so both
/// symbol names and both layouts below are the interface itself and none of
/// them is this crate's to choose.
#[cfg(feature = "std")]
mod gdb {
    use alloc::{boxed::Box, vec::Vec};
    use core::ptr::{self, NonNull};

    use wasm_direct_core::{error::error, result::Result};

    use crate::JIT_SYMBOLS;

    /// One entry of the debugger's linked list of registered images.
    #[repr(C)]
    struct JitCodeEntry {
        /// The entry published before this one, or null at the tail.
        next_entry: *mut JitCodeEntry,
        /// The entry published after this one, or null at the head.
        prev_entry: *mut JitCodeEntry,
        /// The address of the emitted ELF image.
        symfile_addr: *const u8,
        /// The size of the emitted ELF image.
        symfile_size: u64,
    }

    /// Which change the debugger is being told about.
    ///
    /// The discriminants belong to the interface and are read out of the
    /// descriptor by the debugger, so no other numbering answers. The
    /// conversion into the descriptor's field comes from `num_enum` rather
    /// than from a cast, so a variant added without a discriminant fails the
    /// build instead of silently taking the next number.
    #[derive(::num_enum::IntoPrimitive)]
    #[repr(u32)]
    enum JitAction {
        /// The list is being read outside any change.
        NoAction = 0,
        /// The entry the descriptor points at has just been added.
        RegisterFn = 1,
        /// The entry the descriptor points at is about to be removed.
        UnregisterFn = 2,
    }

    /// The head of the list, which a debugger looks the entries up through.
    #[repr(C)]
    pub(crate) struct JitDescriptor {
        /// Which layout the fields below carry.
        version: u32,
        /// The change last made, as a [`JitAction`].
        action_flag: u32,
        /// The entry that change concerns, or null outside a change.
        relevant_entry: *mut JitCodeEntry,
        /// The head of the list.
        first_entry: *mut JitCodeEntry,
    }

    /// The only version of the descriptor layout the interface defines.
    const JIT_DESCRIPTOR_VERSION: u32 = 1;

    /// [`JitAction::NoAction`] as the descriptor's field carries it.
    ///
    /// A `static` initialiser is a constant expression, which reaches no
    /// trait method, so the resting value is spelled out here while the
    /// [`JitAction`] conversion covers every other write to the field.
    const JIT_ACTION_NONE: u32 = JitAction::NoAction as u32;

    /// The descriptor a debugger looks the registered code up through.
    ///
    /// The name and the external linkage are the interface itself, so neither
    /// one is this crate's to choose.
    #[unsafe(no_mangle)]
    pub static mut __jit_debug_descriptor: JitDescriptor = JitDescriptor {
        version: JIT_DESCRIPTOR_VERSION,
        action_flag: JIT_ACTION_NONE,
        relevant_entry: ptr::null_mut(),
        first_entry: ptr::null_mut(),
    };

    /// The function a debugger breakpoints to learn that the list changed.
    ///
    /// The body is empty on purpose: the call itself is the whole signal, and
    /// `inline(never)` is what leaves an address for the breakpoint to sit
    /// on.
    #[inline(never)]
    #[unsafe(no_mangle)]
    pub extern "C" fn __jit_debug_register_code() {}

    /// A live registration of one emitted function with the debugger.
    ///
    /// The registration owns both the naming image and the list entry that
    /// points at it, and unlinks the entry on drop. Nothing is leaked: the
    /// emitted code is unmapped when its mapping is dropped, and an entry
    /// naming unmapped code is what a debugger would resolve a later frame
    /// against.
    pub(crate) struct JitRegistration {
        /// The list entry this registration published.
        entry: NonNull<JitCodeEntry>,
        /// The naming image `entry` points at, owned back on drop.
        image: NonNull<[u8]>,
        /// The address the emitted function is mapped at, which keys its
        /// name in [`JIT_SYMBOLS`].
        address: u64,
    }

    impl JitRegistration {
        /// Publishes one emitted function to the debugger under `name`.
        ///
        /// # Errors
        ///
        /// Answers [`ErrorKind::Other`] when the shell ELF image naming the
        /// code cannot be serialised, or when it exceeds the 64-bit size
        /// field the interface carries.
        ///
        /// # Ordering
        ///
        /// The answer has to be bound after the mapping it names, so that it
        /// is dropped first and the entry is withdrawn while the code it
        /// names is still mapped.
        ///
        /// [`ErrorKind::Other`]: wasm_direct_core::error::ErrorKind::Other
        pub(crate) fn new(name: &str, address: u64, size: u64) -> Result<Self> {
            /// The section the symbol is declared in.
            ///
            /// The body stays empty: the code the symbol names holds its
            /// own mapping, and this image exists only to carry the name and
            /// the address.
            const TEXT_SECTION: &str = ".text";

            let mut obj = ::object::write::Object::new(
                ::object::BinaryFormat::Elf,
                ::object::Architecture::X86_64,
                ::object::Endianness::Little,
            );
            obj.add_section(
                Vec::new(),
                TEXT_SECTION.as_bytes().to_vec(),
                ::object::SectionKind::Text,
            );
            obj.add_symbol(::object::write::Symbol {
                name: name.as_bytes().to_vec(),
                value: address,
                size,
                kind: ::object::write::SymbolKind::Text,
                scope: ::object::write::SymbolScope::Dynamic,
                weak: false,
                section: ::object::write::SymbolSection::Absolute,
                flags: ::object::SymbolFlags::None,
            });
            let elf_bytes = obj.write().map_err(|error| {
                error!(Other, "failed to serialise the naming image: {error}")
            })?;

            let symfile_size =
                u64::try_from(elf_bytes.len()).map_err(|error| {
                    error!(Other, "the naming image exceeds 64 bits: {error}")
                })?;

            let image = NonNull::from(Box::leak(elf_bytes.into_boxed_slice()));
            let entry = NonNull::from(Box::leak(Box::new(JitCodeEntry {
                next_entry: ptr::null_mut(),
                prev_entry: ptr::null_mut(),
                symfile_addr: image.as_ptr().cast(),
                symfile_size,
            })));

            let descriptor = &raw mut __jit_debug_descriptor;
            // SAFETY: the descriptor is this crate's own static, reached
            // through a raw pointer so that no reference to it is held across
            // the debugger's read of it. The entry and the image behind it
            // are owned by the answer and so outlive every read the debugger
            // makes before the answer is dropped.
            unsafe {
                let descriptor = &mut *descriptor;
                let entry = entry.as_ptr();
                (*entry).next_entry = descriptor.first_entry;
                if let Some(head) = descriptor.first_entry.as_mut() {
                    head.prev_entry = entry;
                }
                descriptor.first_entry = entry;
                announce(descriptor, entry, JitAction::RegisterFn);
            }

            JIT_SYMBOLS.write(address, size, name);
            Ok(Self {
                entry,
                image,
                address,
            })
        }
    }

    impl Drop for JitRegistration {
        /// Unlinks the entry, tells the debugger, and frees both allocations.
        fn drop(&mut self) {
            let descriptor = &raw mut __jit_debug_descriptor;
            // SAFETY: `new` links the entry into this same list and this
            // unlinks it exactly once, `Drop` running once per value. `new`
            // makes both allocations through `Box`, and both are reclaimed
            // here once the debugger carries the withdrawal.
            unsafe {
                let descriptor = &mut *descriptor;
                let entry = self.entry.as_ptr();
                let next = (*entry).next_entry;
                let prev = (*entry).prev_entry;

                match prev.as_mut() {
                    Some(prev) => prev.next_entry = next,
                    None => descriptor.first_entry = next,
                }
                if let Some(next) = next.as_mut() {
                    next.prev_entry = prev;
                }
                announce(descriptor, entry, JitAction::UnregisterFn);

                drop(Box::from_raw(entry));
                drop(Box::from_raw(self.image.as_ptr()));
            }

            JIT_SYMBOLS.forget(self.address);
        }
    }

    /// Points the descriptor at `entry` and calls the debugger's breakpoint.
    ///
    /// The descriptor is left back at rest afterwards, which is what the
    /// interface expects between changes.
    ///
    /// # Safety
    ///
    /// `entry` must address a live [`JitCodeEntry`] for the whole of the
    /// call, the debugger reading the entry out of the descriptor before
    /// [`__jit_debug_register_code`] answers.
    unsafe fn announce(
        descriptor: &mut JitDescriptor,
        entry: *mut JitCodeEntry,
        action: JitAction,
    ) {
        descriptor.relevant_entry = entry;
        descriptor.action_flag = action.into();
        __jit_debug_register_code();

        descriptor.action_flag = JitAction::NoAction.into();
        descriptor.relevant_entry = ptr::null_mut();
    }
}

/// What a JIT-emitted address resolves to in a backtrace.
#[cfg(feature = "std")]
struct JitSymbol {
    /// The byte length of the emitted function.
    size: u64,
    /// The name the function is published under.
    name: ::alloc::string::String,
}

/// The table [`JIT_SYMBOLS`] holds.
#[cfg(feature = "std")]
struct JitSymbolTable {
    /// Every emitted function, keyed by the address it is mapped at.
    entries:
        ::std::sync::RwLock<::alloc::collections::BTreeMap<u64, JitSymbol>>,
}

#[cfg(feature = "std")]
impl JitSymbolTable {
    /// Records one emitted function, replacing any entry at the same address.
    ///
    ///
    /// A poisoned lock is answered by dropping the record rather than by
    /// panicking: an unresolved backtrace frame prints its address instead of
    /// its name, which costs the reader a name and costs the program nothing.
    fn write(&self, address: u64, size: u64, name: &str) {
        use alloc::string::ToString;

        match self.entries.write() {
            Ok(mut entries) => {
                let name = name.to_string();
                entries.insert(address, JitSymbol { size, name });
            }
            Err(_) => {
                #[cfg(feature = "tracing")]
                ::tracing::warn!(
                    "the JIT symbol table is poisoned; `{name}` stays unnamed",
                );
            }
        }
    }

    /// Drops the record of the function mapped at `address`, if one is held.
    ///
    /// A poisoned lock is answered by leaving the record, for the same reason
    /// [`JitSymbolTable::write`] drops one: a stale name on an address no
    /// longer mapped misleads a reader and costs the program nothing.
    fn forget(&self, address: u64) {
        match self.entries.write() {
            Ok(mut entries) => {
                entries.remove(&address);
            }
            Err(_) => {
                #[cfg(feature = "tracing")]
                ::tracing::warn!(
                    "the JIT symbol table is poisoned; the name at \
{address:#x} stays recorded",
                );
            }
        }
    }

    /// Answers the name of the emitted function covering `ip`, if one does.
    ///
    /// A poisoned lock answers [`None`], for the same reason
    /// [`JitSymbolTable::write`] drops its record.
    fn resolve(&self, ip: u64) -> Option<::alloc::string::String> {
        let entries = self.entries.read().ok()?;
        entries
            .iter()
            .find(|(address, symbol)| {
                let end = address.checked_add(symbol.size);
                ip >= **address && end.is_some_and(|end| ip < end)
            })
            .map(|(_, symbol)| symbol.name.clone())
    }
}

/// Every JIT-emitted function this process has mapped.
///
/// A backtrace frame inside JIT-emitted code resolves to nothing through the
/// process image, no loader having ever seen that code, so the emitter records
/// what it mapped here and the panic hook answers out of this instead.
#[cfg(feature = "std")]
static JIT_SYMBOLS: JitSymbolTable = JitSymbolTable {
    entries: ::std::sync::RwLock::new(::alloc::collections::BTreeMap::new()),
};

/// Installs a panic hook that names the JIT frames the process image cannot.
///
/// The walk stops at a null instruction pointer, which is the entry point and
/// below which no caller is left to walk to.
#[cfg(feature = "std")]
fn install_panic_hook() {
    use alloc::boxed::Box;
    use core::fmt;

    /// The thread a panic rises on, printed as the default hook prints it.
    struct PanickingThread(::std::thread::Thread);

    impl fmt::Display for PanickingThread {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            /// What an unnamed thread is called.
            const UNNAMED: &str = "<unknown>";

            let name = self.0.name().unwrap_or(UNNAMED);
            let pid = ::std::process::id();
            write!(f, "thread '{name}' ({pid})")
        }
    }

    ::std::panic::set_hook(Box::new(move |panic_info| {
        /// What a frame no symbol covers is printed as.
        const UNKNOWN: &str = "<unknown>";

        let thread = PanickingThread(::std::thread::current());
        ::std::eprintln!("\n{thread} {panic_info}");
        ::std::eprintln!("stack backtrace:");

        let mut frame_index = 0_usize;
        // SAFETY: the unsynchronised walk is the only one this process makes.
        // The hook runs on the panicking thread with the panic under way,
        // and nothing else in this crate walks or resolves a frame, so no
        // second walk can be in progress against the same backtrace state.
        unsafe {
            ::backtrace::trace_unsynchronized(|frame| 'trace: {
                let ip = u64::try_from(frame.ip().addr()).unwrap_or(u64::MAX);

                if let Some(name) = JIT_SYMBOLS.resolve(ip) {
                    ::std::eprintln!("{frame_index:4}:{ip:#19x} - {name}");
                    frame_index += 1;
                    break 'trace true;
                }

                if ip == 0 {
                    ::std::eprintln!("{frame_index:4}:{ip:#19x} - {UNKNOWN}");
                    break 'trace false;
                }

                ::backtrace::resolve_frame_unsynchronized(frame, |symbol| {
                    match symbol.name() {
                        Some(name) => ::std::eprintln!(
                            "{frame_index:4}:{ip:#19x} - {name}"
                        ),
                        None => ::std::eprintln!(
                            "{frame_index:4}:{ip:#19x} - {UNKNOWN}"
                        ),
                    }
                    if let Some(file) = symbol.filename() {
                        ::std::eprint!(
                            "                               at {}",
                            file.display()
                        );
                        if let Some(line) = symbol.lineno() {
                            ::std::eprint!(":{line}");
                        }
                        if let Some(column) = symbol.colno() {
                            ::std::eprint!(":{column}");
                        }
                        ::std::eprintln!();
                    }
                    frame_index += 1;
                });
                true
            })
        }
    }))
}

/// Times the emitted addition against the reference one.
///
/// Both are reached through the same `C-unwind` pointer and both operands are
/// hidden behind [`core::hint::black_box`], so what separates the two readings
/// is the emitted body and the call around it stays constant. `expected` is
/// the answer the emitted function gives, which each iteration re-checks in a
/// debug build.
#[cfg(feature = "bench")]
fn benchmark(sum_fn: AddFn, expected: i32) {
    let bench = ::wasm_direct_utils::bench::Benchmarker::default();
    let timeout = ::core::time::Duration::from_secs(1);
    let iterations = 1_000_000;

    let a = i32::MAX;
    let b = i32::MAX;
    let invoke_add = move |func: AddFn| {
        let a = ::core::hint::black_box(a);
        let b = ::core::hint::black_box(b);
        let func = ::core::hint::black_box(&func);
        // SAFETY: both functions take two `i32`s, read nothing else, and are
        // mapped for the whole of this call.
        let given = unsafe { func(a, b) };
        debug_assert_eq!(expected, given);
    };

    let stat = bench.benchmark(timeout, iterations, || invoke_add(native_add));
    #[cfg(feature = "tracing")]
    ::tracing::info!("add-native = {stat:#?}");

    let stat = bench.benchmark(timeout, iterations, || invoke_add(sum_fn));
    #[cfg(feature = "tracing")]
    ::tracing::info!("add-jit = {stat:#?}");
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    /// The whole lane answers on this host.
    ///
    /// What this covers is every step at once: the ISA lookup, the
    /// compilation, the executable mapping, the `.eh_frame` registration, the
    /// debugger registration, the call into the emitted code, and the
    /// withdrawal of both registrations as the mapping is dropped. A refusal
    /// at any of them is answered as a value, so the assertion below is the
    /// whole verdict.
    #[test]
    fn the_jit_lane_answers() {
        translate().expect("the JIT lane should answer on this host");
    }

    /// The lane answers a second time on the same process.
    ///
    /// This is what the withdrawals buy: the first run's frame descriptions
    /// and debugger entry name a mapping that is gone by the time the second
    /// run maps its own, and a registry that leaked them would leave the
    /// unwinder and the debugger reading unmapped addresses.
    #[test]
    fn the_jit_lane_answers_twice() {
        translate().expect("the first run should answer");
        translate().expect("the second run should answer");
    }
}
