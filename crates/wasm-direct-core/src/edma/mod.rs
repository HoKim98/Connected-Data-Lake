#[cfg(feature = "clap")]
extern crate alloc;

pub mod guest;
pub mod link;
pub mod result;
#[cfg(feature = "alloc")]
pub mod stream;

#[cfg(all(feature = "edma-blocking", unix))]
pub mod blocking;
#[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
pub mod io_uring;
#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
pub mod kqueue;
#[cfg(feature = "edma-tokio")]
pub mod tokio;
#[cfg(all(feature = "edma-windows", windows))]
pub mod windows;

#[cfg(feature = "clap")]
use alloc::string::String;
use core::fmt;

use crate::{
    default::TryDefault,
    error::{Error, bail},
    result::Result,
};

/// A `runtime` build carries no eDMA on this target, so nothing can run.
///
/// [`EDMAKind`] takes one variant per backend the target admits, so a build
/// with none of them leaves it uninhabited. Every consequence follows from
/// that one fact: `EDMAKind::try_default` refuses, `RuntimeBuilder` refuses
/// with it, `block_on` panics on every call, and the dispatch in
/// `Runtime::spawn` lowers to a `match` with no arm whose tail the compiler
/// reports as unreachable. Saying it here says it once, where the feature set
/// decides it, instead of three times over as warnings a reader has to
/// assemble the reason from.
///
/// `runtime` cannot forward to a backend of its own, because Cargo features
/// carry no target predicate while every backend does: `edma-io-uring` needs
/// Linux, `edma-kqueue` needs macOS and `edma-blocking` needs unix. A caller
/// names the one its target admits.
#[cfg(all(
    feature = "runtime",
    not(any(
        all(feature = "edma-blocking", unix),
        all(feature = "edma-io-uring", target_os = "linux"),
        all(feature = "edma-kqueue", target_os = "macos"),
        all(feature = "edma-windows", windows),
        feature = "edma-tokio",
    )),
))]
compile_error!(
    "the `runtime` feature needs an eDMA this target admits: turn on \
`edma-io-uring` on Linux, `edma-kqueue` on macOS, `edma-windows` on \
Windows, `edma-blocking` on unix, or `edma-tokio` anywhere"
);

#[derive(Copy, Debug, Hash)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum EDMAKind {
    #[cfg(all(feature = "edma-blocking", unix))]
    Blocking,
    #[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
    IoUring,
    #[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
    Kqueue,
    #[cfg(feature = "edma-tokio")]
    Tokio,
    #[cfg(all(feature = "edma-windows", windows))]
    Windows,
}

impl ::core::str::FromStr for EDMAKind {
    type Err = Error;

    #[inline]
    fn from_str(s: &str) -> Result<Self> {
        match s {
            #[cfg(all(feature = "edma-blocking", unix))]
            "blocking" => Ok(Self::Blocking),
            #[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
            "io-uring" => Ok(Self::IoUring),
            #[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
            "kqueue" => Ok(Self::Kqueue),
            #[cfg(feature = "edma-tokio")]
            "tokio" => Ok(Self::Tokio),
            #[cfg(all(feature = "edma-windows", windows))]
            "iocp" | "windows" => Ok(Self::Windows),
            _ => bail!(InvalidInput, "invalid eDMA: {s}"),
        }
    }
}

impl TryDefault for EDMAKind {
    #[inline]
    fn try_default() -> Result<Self> {
        // Ordered
        cfg_select! {
            all(feature = "edma-io-uring", not(miri), target_os = "linux") => {
                Ok(Self::IoUring)
            }
            all(feature = "edma-windows", windows) => Ok(Self::Windows),
            all(feature = "edma-kqueue", target_os = "macos") => {
                Ok(Self::Kqueue)
            }
            feature = "edma-tokio" => Ok(Self::Tokio),
            all(feature = "edma-blocking", unix) => Ok(Self::Blocking),
            _ => bail!(Unsupported, "none of eDMAs are available"),
        }
    }
}

impl fmt::Display for EDMAKind {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl EDMAKind {
    #[inline]
    pub(crate) const fn as_str(&self) -> &str {
        match *self {
            #[cfg(all(feature = "edma-blocking", unix))]
            EDMAKind::Blocking => "blocking",
            #[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
            EDMAKind::IoUring => "io-uring",
            #[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
            EDMAKind::Kqueue => "kqueue",
            #[cfg(feature = "edma-tokio")]
            EDMAKind::Tokio => "tokio",
            #[cfg(all(feature = "edma-windows", windows))]
            EDMAKind::Windows => "windows",
        }
    }
}

/// An eDMA builder.
#[cfg(feature = "runtime")]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
#[derive(Clone, Debug, ::wasm_direct_bindgen::TryDefault)]
pub struct EDMABuilder {
    /// An eDMA kind
    #[cfg_attr(feature = "clap", arg(
        env = "WASM_DIRECT_EDMA_KIND",
        long = "edma-kind",
        default_value_t = TryDefault::try_default().unwrap(),
        global = true,
    ))]
    pub edma_kind: EDMAKind,

    #[cfg(feature = "opentelemetry")]
    #[cfg_attr(feature = "clap", command(flatten))]
    pub openark: ::openark_core::OpenArkArgs,

    // eDMA builders
    #[cfg(all(feature = "edma-blocking", unix))]
    #[cfg_attr(feature = "clap", command(flatten))]
    pub blocking: self::blocking::BlockingBuilder,

    #[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
    #[cfg_attr(feature = "clap", command(flatten))]
    pub io_uring: self::io_uring::LocalIoUringBuilder,

    #[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
    #[cfg_attr(feature = "clap", command(flatten))]
    pub kqueue: self::kqueue::LocalKqueueBuilder,

    #[cfg(feature = "edma-tokio")]
    #[cfg_attr(feature = "clap", command(flatten))]
    pub tokio: self::tokio::LocalTokioBuilder,

    #[cfg(all(feature = "edma-windows", windows))]
    #[cfg_attr(feature = "clap", command(flatten))]
    pub windows: self::windows::LocalIocpBuilder,
}

#[cfg(feature = "runtime")]
impl EDMABuilder {
    /// Installs the global log destination this process reports through,
    /// once.
    ///
    /// Both doors lead here. [`Self::boot`] passes through on the way to
    /// standing a runtime up, so every command that drives a guest reports. A
    /// command that compiles and stands nothing up calls it directly, because
    /// every event it records otherwise reaches a subscriber that no one
    /// installed: what it wrote, what it refused, and the fingerprint a later
    /// comparison reads. One function, so the two doors agree on what a level
    /// means.
    #[cfg(feature = "opentelemetry")]
    #[inline]
    pub fn observe(openark: ::openark_core::OpenArkArgs) {
        #[cfg(all(feature = "tracing-debug", not(target_family = "wasm")))]
        let openark = ::openark_core::OpenArkArgs {
            log_level: openark.log_level.max(::tracing::Level::DEBUG),
            ..openark
        };

        ::openark_core::init_once_with(openark)
    }

    fn boot_core(
        self,
        #[allow(unused_variables)] rt: &mut crate::runtime::LocalRuntime,
    ) -> Result<crate::runtime::WorkId> {
        let Self {
            edma_kind,
            #[cfg(feature = "opentelemetry")]
            openark,

            // eDMA builders
            #[cfg(all(feature = "edma-blocking", unix))]
            blocking,
            #[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
            io_uring,
            #[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
            kqueue,
            #[cfg(feature = "edma-tokio")]
            tokio,
            #[cfg(all(feature = "edma-windows", windows))]
            windows,
        } = self;

        // Start an `OpenARK` module
        // TODO: Convert it to a module
        #[cfg(feature = "opentelemetry")]
        Self::observe(openark);

        // Start an `eDMA` runtime module
        let work_id = match edma_kind {
            #[cfg(all(feature = "edma-blocking", unix))]
            EDMAKind::Blocking => {
                let module = blocking.build()?;
                rt.spawn_local_module(module)?
            }
            #[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
            EDMAKind::IoUring => {
                let module = io_uring.build()?;
                rt.spawn_local_module(module)?
            }
            #[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
            EDMAKind::Kqueue => {
                let module = kqueue.build()?;
                rt.spawn_local_module(module)?
            }
            #[cfg(feature = "edma-tokio")]
            EDMAKind::Tokio => {
                let module = tokio.build()?;
                rt.spawn_local_module(module)?
            }
            #[cfg(all(feature = "edma-windows", windows))]
            EDMAKind::Windows => {
                let module = windows.build()?;
                rt.spawn_local_module(module)?
            }
        };

        // Start a `tests` module
        #[cfg(feature = "builtins-tests")]
        {
            let module =
                crate::builtins::tests::DefaultTestsModule::try_default()?;
            rt.spawn_local_module(module)?;
        }

        // Complete
        Ok(work_id)
    }

    /// Links the eDMA runtime modules on the current runtime.
    pub fn boot(
        self,
        rt: &mut crate::runtime::LocalRuntime,
    ) -> Result<crate::runtime::WorkId> {
        let work_id = self.boot_core(rt)?;

        // Start the default `epipe` module.
        #[cfg(all(feature = "builtins-epipe", feature = "epipe-parser"))]
        {
            let module: crate::epipe::EPipeModule = TryDefault::try_default()?;
            rt.spawn_local_module(module)?;
        }

        Ok(work_id)
    }

    #[cfg(all(feature = "builtins-epipe", feature = "epipe-parser"))]
    #[inline]
    pub(crate) fn boot_with_epipe(
        self,
        rt: &mut crate::runtime::LocalRuntime,
        module: crate::epipe::EPipeModule,
    ) -> Result<crate::runtime::WorkId> {
        let work_id = self.boot_core(rt)?;
        rt.spawn_local_module(module)?;
        Ok(work_id)
    }
}

/// Links a runtime ABI and builtin functions.
#[cfg(all(feature = "alloc", feature = "runtime"))]
pub fn link<T>(linker: &mut T) -> crate::result::Result<()>
where
    T: crate::runtime::Linker,
{
    crate::runtime::link(linker)?;
    crate::builtins::link(linker)?;
    Ok(())
}
