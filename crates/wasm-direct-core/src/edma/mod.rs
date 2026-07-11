#[cfg(feature = "clap")]
extern crate alloc;

pub mod guest;
pub mod link;
pub mod result;
#[cfg(feature = "alloc")]
pub mod stream;

#[cfg(all(feature = "mmap", feature = "runtime", feature = "std", unix))]
pub mod mmap;

#[cfg(all(feature = "edma-blocking", unix))]
pub mod blocking;
#[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
pub mod io_uring;
#[cfg(feature = "edma-tokio")]
pub mod tokio;

#[cfg(feature = "clap")]
use alloc::string::String;
use core::fmt;

#[cfg(feature = "runtime")]
use wasm_direct_bindgen::TryDefault;

use crate::{
    default::TryDefault,
    error::{Error, bail},
    result::Result,
};

#[derive(Copy, Debug, Hash)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum EDMAKind {
    #[cfg(all(feature = "edma-blocking", unix))]
    Blocking,
    #[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
    IoUring,
    #[cfg(feature = "edma-tokio")]
    Tokio,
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
            #[cfg(feature = "edma-tokio")]
            "tokio" => Ok(Self::Tokio),
            _ => bail!(InvalidInput, "invalid eDMA: {s}"),
        }
    }
}

impl TryDefault for EDMAKind {
    #[inline]
    fn try_default() -> Result<Self> {
        // Ordered
        cfg_select! {
            all(feature = "edma-io-uring", target_os = "linux", not(miri)) => {
                Ok(Self::IoUring)
            },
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
            #[cfg(feature = "edma-tokio")]
            EDMAKind::Tokio => "tokio",
        }
    }
}

/// An eDMA builder.
#[cfg(feature = "runtime")]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
#[derive(Clone, Debug, TryDefault)]
pub struct EDMABuilder {
    /// An eDMA kind.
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

    /* eDMA builders */
    #[cfg(all(feature = "edma-blocking", unix))]
    #[cfg_attr(feature = "clap", command(flatten))]
    pub blocking: self::blocking::BlockingBuilder,

    #[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
    #[cfg_attr(feature = "clap", command(flatten))]
    pub io_uring: self::io_uring::LocalIoUringBuilder,

    #[cfg(feature = "edma-tokio")]
    #[cfg_attr(feature = "clap", command(flatten))]
    pub tokio: self::tokio::LocalTokioBuilder,
}

#[cfg(feature = "runtime")]
impl EDMABuilder {
    fn boot_core(
        self,
        #[allow(unused_variables)] rt: &mut crate::runtime::LocalRuntime,
    ) -> Result<crate::runtime::WorkId> {
        let Self {
            edma_kind,
            #[allow(unused_mut)]
            #[cfg(feature = "opentelemetry")]
            mut openark,

            /* eDMA builders */
            #[cfg(all(feature = "edma-blocking", unix))]
            blocking,
            #[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
            io_uring,
            #[cfg(feature = "edma-tokio")]
            tokio,
        } = self;

        // Increase the log level
        #[cfg(all(
            feature = "opentelemetry",
            feature = "tracing-debug",
            not(target_family = "wasm")
        ))]
        {
            openark.log_level = openark.log_level.max(::tracing::Level::DEBUG)
        }

        // Start an `OpenARK` module
        // TODO: Convert it to a module
        #[cfg(feature = "opentelemetry")]
        ::openark_core::init_once_with(openark);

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
            #[cfg(feature = "edma-tokio")]
            EDMAKind::Tokio => {
                let module = tokio.build()?;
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
