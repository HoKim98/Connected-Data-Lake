use crate::primitive::BigPrimitive;

macro_rules! link_builtins {
    ( $(
        $(#[$meta:meta])* $vis:vis $mod:ident : $builder:ident => $element:ident
    ),* $(,)? ) => {
        $(
            $(#[$meta])*
            mod $mod;

            $(#[$meta])*
            $vis use self::$mod::{$builder, $element};
        )*

        /// Links all built-in `ePipe` nodes.
        pub(crate) fn link<U>(
            linker: &mut super::EPipeBuilder<U>,
        )
        where
            U: BigPrimitive + 'static,
        {
            $(
                $(#[$meta])*
                {
                    linker.register(self::$mod::$builder::default());
                }
            )*
            let _ = linker;
        }
    };
}

link_builtins! {
    #[cfg(feature = "epipe-fdsink")]
    pub fdsink: FdSinkBuilder => FdSinkElement,
    #[cfg(feature = "epipe-fdsrc")]
    pub fdsrc: FdSrcBuilder => FdSrcElement,
    #[cfg(feature = "epipe-filesink")]
    pub filesink: FileSinkBuilder => FileSinkElement,
    #[cfg(feature = "epipe-filesrc")]
    pub filesrc: FileSrcBuilder => FileSrcElement,
    #[cfg(feature = "epipe-grep")]
    pub grep: GrepBuilder => GrepElement,
    #[cfg(feature = "epipe-interpolate")]
    pub interpolate: InterpolateBuilder => InterpolateElement,
    pub noop: NoopBuilder => NoopElement,
    #[cfg(all(feature = "epipe-nvmecmd", feature = "pci", unix))]
    pub nvmecmd: NvmeCmdBuilder => NvmeCmdElement,
    #[cfg(all(feature = "epipe-nvmesrc", feature = "pci", unix))]
    pub nvmesrc: NvmeSrcBuilder => NvmeSrcElement,
    pub queue: QueueBuilder => QueueElement,
    #[cfg(feature = "epipe-sha256sum")]
    pub sha256sum: Sha256SumBuilder => Sha256SumElement,
}
