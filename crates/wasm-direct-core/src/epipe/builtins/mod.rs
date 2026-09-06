use crate::primitive::BigPrimitive;

macro_rules! link_builtins {
    ( $(
        $(#[$meta:meta])* $vis:vis $mod:ident :
            $node:ident => $builder:ident => $element:ident
    ),* $(,)? ) => {
        $(
            $(#[$meta])*
            mod $mod;

            $(#[$meta])*
            $vis use self::$mod::{$builder, $element, $node};
        )*

        /// Links all built-in `ePipe` nodes.
        pub(crate) fn link<U>(
            linker: &mut super::EPipeBuilder<U>,
        )
        where
            U: BigPrimitive + 'static,
        {
            // Reserve
            let mut additional_capacity = 0;
            $(
                $(#[$meta])*
                {
                    additional_capacity += 1;
                }
            )*
            linker.reserve_exact(additional_capacity);

            // Append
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
    pub fdsink: FdSink => FdSinkBuilder => FdSinkElement,
    #[cfg(feature = "epipe-fdsrc")]
    pub fdsrc: FdSrc => FdSrcBuilder => FdSrcElement,
    #[cfg(feature = "epipe-filesink")]
    pub filesink: FileSink => FileSinkBuilder => FileSinkElement,
    #[cfg(feature = "epipe-filesrc")]
    pub filesrc: FileSrc => FileSrcBuilder => FileSrcElement,
    #[cfg(feature = "epipe-grep")]
    pub grep: Grep => GrepBuilder => GrepElement,
    #[cfg(feature = "epipe-interpolate")]
    pub interpolate: Interpolate => InterpolateBuilder => InterpolateElement,
    pub noop: Noop => NoopBuilder => NoopElement,
    #[cfg(all(feature = "epipe-nvmecmd", feature = "pci", unix))]
    pub nvmecmd: NvmeCmd => NvmeCmdBuilder => NvmeCmdElement,
    #[cfg(all(feature = "epipe-nvmesrc", feature = "pci", unix))]
    pub nvmesrc: NvmeSrc => NvmeSrcBuilder => NvmeSrcElement,
    pub queue: Queue => QueueBuilder => QueueElement,
    #[cfg(feature = "epipe-sha256sum")]
    pub sha256sum: Sha256Sum => Sha256SumBuilder => Sha256SumElement,
}
