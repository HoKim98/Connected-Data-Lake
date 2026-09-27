macro_rules! define_builtins {
    { $( $mod:ident : $feature:literal ),* $(,)? } => {
        $(
            #[cfg(feature = $feature)]
            pub mod $mod;
        )*

        /// Links builtin functions.
        #[cfg(all(feature = "alloc", feature = "runtime"))]
        pub(crate) fn link<T>(linker: &mut T) -> crate::result::Result<()>
        where
            T: crate::runtime::Linker,
        {
            $(
                #[cfg(feature = $feature)]
                self::$mod::__link_module(linker)?;
            )*
            let _ = linker;
            Ok(())
        }
    };
}

define_builtins! {
    clock: "builtins-clock",
    epipe: "builtins-epipe",
    fs: "builtins-fs",
    fs_stream: "builtins-fs",
    pipe: "builtins-pipe",
    process: "builtins-process",
    socket: "builtins-socket",
    socket_stream: "builtins-socket",
    stdio: "builtins-stdio",
    tests: "builtins-tests",
    time: "builtins-time",
}
