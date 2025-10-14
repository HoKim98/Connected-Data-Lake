#[cfg(feature = "io-uring")]
#[derive(Debug)]
pub(super) enum DMAPoll {
    Pending,
    Skip,
    Yield,
    Ready,
}

pub(crate) trait SyncPoll {
    const DONE: Self;
    const SKIP: Self;
}

impl SyncPoll for () {
    const DONE: Self = ();
    const SKIP: Self = ();
}

#[cfg(feature = "io-uring")]
impl SyncPoll for DMAPoll {
    const DONE: Self = DMAPoll::Ready;
    const SKIP: Self = DMAPoll::Skip;
}

impl<T> SyncPoll for Option<T> {
    const DONE: Self = None;
    const SKIP: Self = None;
}

#[macro_export(local_inner_macros)]
macro_rules! poll_blocking {
    ( $ctx:expr, $ret:expr ) => {{
        if $ret < 0 {
            // Store the error.
            let result = Err(::std::io::Error::last_os_error());
            *$ctx.ret = Some(result);
            return $crate::dma::poll::SyncPoll::DONE;
        }
        $ret
    }};
    ( $ctx:expr, $ret:expr, $expected:expr ) => {{
        let ret = $crate::poll_blocking!($ctx, $ret);
        #[cfg(debug_assertions)]
        {
            ::core::debug_assert_eq!(ret, $expected);
        }
        #[cfg(not(debug_assertions))]
        {
            let _ = ret;
        }
    }};
    ( @store $ctx:expr, $ret:expr ) => {{
        let ret = $crate::poll_blocking!($ctx, $ret);

        // Store the return data
        let result = Ok(ret as _);
        *$ctx.ret = Some(result);
        return $crate::dma::poll::SyncPoll::DONE;
    }};
    ( @store $ctx:expr, $ret:expr, 0 ) => {{
        $crate::poll_blocking!($ctx, $ret, 0);

        // Store the return data
        let result = Ok(());
        *$ctx.ret = Some(result);
        return $crate::dma::poll::SyncPoll::DONE;
    }};
}
