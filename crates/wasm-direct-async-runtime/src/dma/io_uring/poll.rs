#[macro_export(local_inner_macros)]
macro_rules! poll_io_uring {
    ( $ctx:expr, $entry:expr ) => {{
        let ret = $entry.result();
        $crate::poll_io_uring!(@raw $ctx, ret)
    }};
    ( $ctx:expr, $entry:expr, 0 ) => {{
        let ret = $crate::poll_io_uring!($ctx, $entry);
        #[cfg(debug_assertions)]
        {
            ::core::debug_assert_eq!(ret, 0);
        }
        #[cfg(not(debug_assertions))]
        {
            let _ = ret;
        }
    }};
    ( $ctx:expr, $entry:expr, $expected:expr ) => {{
        let ret = $crate::poll_io_uring!($ctx, $entry);
        if ret != 0 {
            #[cfg(debug_assertions)]
            ::core::debug_assert_eq!(ret, $expected);
        } else {
            return $crate::dma::poll::SyncPoll::SKIP;
        }
    }};
    ( @raw $ctx:expr, $ret:expr ) => {{
        if $ret < 0 {
            // Store the error.
            let result = Err(::std::io::Error::from_raw_os_error(-$ret));
            *$ctx.ret = Some(result);

            // Complete operation.
            return $crate::dma::poll::SyncPoll::DONE;
        }
        $ret
    }};
}
