#[cfg(feature = "runtime")]
impl ::criterion::async_executor::AsyncExecutor
    for crate::runtime::LocalRuntime
{
    #[inline]
    fn block_on<T>(&self, future: impl Future<Output = T>) -> T {
        self.block_on(future)
    }
}

#[cfg(feature = "runtime")]
impl ::criterion::async_executor::AsyncExecutor
    for &crate::runtime::LocalRuntime
{
    #[inline]
    fn block_on<T>(&self, future: impl Future<Output = T>) -> T {
        (*self).block_on(future)
    }
}
