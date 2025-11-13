#[cfg(feature = "debug-counter")]
extern crate std;

/// A simple debug counter.
pub struct DebugCounter {
    #[cfg(feature = "debug-counter")]
    counter: u32,
    #[cfg(feature = "debug-counter")]
    wakes: u32,
    #[cfg(feature = "debug-counter")]
    duration: ::core::time::Duration,
    #[cfg(feature = "debug-counter")]
    instant: ::core::time::Duration,
    #[cfg(feature = "debug-counter")]
    name: &'static str,
}

impl DebugCounter {
    /// Creates a new [`DebugCounter`].
    #[inline(always)]
    pub async fn new(name: &'static str) -> Self {
        cfg_select! {
            feature = "debug-counter" => {
                Self {
                    counter: 0,
                    wakes: 0,
                    duration: Default::default(),
                    instant: crate::time::Duration::UNIX_EPOCH.into(),
                    name,
                }
            },
            _ => {
                let _ = name;
                Self {}
            },
        }
    }

    /// Starts estimating the time by manual.
    #[inline(always)]
    pub async fn start(&mut self) {
        #[cfg(feature = "debug-counter")]
        {
            // SAFETY: Valid memory layout
            self.instant =
                unsafe { crate::builtins::clock::wall_clock_now_raw() }
                    .await
                    .expect("invalid wall clock")
                    .into();
        }
    }

    /// Stops estimating the time by manual and increases the counter.
    #[inline(always)]
    pub async fn stop(&mut self) {
        #[cfg(feature = "debug-counter")]
        {
            // SAFETY: Valid memory layout
            let now: ::core::time::Duration =
                unsafe { crate::builtins::clock::wall_clock_now_raw() }
                    .await
                    .expect("invalid wall clock")
                    .into();
            self.counter = self.counter.saturating_add(1);
            self.duration += now - self.instant;
        }
    }

    /// Estimating the elapsed time and increases the counter.
    #[inline(always)]
    pub async fn with<F, Fut>(&mut self, f: F) -> Fut::Output
    where
        F: FnOnce() -> Fut,
        Fut: Future,
    {
        #[cfg(feature = "debug-counter")]
        use core::{
            pin::Pin,
            task::{Context, Poll},
        };

        #[cfg(feature = "debug-counter")]
        #[::pin_project::pin_project]
        struct With<'a, F> {
            counter: &'a mut DebugCounter,
            #[pin]
            future: F,
        }

        #[cfg(feature = "debug-counter")]
        impl<F> Future for With<'_, F>
        where
            F: Future,
        {
            type Output = F::Output;

            #[inline(always)]
            fn poll(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Self::Output> {
                let this = self.project();
                this.counter.wakes = this.counter.wakes.saturating_add(1);
                this.future.poll(cx)
            }
        }

        self.start().await;
        let result = cfg_select! {
            feature = "debug-counter" => {{
                let future = With {
                    counter: self,
                    future: f(),
                };
                future.await
            }},
            _ => f().await,
        };
        self.stop().await;
        result
    }

    /// Prints the summary into `stderr`.
    pub async fn print(&self) {
        #[cfg(feature = "debug-counter")]
        {
            let &Self {
                counter,
                wakes,
                duration,
                instant: _,
                name,
            } = self;

            if counter == 0 {
                crate::print::eprintln!(
                    "{name}: total=0ns, count=0, wakes=0, unit=0ns"
                );
                return;
            }

            let unit = duration / counter;
            let unit_per_wake = duration / wakes;
            crate::print::eprintln!(
                "{name}: total={duration:?}, count={counter}, wakes={wakes}, unit={unit:?}, unit_per_wake={unit_per_wake:?}"
            );
        }
    }
}
