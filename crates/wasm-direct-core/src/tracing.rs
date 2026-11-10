//! Tracing through one surface.
//!
//! Every crate of the workspace reaches `tracing` through this module. The
//! `tracing` feature turns each item here into the `tracing` crate's own, so
//! events, spans and instrumented functions behave exactly as `tracing`
//! defines them. A build without that feature keeps every call site as it is
//! and each event, span and instrumented function costs nothing: the quiet
//! macros place every argument inside a branch that never runs, so a value
//! only a message reads stays used, type-checked and unevaluated.
//!
//! [`instrument`] takes `name = "..."`, `level = Level::<LEVEL>` (or a level
//! string such as `"debug"`), `fields(...)`, `err`, `err(Display)`,
//! `err(Debug)`, `err(<kind>, level = Level::<LEVEL>)`, `ret` and
//! `ret(<kind>)`. A function argument reaches the span through `fields(...)`
//! alone, so `skip(...)` and `skip_all` stay accepted and record nothing.

cfg_select! {
    feature = "tracing" => {
        mod imp_tracing {
            #[doc(hidden)]
            pub extern crate tracing as __tracing;

            pub use ::tracing::{
                Dispatch, Event, Instrument, Level, Metadata, Span, Subscriber,
                Value,
            };

            /// Dispatchers that route events and spans to a subscriber.
            pub mod dispatcher {
                pub use ::tracing::dispatcher::*;
            }

            /// Fields that events and spans record.
            pub mod field {
                pub use ::tracing::field::*;
            }

            /// Filters that answer which levels a subscriber records.
            pub mod level_filters {
                pub use ::tracing::level_filters::*;
            }

            /// Spans and their identities.
            pub mod span {
                pub use ::tracing::span::*;
            }

            /// Subscribers that collect events and spans.
            pub mod subscriber {
                pub use ::tracing::subscriber::*;
            }

            /// Records an event at the debug level.
            pub macro debug($($arg:tt)*) {
                $crate::tracing::__tracing::debug!($($arg)*)
            }

            /// Creates a span at the debug level.
            pub macro debug_span($($arg:tt)*) {
                $crate::tracing::__tracing::debug_span!($($arg)*)
            }

            /// Answers whether a subscriber records the given level and target.
            pub macro enabled($($arg:tt)*) {
                $crate::tracing::__tracing::enabled!($($arg)*)
            }

            /// Records an event at the error level.
            pub macro error($($arg:tt)*) {
                $crate::tracing::__tracing::error!($($arg)*)
            }

            /// Creates a span at the error level.
            pub macro error_span($($arg:tt)*) {
                $crate::tracing::__tracing::error_span!($($arg)*)
            }

            /// Records an event at the given level.
            pub macro event($($arg:tt)*) {
                $crate::tracing::__tracing::event!($($arg)*)
            }

            /// Records an event at the info level.
            pub macro info($($arg:tt)*) {
                $crate::tracing::__tracing::info!($($arg)*)
            }

            /// Creates a span at the info level.
            pub macro info_span($($arg:tt)*) {
                $crate::tracing::__tracing::info_span!($($arg)*)
            }

            /// Runs a function inside a span named after it, recording its
            /// error or its output on request.
            pub macro instrument {
                attr($($arg:tt)*) ($($item:tt)*) => {
                    $crate::tracing::__instrument! {
                        @split [$($arg)*] [] $($item)*
                    }
                },
            }

            /// Creates a span at the given level.
            pub macro span($($arg:tt)*) {
                $crate::tracing::__tracing::span!($($arg)*)
            }

            /// Records an event at the trace level.
            pub macro trace($($arg:tt)*) {
                $crate::tracing::__tracing::trace!($($arg)*)
            }

            /// Creates a span at the trace level.
            pub macro trace_span($($arg:tt)*) {
                $crate::tracing::__tracing::trace_span!($($arg)*)
            }

            /// Records an event at the warn level.
            pub macro warn($($arg:tt)*) {
                $crate::tracing::__tracing::warn!($($arg)*)
            }

            /// Creates a span at the warn level.
            pub macro warn_span($($arg:tt)*) {
                $crate::tracing::__tracing::warn_span!($($arg)*)
            }

            /// Builds an instrumented function out of [`instrument`]'s options.
            ///
            /// `@split` walks the item one token at a time until its body block
            /// remains, `@option` folds the options into five slots (name,
            /// level, fields, error, output), `@kind` finds whether the
            /// function is `async`, and `@emit` writes the function back with
            /// its span.
            #[doc(hidden)]
            pub macro __instrument {
                (@split [$($arg:tt)*] [$($signature:tt)*] { $($body:tt)* }) => {
                    $crate::tracing::__instrument! {
                        @option [$($signature)*] { $($body)* }
                        [name] [level $crate::tracing::Level::INFO] [fields]
                        [error] [output]
                        $($arg)*
                    }
                },
                (
                    @split [$($arg:tt)*] [$($signature:tt)*]
                    $next:tt $($rest:tt)+
                ) => {
                    $crate::tracing::__instrument! {
                        @split [$($arg)*] [$($signature)* $next] $($rest)+
                    }
                },
                (
                    @option $signature:tt $body:tt
                    [name $($name:tt)*] $level:tt
                    $fields:tt $error:tt $output:tt
                    name = $value:literal $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        [name $value] $level $fields $error $output
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt [level $($level:tt)*]
                    $fields:tt $error:tt $output:tt
                    level = $value:tt $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name [level $crate::tracing::__level!($value)] $fields
                        $error $output
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt [level $($level:tt)*]
                    $fields:tt $error:tt $output:tt
                    level = Level::$value:ident $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name [level $crate::tracing::Level::$value] $fields
                        $error $output
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt $level:tt
                    [fields $($fields:tt)*] $error:tt $output:tt
                    fields($($value:tt)*) $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name $level [fields $($value)*] $error $output
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt $level:tt
                    $fields:tt [error $($error:tt)*] $output:tt
                    err $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name $level $fields
                        [error Display $crate::tracing::Level::ERROR] $output
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt $level:tt
                    $fields:tt [error $($error:tt)*] $output:tt
                    err($kind:ident) $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name $level $fields
                        [error $kind $crate::tracing::Level::ERROR] $output
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt $level:tt
                    $fields:tt [error $($error:tt)*] $output:tt
                    err($kind:ident, level = Level::$value:ident)
                    $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name $level $fields
                        [error $kind $crate::tracing::Level::$value] $output
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt $level:tt
                    $fields:tt [error $($error:tt)*] $output:tt
                    err(level = Level::$value:ident) $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name $level $fields
                        [error Display $crate::tracing::Level::$value] $output
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt $level:tt
                    $fields:tt $error:tt [output $($output:tt)*]
                    ret $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name $level $fields $error [output Debug]
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt $level:tt
                    $fields:tt $error:tt [output $($output:tt)*]
                    ret($kind:ident) $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name $level $fields $error [output $kind]
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt $level:tt $fields:tt $error:tt $output:tt
                    skip($($skip:tt)*) $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name $level $fields $error $output
                        $($($rest)*)?
                    }
                },
                (
                    @option $signature:tt $body:tt
                    $name:tt $level:tt $fields:tt $error:tt $output:tt
                    skip_all $(, $($rest:tt)*)?
                ) => {
                    $crate::tracing::__instrument! {
                        @option $signature $body
                        $name $level $fields $error $output
                        $($($rest)*)?
                    }
                },
                (
                    @option [$($signature:tt)*] $body:tt
                    [name] $level:tt $fields:tt $error:tt $output:tt
                ) => {
                    $crate::tracing::__instrument! {
                        @kind [$($signature)*] [$($signature)*] $body
                        [name $crate::tracing::__name!($($signature)*)]
                        $level $fields $error $output
                    }
                },
                (
                    @option [$($signature:tt)*] $body:tt
                    [name $($name:tt)+] $level:tt
                    $fields:tt $error:tt $output:tt
                ) => {
                    $crate::tracing::__instrument! {
                        @kind [$($signature)*] [$($signature)*] $body
                        [name $($name)+] $level $fields $error $output
                    }
                },
                (@kind [async $($rest:tt)*] $($config:tt)*) => {
                    $crate::tracing::__instrument! { @emit async $($config)* }
                },
                (@kind [fn $($rest:tt)*] $($config:tt)*) => {
                    $crate::tracing::__instrument! { @emit fn $($config)* }
                },
                (@kind [$first:tt $($rest:tt)*] $($config:tt)*) => {
                    $crate::tracing::__instrument! {
                        @kind [$($rest)*] $($config)*
                    }
                },
                (
                    @emit $kind:tt [$($signature:tt)*] { $($body:tt)* }
                    [name $($name:tt)*] [level $($level:tt)*]
                    [fields $($fields:tt)*] $error:tt $output:tt
                ) => {
                    $($signature)* {
                        let span = $crate::tracing::__tracing::span!(
                            $($level)*,
                            $($name)*,
                            $($fields)*
                        );
                        $crate::tracing::__instrument!(
                            @body $kind span [$($level)*] $error $output
                            { $($body)* }
                        )
                    }
                },
                (
                    @body fn $span:ident $level:tt [error] [output]
                    { $($body:tt)* }
                ) => {{
                    let _entered = $span.enter();
                    $($body)*
                }},
                (
                    @body fn $span:ident $level:tt $error:tt $output:tt
                    { $($body:tt)* }
                ) => {{
                    let _entered = $span.enter();
                    #[allow(clippy::redundant_closure_call)]
                    let output = (move || { $($body)* })();
                    $crate::tracing::__instrument!(
                        @output output $level $error $output
                    )
                }},
                (
                    @body async $span:ident $level:tt [error] [output]
                    { $($body:tt)* }
                ) => {
                    $crate::tracing::__tracing::Instrument::instrument(
                        async move { $($body)* },
                        $span,
                    )
                    .await
                },
                (
                    @body async $span:ident $level:tt $error:tt $output:tt
                    { $($body:tt)* }
                ) => {
                    $crate::tracing::__tracing::Instrument::instrument(
                        async move {
                            let output = async move { $($body)* }.await;
                            $crate::tracing::__instrument!(
                                @output output $level $error $output
                            )
                        },
                        $span,
                    )
                    .await
                },
                (
                    @output $output:ident [$($level:tt)*]
                    [error $error:ident $($error_level:tt)*] [output]
                ) => {
                    match $output {
                        $crate::error::__core::result::Result::Ok(value) => {
                            $crate::error::__core::result::Result::Ok(value)
                        }
                        $crate::error::__core::result::Result::Err(error) => {
                            $crate::tracing::__record!(
                                $($error_level)*, error, $error, error
                            );
                            $crate::error::__core::result::Result::Err(error)
                        }
                    }
                },
                (
                    @output $output:ident [$($level:tt)*]
                    [error] [output $kind:ident]
                ) => {{
                    $crate::tracing::__record!(
                        $($level)*, return, $kind, $output
                    );
                    $output
                }},
                (
                    @output $output:ident [$($level:tt)*]
                    [error $error:ident $($error_level:tt)*]
                    [output $kind:ident]
                ) => {
                    match $output {
                        $crate::error::__core::result::Result::Ok(value) => {
                            $crate::tracing::__record!(
                                $($level)*, return, $kind, value
                            );
                            $crate::error::__core::result::Result::Ok(value)
                        }
                        $crate::error::__core::result::Result::Err(error) => {
                            $crate::tracing::__record!(
                                $($error_level)*, error, $error, error
                            );
                            $crate::error::__core::result::Result::Err(error)
                        }
                    }
                },
            }

            /// Records one value of an instrumented function as an event field,
            /// through its `Debug` or its `Display` form.
            #[doc(hidden)]
            pub macro __record {
                ($level:expr, $field:ident, Debug, $value:ident) => {
                    $crate::tracing::__tracing::event!($level, $field = ?$value)
                },
                ($level:expr, $field:ident, Display, $value:ident) => {
                    $crate::tracing::__tracing::event!($level, $field = %$value)
                },
            }

            /// Turns a level string of [`instrument`] into its [`Level`].
            #[doc(hidden)]
            pub macro __level {
                ("debug") => { $crate::tracing::Level::DEBUG },
                ("error") => { $crate::tracing::Level::ERROR },
                ("info") => { $crate::tracing::Level::INFO },
                ("trace") => { $crate::tracing::Level::TRACE },
                ("warn") => { $crate::tracing::Level::WARN },
            }

            /// Names an instrumented function's span after the function.
            #[doc(hidden)]
            pub macro __name {
                (fn $name:ident $($rest:tt)*) => {
                    $crate::error::__core::stringify!($name)
                },
                ($first:tt $($rest:tt)*) => {
                    $crate::tracing::__name!($($rest)*)
                },
            }
        }

        pub use self::imp_tracing::*;
    }
    _ => {
        mod imp_quiet {
            use core::marker::PhantomData;

            /// The verbosity of an event or a span; greater means more verbose,
            /// the way `tracing` orders its levels.
            #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub struct Level(u8);

            impl Level {
                /// The "debug" level.
                pub const DEBUG: Self = Self(3);
                /// The "error" level.
                pub const ERROR: Self = Self(0);
                /// The "info" level.
                pub const INFO: Self = Self(2);
                /// The "trace" level.
                pub const TRACE: Self = Self(4);
                /// The "warn" level.
                pub const WARN: Self = Self(1);
            }

            /// A span a build without `tracing` keeps as a unit value.
            #[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
            pub struct Span;

            impl Span {
                /// Returns the span that encloses the caller.
                #[inline(always)]
                pub const fn current() -> Self {
                    Self
                }

                /// Enters the span until the returned guard drops.
                #[inline(always)]
                pub const fn enter(&self) -> Entered<'_> {
                    Entered(PhantomData)
                }

                /// Enters the span and keeps it entered in the returned value.
                #[inline(always)]
                pub const fn entered(self) -> EnteredSpan {
                    EnteredSpan(self)
                }

                /// Runs `f` inside the span.
                #[inline(always)]
                pub fn in_scope<F, T>(&self, f: F) -> T
                where
                    F: FnOnce() -> T,
                {
                    f()
                }

                /// Answers that this span records nothing.
                #[inline(always)]
                pub const fn is_disabled(&self) -> bool {
                    true
                }

                /// Answers that this span is the empty span.
                #[inline(always)]
                pub const fn is_none(&self) -> bool {
                    true
                }

                /// Returns the empty span.
                #[inline(always)]
                pub const fn none() -> Self {
                    Self
                }

                /// Records a field value into the span.
                #[inline(always)]
                pub fn record<Q, V>(&self, _field: &Q, _value: V) -> &Self
                where
                    Q: ?Sized,
                {
                    self
                }
            }

            /// The guard of an entered [`Span`].
            #[derive(Debug)]
            pub struct Entered<'a>(PhantomData<&'a Span>);

            /// A [`Span`] that stays entered while this value lives.
            #[derive(Debug)]
            pub struct EnteredSpan(Span);

            impl EnteredSpan {
                /// Leaves the span and returns it.
                #[inline(always)]
                pub fn exit(self) -> Span {
                    self.0
                }
            }

            /// Attaches a [`Span`] to a value, a future in particular.
            pub trait Instrument: Sized {
                /// Runs `self` inside `span`.
                #[inline(always)]
                fn instrument(self, _span: Span) -> Self {
                    self
                }

                /// Runs `self` inside the span that encloses the caller.
                #[inline(always)]
                fn in_current_span(self) -> Self {
                    self
                }
            }

            impl<T> Instrument for T {}

            /// Fields that events and spans record.
            pub mod field {
                /// A field whose value a span records later.
                #[derive(Copy, Clone, Debug)]
                pub struct Empty;

                /// Records `value` through its `Debug` form.
                #[inline(always)]
                pub const fn debug<T>(value: T) -> T {
                    value
                }

                /// Records `value` through its `Display` form.
                #[inline(always)]
                pub const fn display<T>(value: T) -> T {
                    value
                }
            }

            /// Records an event at the debug level.
            pub macro debug($($arg:tt)*) {
                if false {
                    $crate::tracing::__quiet!($($arg)*);
                }
            }

            /// Creates a span at the debug level.
            pub macro debug_span($($arg:tt)*) {
                $crate::tracing::__quiet_span!($($arg)*)
            }

            /// Answers that no subscriber records anything.
            pub macro enabled($($arg:tt)*) {
                false
            }

            /// Records an event at the error level.
            pub macro error($($arg:tt)*) {
                if false {
                    $crate::tracing::__quiet!($($arg)*);
                }
            }

            /// Creates a span at the error level.
            pub macro error_span($($arg:tt)*) {
                $crate::tracing::__quiet_span!($($arg)*)
            }

            /// Records an event at the given level.
            pub macro event {
                (target: $target:expr, $($rest:tt)*) => {
                    if false {
                        let _ = &$target;
                        $crate::tracing::event!($($rest)*);
                    }
                },
                (parent: $parent:expr, $($rest:tt)*) => {
                    if false {
                        let _ = &$parent;
                        $crate::tracing::event!($($rest)*);
                    }
                },
                (name: $name:expr, $($rest:tt)*) => {
                    if false {
                        let _ = &$name;
                        $crate::tracing::event!($($rest)*);
                    }
                },
                ($level:expr $(, $($rest:tt)*)?) => {
                    if false {
                        let _ = &$level;
                        $($crate::tracing::__quiet!($($rest)*);)?
                    }
                },
            }

            /// Records an event at the info level.
            pub macro info($($arg:tt)*) {
                if false {
                    $crate::tracing::__quiet!($($arg)*);
                }
            }

            /// Creates a span at the info level.
            pub macro info_span($($arg:tt)*) {
                $crate::tracing::__quiet_span!($($arg)*)
            }

            /// Writes the function back as it is.
            pub macro instrument {
                attr($($arg:tt)*) ($($item:tt)*) => {
                    $($item)*
                },
            }

            /// Creates a span at the given level.
            pub macro span {
                (target: $target:expr, $($rest:tt)*) => {{
                    if false {
                        let _ = &$target;
                    }
                    $crate::tracing::span!($($rest)*)
                }},
                (parent: $parent:expr, $($rest:tt)*) => {{
                    if false {
                        let _ = &$parent;
                    }
                    $crate::tracing::span!($($rest)*)
                }},
                ($level:expr, $($rest:tt)*) => {{
                    if false {
                        let _ = &$level;
                    }
                    $crate::tracing::__quiet_span!($($rest)*)
                }},
            }

            /// Records an event at the trace level.
            pub macro trace($($arg:tt)*) {
                if false {
                    $crate::tracing::__quiet!($($arg)*);
                }
            }

            /// Creates a span at the trace level.
            pub macro trace_span($($arg:tt)*) {
                $crate::tracing::__quiet_span!($($arg)*)
            }

            /// Records an event at the warn level.
            pub macro warn($($arg:tt)*) {
                if false {
                    $crate::tracing::__quiet!($($arg)*);
                }
            }

            /// Creates a span at the warn level.
            pub macro warn_span($($arg:tt)*) {
                $crate::tracing::__quiet_span!($($arg)*)
            }

            /// Names every argument of an event so that each one stays used,
            /// inside a branch that never runs.
            #[doc(hidden)]
            pub macro __quiet {
                ($(,)?) => {},
                (target: $value:expr $(, $($rest:tt)*)?) => {
                    let _ = &$value;
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
                (parent: $value:expr $(, $($rest:tt)*)?) => {
                    let _ = &$value;
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
                (name: $value:expr $(, $($rest:tt)*)?) => {
                    let _ = &$value;
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
                ({ $($field:tt)* } $(, $($rest:tt)*)?) => {
                    $crate::tracing::__quiet!($($field)*);
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
                ({ $key:expr } = $($rest:tt)*) => {
                    let _ = &$key;
                    $crate::tracing::__quiet_value!($($rest)*);
                },
                ($key:literal = $($rest:tt)*) => {
                    $crate::tracing::__quiet_value!($($rest)*);
                },
                ($message:literal $(, $($arg:tt)*)?) => {
                    let _ = $crate::error::__core::format_args!(
                        $message $(, $($arg)*)?
                    );
                },
                (? $($key:ident).+ $(, $($rest:tt)*)?) => {
                    let _ = &$($key).+;
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
                (% $($key:ident).+ $(, $($rest:tt)*)?) => {
                    let _ = &$($key).+;
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
                ($($key:ident).+ = $($rest:tt)*) => {
                    $crate::tracing::__quiet_value!($($rest)*);
                },
                ($($key:ident).+ $(, $($rest:tt)*)?) => {
                    let _ = &$($key).+;
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
            }

            /// Names a span's name and fields the way [`__quiet`] names an
            /// event's, then returns the empty span.
            #[doc(hidden)]
            pub macro __quiet_span {
                (target: $value:expr, $($rest:tt)*) => {{
                    if false {
                        let _ = &$value;
                    }
                    $crate::tracing::__quiet_span!($($rest)*)
                }},
                (parent: $value:expr, $($rest:tt)*) => {{
                    if false {
                        let _ = &$value;
                    }
                    $crate::tracing::__quiet_span!($($rest)*)
                }},
                ($name:expr $(, $($field:tt)*)?) => {{
                    if false {
                        let _ = &$name;
                        $($crate::tracing::__quiet!($($field)*);)?
                    }
                    $crate::tracing::Span::none()
                }},
            }

            /// Names a field value the way [`__quiet`] names a field.
            #[doc(hidden)]
            pub macro __quiet_value {
                (? $value:expr $(, $($rest:tt)*)?) => {
                    let _ = &$value;
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
                (% $value:expr $(, $($rest:tt)*)?) => {
                    let _ = &$value;
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
                ($value:expr $(, $($rest:tt)*)?) => {
                    let _ = &$value;
                    $($crate::tracing::__quiet!($($rest)*);)?
                },
            }
        }

        pub use self::imp_quiet::*;
    }
}
