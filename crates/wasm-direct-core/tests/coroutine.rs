#![cfg(all(feature = "coroutine", feature = "std"))]
#![cfg(not(miri))]

use std::{cell::RefCell, panic::AssertUnwindSafe, rc::Rc};

use corosensei::{
    Coroutine, CoroutineResult,
    stack::{DefaultStack, Stack},
};

#[derive(Clone, Default)]
struct UniqueData(Rc<RefCell<u8>>);

impl Drop for UniqueData {
    fn drop(&mut self) {
        *self.0.borrow_mut() += 1
    }
}

#[test]
fn test_coroutine_corosensei() {
    // Create a coroutine stack
    let stack = DefaultStack::default();
    let stack_base = stack.base();
    let stack_limit = stack.limit();

    // Align the growing order
    let (stack_start, stack_end) = if stack_base <= stack_limit {
        (stack_base, stack_limit)
    } else {
        (stack_limit, stack_base)
    };

    // Create a unique data
    let data = UniqueData::default();

    // Create a coroutine
    let data_in_coroutine = data.clone();
    let mut coroutine = Coroutine::with_stack(stack, move |_yielder, ()| {
        let build_closure = move || {
            #[cold]
            #[inline(never)]
            fn call(
                #[expect(
                    unused_variables,
                    reason = "the frame panics before it reads the value; \
                              owning it is what the unwind carries"
                )]
                data: UniqueData,
            ) {
                panic!("invoked from `call`");
                #[expect(
                    unreachable_code,
                    reason = "the drop sits past the panic so the frame owns \
                              the value while it unwinds"
                )]
                drop(data)
            }

            let data = data_in_coroutine.clone();
            AssertUnwindSafe(move || {
                call(data.clone());
                drop(data)
            })
        };

        {
            let options =
                ::wasm_direct_core::panic::PanicHookOptions::default()
                    .no_backtrace()
                    .stack_range(stack_start.into(), stack_end.into());
            let closure = build_closure();
            let result = ::wasm_direct_core::panic::set_hook_and_catch_unwind(
                options, closure,
            );
            assert!(result.is_err());
        }
        {
            let closure = build_closure();
            let result = {
                ::std::panic::set_hook(Box::new(move |_| {}));
                let result = ::std::panic::catch_unwind(closure);
                drop(::std::panic::take_hook());
                result
            };
            assert!(result.is_err());
        }
    });

    match coroutine.resume(()) {
        CoroutineResult::Yield(()) => panic!("no `suspend` call"),
        CoroutineResult::Return(()) => {
            // Validate `refcnt`
            let expected = 1; // 1 (owned)
            let given = Rc::strong_count(&data.0);
            assert_eq!(expected, given);

            // Validate `drop` call count
            let expected = 5; // 1 (coroutine) + 2 (a panic) * 2 (panics)
            let given = *data.0.borrow();
            assert_eq!(expected, given);
        }
    }
}
