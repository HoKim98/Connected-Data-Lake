#![feature(macro_metavar_expr_concat)]

use ::polyasm_plugin_operator::{Name, Portable, consts::NAMESPACE};

/// The answer that reads the head word of its descriptor and adds one.
struct Echo;

impl Portable for Echo {
    unsafe fn portable(descriptor: *const u64) -> u64 {
        // SAFETY: the caller hands one whole descriptor.
        unsafe { descriptor.read() + 1 }
    }
}

/// Runs each row over one descriptor, and matches every name of the set.
macro_rules! rows {
    ($($variant:ident = $name:ident,)+) => {
        #[test]
        fn test_operator_rows() {
            let descriptor = [41_u64, 0];
            $(
                // SAFETY: the descriptor spans the words `Echo` reads.
                let answer = unsafe {
                    ::polyasm_plugin_operator::${concat(__, $name)}::<Echo>(
                        descriptor.as_ptr(),
                    )
                };
                assert_eq!(answer, 42);
                assert_eq!(stringify!($name).parse(), Ok(Name::$variant));
            )+
            let every = |name| match name {
                $(Name::$variant => stringify!($name),)+
            };
            assert_eq!(every(Name::Compact), "compact");
            assert_eq!("gemv".parse::<Name>(), Err(()));
            assert_eq!(NAMESPACE, "operator");
        }
    };
}

rows! {
    Gemm = gemm,
    GemmGrouped = gemm_grouped,
    Convolve = convolve,
    Pool = pool,
    MapUnary = map_unary,
    MapBinary = map_binary,
    Select = select,
    Gated = gated,
    Normalize = normalize,
    Softmax = softmax,
    Reduce = reduce,
    TopK = top_k,
    Scan = scan,
    Rotate = rotate,
    Gather = gather,
    Scatter = scatter,
    Convert = convert,
    Fill = fill,
    Attend = attend,
    MapTernary = map_ternary,
    Quantize = quantize,
    Compact = compact,
}
