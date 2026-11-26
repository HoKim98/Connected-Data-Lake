//! The function extension instruction set of PolyASM holds no function of its
//! own: the elementary functions a floating-point function unit evaluates,
//! the natural logarithm, the hyperbolic tangent, the logistic sigmoid and
//! the error function of one value and the runs of those and of the
//! exponential, the sine and the cosine, are methods of the one `Elementary`
//! trait of the math set (`polyasm-plugin-math`), each in its bound classes.

#![no_std]
