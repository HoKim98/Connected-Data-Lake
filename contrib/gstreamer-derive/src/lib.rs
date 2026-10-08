//! The `Parser` derive of the GStreamer plugins: element properties out of a
//! struct's fields.

mod parser;

/// Derives `Parser` for a struct whose fields become element properties.
#[proc_macro_derive(Parser, attributes(arg))]
pub fn derive_parser(
    item: ::proc_macro::TokenStream,
) -> ::proc_macro::TokenStream {
    let input = ::syn::parse_macro_input!(item as ::syn::DeriveInput);
    self::parser::expand(&input)
        .unwrap_or_else(::syn::Error::into_compile_error)
        .into()
}
