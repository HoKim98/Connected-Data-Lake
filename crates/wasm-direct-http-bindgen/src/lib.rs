mod rpc;

#[proc_macro_attribute]
pub fn attribute_offload(
    attrs: ::proc_macro::TokenStream,
    func: ::proc_macro::TokenStream,
) -> ::proc_macro::TokenStream {
    let mut func = ::syn::parse_macro_input!(func as ::syn::ItemFn);
    self::rpc::expand(attrs.into(), &mut func)
        .unwrap_or_else(::syn::Error::into_compile_error)
        .into()
}
