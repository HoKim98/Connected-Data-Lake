mod blocking;
mod element;
mod interface;
mod main_fn;
mod sandbox_export_fn;
mod trait_fn;
mod try_default;

const CRATE_NAME: &str = "wasm_direct_core";
const NAMESPACE: &str = "wasm-direct";

#[inline]
fn get_crate_path(span: ::proc_macro2::Span) -> ::syn::Path {
    let global = false;
    get_crate_path_by(CRATE_NAME, global, span)
}

fn get_crate_path_by(
    name: &str,
    global: bool,
    span: ::proc_macro2::Span,
) -> ::syn::Path {
    use syn::{
        Ident, Path, PathArguments, PathSegment, punctuated::Punctuated, token,
    };

    Path {
        leading_colon: if global {
            Some(token::PathSep(span))
        } else {
            None
        },
        segments: {
            let mut segments = Punctuated::new();
            segments.push(PathSegment {
                ident: Ident::new(name, span),
                arguments: PathArguments::None,
            });
            segments
        },
    }
}

#[proc_macro_attribute]
pub fn attribute_blocking(
    attrs: ::proc_macro::TokenStream,
    item: ::proc_macro::TokenStream,
) -> ::proc_macro::TokenStream {
    let mut item = ::syn::parse_macro_input!(item as ::syn::ItemImpl);
    self::blocking::expand(attrs, &mut item)
        .unwrap_or_else(::syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn attribute_interface(
    attrs: ::proc_macro::TokenStream,
    item: ::proc_macro::TokenStream,
) -> ::proc_macro::TokenStream {
    let mut item = ::syn::parse_macro_input!(item as ::syn::ItemTrait);
    self::interface::expand(attrs, &mut item)
        .unwrap_or_else(::syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn attribute_interface_internal(
    _attrs: ::proc_macro::TokenStream,
    item: ::proc_macro::TokenStream,
) -> ::proc_macro::TokenStream {
    let item: ::proc_macro2::TokenStream = item.into();
    ::quote::quote!(
        #[cfg_attr(
            feature = "runtime",
            ::wasm_direct_bindgen::attribute_interface(
                crate_name = crate,
                export = true,
            )
        )]
        #[cfg_attr(
            not(feature = "runtime"),
            ::wasm_direct_bindgen::attribute_interface(
                crate_name = crate,
            )
        )]
        #item
    )
    .into()
}

#[proc_macro_attribute]
pub fn attribute_main(
    attrs: ::proc_macro::TokenStream,
    item: ::proc_macro::TokenStream,
) -> ::proc_macro::TokenStream {
    let mut item = ::syn::parse_macro_input!(item as ::syn::ItemFn);
    self::main_fn::expand(attrs, &mut item)
        .unwrap_or_else(::syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn attribute_sandbox_export(
    attrs: ::proc_macro::TokenStream,
    item: ::proc_macro::TokenStream,
) -> ::proc_macro::TokenStream {
    let mut item = ::syn::parse_macro_input!(item as ::syn::ItemFn);
    self::sandbox_export_fn::expand(attrs, &mut item)
        .unwrap_or_else(::syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn attribute_static_element(
    attrs: ::proc_macro::TokenStream,
    item: ::proc_macro::TokenStream,
) -> ::proc_macro::TokenStream {
    let mut item = ::syn::parse_macro_input!(item as ::syn::ItemStruct);
    self::element::expand(attrs, &mut item)
        .unwrap_or_else(::syn::Error::into_compile_error)
        .into()
}

#[proc_macro_derive(TryDefault)]
pub fn derive_try_default(
    item: ::proc_macro::TokenStream,
) -> ::proc_macro::TokenStream {
    let mut item = ::syn::parse_macro_input!(item as ::syn::ItemStruct);
    self::try_default::expand(&mut item)
        .unwrap_or_else(::syn::Error::into_compile_error)
        .into()
}
