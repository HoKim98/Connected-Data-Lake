use proc_macro2::TokenStream;
use quote::quote;
use syn::{Error, ItemFn, Result, ReturnType, Signature};

pub(super) fn expand(
    _attrs_super: ::proc_macro::TokenStream,
    item: &mut ItemFn,
) -> Result<TokenStream> {
    let ItemFn {
        attrs,
        vis,
        sig,
        block,
    } = item;

    let Signature {
        constness,
        asyncness,
        unsafety,
        abi,
        fn_token,
        ident,
        generics,
        paren_token: _,
        inputs,
        variadic,
        output,
    } = sig;

    // Validate the `async` signature
    if asyncness.take().is_none() {
        let span = ident.span();
        let message = format_args!("the function must be `async`");
        return Err(Error::new(span, message));
    }

    let output = match output {
        ReturnType::Default => quote! { () },
        ReturnType::Type(_, ty) => quote! { #ty },
    };

    let stmts = &block.stmts;

    Ok(quote! {
        #(#attrs)*
        #vis #constness #unsafety #abi #fn_token #ident #generics
        (#inputs) #variadic -> #output {
            ::wasm_direct_core::try_block_on(async move {
                #(#stmts)*
            })
        }
    })
}
