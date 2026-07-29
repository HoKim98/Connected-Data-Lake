use proc_macro2::TokenStream;
use quote::quote;
use syn::{
    Error, FnArg, ImplItem, ImplItemFn, ItemImpl, Result, Signature,
    spanned::Spanned,
};

use crate::trait_fn::TraitFn;

pub(super) fn expand(
    _attrs_super: ::proc_macro::TokenStream,
    item: &mut ItemImpl,
) -> Result<TokenStream> {
    let ItemImpl {
        attrs,
        defaultness,
        unsafety,
        impl_token,
        generics,
        trait_,
        self_ty,
        brace_token: _,
        items,
    } = item;

    // Drop unsupported tokens
    let span = self_ty.span();
    let (not, path, for_) = match trait_ {
        Some((not, path, for_)) => (not, path, for_),
        None => {
            let message = format_args!("not a valid module impl");
            return Err(Error::new(span, message));
        }
    };

    // Parse the crate paths
    let crate_path = {
        let global = false;
        super::get_crate_path_by("crate", global, span)
    };

    // Parse items
    let mut fns = Vec::new();
    let mut raw_items = Vec::new();
    for item in items {
        let span = item.span();
        match item {
            // Parse functions
            ImplItem::Fn(ImplItemFn {
                attrs,
                vis: _,
                defaultness,
                sig,
                block,
            }) => {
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

                // Drop unsupported tokens
                let span = ident.span();
                if let Some(token) = defaultness {
                    let span = token.span();
                    let message = format_args!(
                        "cannot use `default` keyword with this function"
                    );
                    return Err(Error::new(span, message));
                }
                if let Some(token) = constness {
                    let span = token.span();
                    let message = format_args!(
                        "cannot use `const` keyword with this function"
                    );
                    return Err(Error::new(span, message));
                }
                if let Some(token) = abi {
                    let span = token.span();
                    let message = format_args!(
                        "cannot use `extern` keyword with this function"
                    );
                    return Err(Error::new(span, message));
                }
                if let Some(token) = variadic {
                    let span = token.span();
                    let message = format_args!(
                        "cannot use `...` variadic token with this function"
                    );
                    return Err(Error::new(span, message));
                }

                // Drop generics
                if !generics.params.is_empty() {
                    let span = generics.params.span();
                    let message = format_args!(
                        "cannot use generics with this trait functions"
                    );
                    return Err(Error::new(span, message));
                }

                // Validate inputs
                for input in &*inputs {
                    if let FnArg::Receiver(receiver) = input
                        && receiver.mutability.is_some()
                    {
                        let span = receiver.mutability.span();
                        let message = format_args!(
                            "cannot use a mutable reference with the receiver"
                        );
                        return Err(Error::new(span, message));
                    }
                }

                // Unwrap `asyncness`
                let asyncness = match asyncness {
                    Some(token) => *token,
                    None => {
                        let message = format_args!(
                            "cannot omit `async` keyword in this function"
                        );
                        return Err(Error::new(span, message));
                    }
                };

                fns.push(TraitFn {
                    attrs,
                    asyncness,
                    unsafety,
                    fn_token,
                    ident,
                    generics,
                    inputs,
                    output,
                    default: Some(block.clone()),
                    semi_token: &None,
                })
            }
            // just use the other items as-is
            ImplItem::Const(_)
            | ImplItem::Type(_)
            | ImplItem::Macro(_)
            | ImplItem::Verbatim(_) => raw_items.push(item),
            _ => {
                let message = format_args!(
                    "unsupported impl item is detected; It should be a bug!"
                );
                return Err(Error::new(span, message));
            }
        }
    }

    // Render the interface
    let interface = {
        let fns_trait =
            fns.iter().map(|f| f.render_blocking_trait(&crate_path));
        quote! {
            #(#attrs)*
            #defaultness #unsafety #impl_token #generics #not #path #for_ #self_ty {
                #(#fns_trait)*
                #(#raw_items)*
            }
        }
    };

    // Render the exports
    let fns_exports = fns.iter().map(|f| f.render_blocking_export());

    Ok(quote! {
        #interface
        #(#fns_exports)*
    })
}
