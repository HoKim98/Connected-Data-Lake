use darling::FromMeta;
use proc_macro2::TokenStream;
use quote::quote;
use syn::{
    Error, FnArg, Ident, ItemTrait, Path, Result, Signature, TraitItem,
    TraitItemFn, spanned::Spanned,
};

use crate::trait_fn::TraitFn;

#[derive(Debug, Default, FromMeta)]
#[darling(default, derive_syn_parse)]
struct Args {
    crate_name: Option<Path>,
    export: bool,
    guest: Option<bool>,
    interface: Option<bool>,
}

pub(super) fn expand(
    attrs_super: ::proc_macro::TokenStream,
    item: &mut ItemTrait,
) -> Result<TokenStream> {
    let ItemTrait {
        attrs,
        vis,
        unsafety,
        auto_token,
        restriction,
        trait_token,
        ident: trait_name,
        generics,
        colon_token: _,
        supertraits,
        brace_token: _,
        items,
    } = item;

    let Args {
        crate_name,
        export,
        guest,
        interface,
    } = ::syn::parse(attrs_super)?;

    // Drop unsupported tokens
    let span = trait_name.span();
    if let Some(token) = auto_token {
        let span = token.span();
        let message = format_args!("cannot use `auto` keyword with this trait");
        return Err(Error::new(span, message));
    }
    if restriction.is_some() {
        let message = format_args!("cannot use restriction with this trait");
        return Err(Error::new(span, message));
    }

    // Drop generics
    if !generics.params.is_empty() {
        let span = generics.params.span();
        let message = format_args!("cannot use generics with this trait");
        return Err(Error::new(span, message));
    }
    if !supertraits.is_empty() {
        let span = supertraits.span();
        let message = format_args!("cannot use super traits with this trait");
        return Err(Error::new(span, message));
    }

    // Parse the crate paths
    let crate_path = crate_name.unwrap_or_else(|| super::get_crate_path(span));

    // Parse items
    let mut fns = Vec::new();
    let mut raw_items = Vec::new();
    for item in items {
        let span = item.span();
        match item {
            // Parse functions
            TraitItem::Fn(TraitItemFn {
                attrs,
                sig,
                default,
                semi_token,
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
                if !generics.params.is_empty() && default.is_none() {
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
                    default: default.clone(),
                    semi_token,
                })
            }
            // just use the other items as-is
            TraitItem::Const(_)
            | TraitItem::Type(_)
            | TraitItem::Macro(_)
            | TraitItem::Verbatim(_) => raw_items.push(item),
            _ => {
                let message = format_args!(
                    "unsupported trait item is detected; It should be a bug!"
                );
                return Err(Error::new(span, message));
            }
        }
    }

    // Render the guest
    let guest = if guest.unwrap_or(true) {
        let fns_trait = fns
            .iter()
            .filter(|&f| !f.has_default_impl())
            .map(|f| f.render_guest(&crate_path));
        let fns_derive = fns
            .iter()
            .filter(|&f| f.has_default_impl())
            .map(|f| f.render_guest_derive(vis, &crate_path, trait_name));
        let fns_export = fns
            .iter()
            .filter(|&f| !f.has_default_impl())
            .map(|f| f.render_guest_export(vis, &crate_path, trait_name));

        quote! {
            #unsafety impl #trait_name for #crate_path::edma::guest::Guest {
                #(#fns_trait)*
            }

            #(#fns_derive)*
            #(#fns_export)*
        }
    } else {
        quote! {}
    };

    // Render the interface
    let interface = if interface.unwrap_or(true) {
        let fns_trait = fns.iter().map(|f| f.render_trait(&crate_path));
        quote! {
            #(#attrs)*
            #vis #unsafety #trait_token #trait_name {
                #(#fns_trait)*
                #(#raw_items)*
            }
        }
    } else {
        quote! {}
    };

    // Render the module
    let module = if export {
        let module_name = Ident::new(&format!("{trait_name}Module"), span);
        let link_name = Ident::new("__LINK", span);
        let fns_derive = fns
            .iter()
            .filter(|&f| !f.has_default_impl())
            .map(|f| f.render_module_derive(&crate_path, trait_name));
        let fns_link_module = fns
            .iter()
            .filter(|&f| !f.has_default_impl())
            .map(|f| f.render_module_link_module(trait_name));
        let fns_link_runtime =
            fns.iter().filter(|&f| !f.has_default_impl()).map(|f| {
                f.render_module_link_runtime(
                    &crate_path,
                    trait_name,
                    &module_name,
                    &link_name,
                )
            });
        let fns_trait = fns
            .iter()
            .filter(|&f| !f.has_default_impl())
            .map(|f| f.render_module_trait(&crate_path));

        quote! {
            #[doc = concat!(
                "A dyn-compatible version of [`",
                stringify!(#trait_name),
                "`] trait.",
            )]
            #vis trait #module_name {
                #(#fns_trait)*
            }

            impl<__Module> #module_name for __Module
            where
                __Module: #trait_name + 'static,
            {
                #(#fns_derive)*
            }

            #[doc = concat!(
                "Links the [`",
                stringify!(#module_name),
                "`] module to the generic linker.",
            )]
            pub(crate) fn __link_module<T>(
                linker: &mut T,
            ) -> #crate_path::result::Result<()>
            where
                T: #crate_path::runtime::Linker
            {
                #(#fns_link_module)*
                #crate_path::result::Result::Ok(())
            }

            #[doc = concat!(
                "Links the given module to the [`",
                stringify!(#trait_name),
                "`] trait.",
            )]
            #vis unsafe fn __link_runtime<__Module>(
                id: #crate_path::runtime::WorkId,
                module: *const __Module,
            ) -> #crate_path::result::Result<
                #crate_path::edma::link::LinkGuard<dyn #module_name>
            >
            where
                __Module: #module_name + 'static,
            {
                // Allocate
                //
                // The link is emitted only under `runtime`, whose `link`,
                // `unlink` and `with` mutate through an `UnsafeCell` with no
                // synchronisation and whose `assert_running` demands the
                // thread-local runtime; the datum is therefore per-thread, and
                // `runtime` is also what enables `feature(thread_local)`.
                #[thread_local]
                static #link_name: #crate_path::edma::link::Link<
                    dyn #module_name
                > = #crate_path::edma::link::core::default::Default::default();

                // Define
                #(#fns_link_runtime)*

                // Link
                #link_name.link(id, module)
            }
        }
    } else {
        quote! {}
    };

    Ok(quote! {
        #interface
        #guest
        #module
    })
}
