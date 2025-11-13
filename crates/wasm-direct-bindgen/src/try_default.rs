use proc_macro2::TokenStream;
use quote::quote;
use syn::{Fields, FieldsNamed, FieldsUnnamed, Ident, ItemStruct, Result};

pub(super) fn expand(item: &mut ItemStruct) -> Result<TokenStream> {
    let ItemStruct {
        attrs: _,
        vis: _,
        struct_token: _,
        ident,
        generics,
        fields,
        semi_token: _,
    } = item;
    let span = ident.span();

    let mut derive_fields = |func| match fields {
        Fields::Named(FieldsNamed { named, .. }) => {
            let fields = named
                .iter()
                .filter_map(|field| field.ident.as_ref())
                .map(|ident| quote! { #ident: TryDefault::#func()? });
            quote! { #ident { #( #fields ),* } }
        }
        Fields::Unnamed(FieldsUnnamed { unnamed, .. }) => {
            let fields = unnamed.iter().map(|_| {
                quote! { TryDefault::#func()? }
            });
            quote! { #ident ( #( #fields ),* ) }
        }
        Fields::Unit => quote! { #ident },
    };

    let mut derive_fn = |func| {
        let derived = derive_fields(func);
        quote! {
            fn #func() -> ::core::result::Result<
                #ident #generics,
                <#ident #generics as TryDefault>::Error,
            > {
                Ok(#derived)
            }
        }
    };

    let func = Ident::new("try_default", span);
    let derive_fn_try_default = derive_fn(&func);

    let func = Ident::new("try_empty", span);
    let derive_fn_try_empty = derive_fn(&func);

    let func = Ident::new("try_full", span);
    let derive_fn_try_full = derive_fn(&func);

    Ok(quote! {
        impl #generics TryDefault for #ident #generics {
            #derive_fn_try_default
            #derive_fn_try_empty
            #derive_fn_try_full
        }
    })
}
