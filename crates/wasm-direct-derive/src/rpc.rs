use std::collections::BTreeSet;

use convert_case::{Case, Casing};
use darling::FromMeta;
use proc_macro2::TokenStream;
use quote::quote;
use syn::{Error, Expr, Ident, ItemFn, Result, TypePath, parse, parse_quote};

#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, FromMeta)]
enum Architecture {
    #[darling(rename = "CPU")]
    CPU,
    #[darling(rename = "DPU")]
    DPU,
    #[darling(rename = "eBPF")]
    eBPF,
}

impl Architecture {
    const fn as_str(&self) -> &str {
        match self {
            Self::CPU => "CPU",
            Self::DPU => "DPU",
            Self::eBPF => "eBPF",
        }
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, FromMeta)]
enum Method {
    #[darling(rename = "DELETE")]
    Delete,
    #[darling(rename = "GET")]
    Get,
    #[darling(rename = "HEAD")]
    Head,
    #[darling(rename = "PATCH")]
    Patch,
    #[darling(rename = "POST")]
    Post,
    #[darling(rename = "PUT")]
    Put,
}

impl Method {
    const fn as_str(&self) -> &str {
        match self {
            Self::Delete => "Delete",
            Self::Get => "Get",
            Self::Head => "Head",
            Self::Patch => "Patch",
            Self::Post => "Post",
            Self::Put => "Put",
        }
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, FromMeta)]
enum Protocol {
    #[darling(rename = "L7/http")]
    L7Http,
}

impl Protocol {
    const fn as_str(&self) -> &str {
        match self {
            Self::L7Http => "L7/http",
        }
    }
}

#[derive(Debug, Default, FromMeta)]
#[darling(default, derive_syn_parse)]
struct Args {
    #[darling(multiple)]
    arch: Vec<Architecture>,

    #[darling(multiple)]
    method: Vec<Method>,

    #[darling(multiple)]
    protocol: Vec<Protocol>,

    #[darling(default)]
    route: Option<String>,
}

pub(super) fn expand(attrs: ::proc_macro::TokenStream, func: &mut ItemFn) -> Result<TokenStream> {
    let ItemFn {
        attrs: fn_attrs,
        vis,
        sig,
        block,
    } = func;

    let Args {
        arch,
        method,
        protocol,
        route,
    } = parse(attrs)?;

    let ident = sig.ident.clone();
    {
        const NAME: &str = "handle";
        if ident != NAME {
            return Err(Error::new(
                ident.span(),
                format_args!("function name should be {NAME:?}"),
            ));
        }
    }

    let module_ident: Ident = Ident::new(&format!("__{ident}"), ident.span());
    let struct_ident: Ident = Ident::new(
        &format!("__guest_{ident}").to_case(Case::Pascal),
        ident.span(),
    );

    let sdk: TypePath = parse_quote!(::wasm_direct_sdk);
    let prelude: TypePath = parse_quote!(#sdk::prelude);
    let proto: TypePath = parse_quote!(#sdk::proto);
    // TODO: To be implemented
    let proto_entrypoint: TypePath = parse_quote!(#proto::http_entrypoint);
    let proto_impl: TypePath = parse_quote!(#proto::http);

    let arch = BTreeSet::from_iter(arch);
    let methods = BTreeSet::from_iter(method);
    let protocol = BTreeSet::from_iter(protocol);

    let metadata_proto_arch_len = arch.len();
    let metadata_proto_arch_data = arch.iter().map(|v| v.as_str());
    let metadata_proto_methods_len: Expr = {
        let len = methods.len();
        parse_quote!(#len)
    };
    let metadata_proto_methods_data: Vec<_> = methods
        .iter()
        .map(|method| Ident::new(method.as_str(), ident.span()))
        .map(|method| quote!(#proto_impl::Method::#method))
        .collect();
    let metadata_proto_protocol_len = protocol.len();
    let metadata_proto_protocol_data = protocol.iter().map(|v| v.as_str());
    let metadata_proto_route_data = route.as_deref().unwrap_or("/");

    let metadata_ident = |name| {
        Ident::new(
            &format!("__metadata_{name}").to_case(Case::UpperSnake),
            ident.span(),
        )
    };
    let metadata_constraints = metadata_ident("constraints");
    let metadata_kind = metadata_ident("kind");
    let metadata_path_name = metadata_ident("name");
    let metadata_path_namespace = metadata_ident("namespace");

    let metadata_proto_arch = metadata_ident("proto_arch");
    let metadata_proto_methods = metadata_ident("proto_methods");
    let metadata_proto_protocol = metadata_ident("proto_protocol");
    let metadata_proto_route = metadata_ident("proto_route");

    let fn_inputs = sig.inputs.iter();
    let fn_output = sig.output.clone();
    let call = quote!(#ident(request, response));

    let token_async = sig.asyncness;
    let use_async = cfg!(feature = "async");
    let fn_async = match token_async {
        Some(token) => {
            if !use_async {
                return Err(Error::new(
                    token.span,
                    "cannot use async fn without enabling \"async\" feature",
                ));
            }
            quote!(#token)
        }
        None => {
            if use_async {
                quote!(async)
            } else {
                quote!()
            }
        }
    };
    let invoke = match token_async {
        Some(_) => quote!(#call.await),
        None => call,
    };

    let no_std = {
        #[cfg(not(feature = "std"))]
        {
            let use_panic_handler = if use_async {
                quote! {}
            } else {
                quote! {
                    #[panic_handler]
                    fn panic_handler(info: &::core::panic::PanicInfo) -> ! {
                        compile_error!("TODO: To be implemented")
                    }
                }
            };

            quote! {
                #[global_allocator]
                static ALLOC: #sdk::dlmalloc::GlobalDlmalloc = #sdk::dlmalloc::GlobalDlmalloc;

                #use_panic_handler
            }
        }

        #[cfg(feature = "std")]
        quote! {}
    };

    Ok(quote! {
        mod #module_ident {
            #no_std

            mod metadata {
                pub(super) const #metadata_constraints: #prelude::metadata::Constraints = #prelude::metadata::Constraints {
                    max_fuel: 1 << 20,
                };
                // TODO: To be implemented!
                pub(super) const #metadata_kind: #prelude::metadata::Kind = #prelude::metadata::Kind::Http;
                pub(super) const #metadata_path_name: &str = env!("CARGO_CRATE_NAME");
                pub(super) const #metadata_path_namespace: &str = "default";

                pub(super) const #metadata_proto_methods: [#proto_impl::Method; #metadata_proto_methods_len] = [
                    #(
                        #metadata_proto_methods_data,
                    )*
                ];
                pub(super) const #metadata_proto_arch: [&str; #metadata_proto_arch_len] = [
                    #(
                        #metadata_proto_arch_data
                    )*
                ];
                pub(super) const #metadata_proto_protocol: [&str; #metadata_proto_protocol_len] = [
                    #(
                        #metadata_proto_protocol_data
                    )*
                ];
                pub(super) const #metadata_proto_route: &str = #metadata_proto_route_data;
            }

            // Define a custom type and implement the generated `Guest` trait for it which
            // represents implementing all the necessary exported interfaces for this
            // component.
            #vis struct #struct_ident;

            impl #prelude::metadata::Guest for #struct_ident {
                fn get_metadata() -> #prelude::metadata::Metadata {
                    #prelude::metadata::Metadata {
                        constraints: self::metadata::#metadata_constraints,
                        kind: self::metadata::#metadata_kind,
                        path: #prelude::metadata::Path {
                            name: self::metadata::#metadata_path_name.into(),
                            namespace: self::metadata::#metadata_path_namespace.into(),
                        },
                    }
                }
            }

            mod entrypoint {
                use super::super::*;

                impl #proto_entrypoint::Guest for super::#struct_ident {
                    fn get_metadata() -> #proto_entrypoint::Metadata {
                        #proto_entrypoint::Metadata {
                            methods: super::metadata::#metadata_proto_methods.into(),
                            route: super::metadata::#metadata_proto_route.into(),
                        }
                    }

                    #fn_async fn entrypoint(#(#fn_inputs),*) #fn_output {
                        #(#fn_attrs)*
                        #[inline]
                        #sig {
                            #block
                        }

                        #invoke
                    }
                }
            }

            // export! defines that the `Echo` struct defined below is going to define
            // the exports of the `world`, namely the `run` function.
            #prelude::export!(#struct_ident);
        }
    })
}
