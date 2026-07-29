use convert_case::{Case, Casing};
use darling::FromMeta;
use proc_macro2::TokenStream;
use quote::quote;
use syn::{
    Error, FnArg, Ident, ItemFn, Path, PathArguments, PathSegment, Result,
    ReturnType, Type, TypePath, punctuated::Punctuated, spanned::Spanned,
    token,
};

#[derive(Debug, Default, FromMeta)]
#[darling(default, derive_syn_parse)]
struct Args {
    #[darling(default)]
    crate_name: Option<Path>,

    #[darling(default)]
    namespace: Option<String>,

    #[darling(default)]
    name: Option<String>,
}

pub(super) fn expand(
    attrs_super: ::proc_macro::TokenStream,
    item: &mut ItemFn,
) -> Result<TokenStream> {
    let ItemFn {
        attrs,
        vis,
        sig,
        block,
    } = item;

    let Args {
        crate_name,
        namespace,
        name,
    } = ::syn::parse(attrs_super)?;

    // Validate the `async` signature
    let asyncness = match sig.asyncness.take() {
        Some(token) => token,
        None => {
            let span = sig.ident.span();
            let message = format_args!("the function must be `async`");
            return Err(Error::new(span, message));
        }
    };

    // Parse the crate paths
    let ident = &sig.ident;
    let span = ident.span();
    let crate_path = crate_name.unwrap_or_else(|| super::get_crate_path(span));

    // Format the internal types
    let future = Ident::new(
        &format!("__{}Future", ident.to_string().to_case(Case::Pascal)),
        span,
    );
    let params = Ident::new(
        &format!("__{}Params", ident.to_string().to_case(Case::Pascal)),
        span,
    );
    let ret = Ident::new(
        &format!("__{}Return", ident.to_string().to_case(Case::Pascal)),
        span,
    );
    let state = Ident::new(
        &format!("__{}State", ident.to_string().to_case(Case::Pascal)),
        span,
    );

    let dylib_layout = Ident::new(
        &format!(
            "__{}_DYLIB_LAYOUT",
            ident.to_string().to_case(Case::UpperSnake)
        ),
        span,
    );
    let state_layout = Ident::new(
        &format!(
            "__{}_STATE_LAYOUT",
            ident.to_string().to_case(Case::UpperSnake)
        ),
        span,
    );

    // Format the link names
    let namespace = namespace.as_deref().unwrap_or("env").to_case(Case::Kebab);
    let name = name
        .unwrap_or_else(|| ident.to_string())
        .to_case(Case::Kebab);
    let format_link =
        |kind: &str| format!("wasm-direct::guest::{namespace}::{name}::{kind}");

    let link_alloc = format_link("alloc");
    let link_dealloc = format_link("dealloc");
    let link_start = format_link("start");
    let link_poll = format_link("poll");
    let link_drop = format_link("drop");

    // Format the input types
    let inputs = &sig.inputs;

    let mut inputs_ident = Vec::with_capacity(inputs.len());
    for arg in inputs.iter() {
        match arg {
            FnArg::Receiver(_) => {
                let span = arg.span();
                let message = format_args!(
                    "`self` parameter is only allowed in associated functions"
                );
                return Err(Error::new(span, message));
            }
            FnArg::Typed(p) => inputs_ident.push(&p.pat),
        }
    }

    // Format the output types
    let output = match &sig.output {
        ReturnType::Default => quote! { "()" },
        ReturnType::Type(_rarrow, ty) => quote! { #ty },
    };
    sig.output = {
        let rarrow = token::RArrow(span);
        let ty = Box::new(Type::Path(TypePath {
            qself: None,
            path: Path {
                leading_colon: None,
                segments: {
                    let mut segments = Punctuated::new();
                    segments.push(PathSegment {
                        ident: future.clone(),
                        arguments: PathArguments::None,
                    });
                    segments
                },
            },
        }));
        ReturnType::Type(rarrow, ty)
    };

    let stmts = &block.stmts;

    Ok(quote! {
        #[doc(hidden)]
        #vis type #future = impl #crate_path::edma::link::core::future::Future<
            Output = #output,
        >;

        #[doc(hidden)]
        #vis type #ret =
            #crate_path::edma::result::IntoReturn<#output>;

        #(#attrs)*
        #[define_opaque(#future)]
        #vis #sig {
            #[derive(Copy, Clone)]
            #[repr(C)]
            struct #params {
                #inputs
            }

            #[repr(C)]
            struct #state {
                future:
                    #crate_path::edma::link::core::mem::MaybeUninit<#future>,
                params:
                    #crate_path::edma::link::core::mem::MaybeUninit<#params>,
                ret: #ret,
            }

            const #dylib_layout:
                #crate_path::dylib::abi::GuestFutureLayout = {
                let future = #crate_path::edma::link::core::alloc::Layout::new::<
                    #future,
                >();
                let params = #crate_path::edma::link::core::alloc::Layout::new::<
                    #params,
                >();
                let ret = #crate_path::edma::link::core::alloc::Layout::new::<
                    #ret,
                >();
                #crate_path::dylib::abi::GuestFutureLayout::new(
                    future, params, ret,
                )
            };

            const #state_layout:
                #crate_path::edma::link::core::alloc::Layout =
                #crate_path::edma::link::core::alloc::Layout::new::<#state>();

            #[unsafe(export_name = #link_alloc)]
            extern "C" fn __alloc(
                layout: &mut #crate_path::edma::link::core::mem::MaybeUninit<
                    #crate_path::dylib::abi::GuestFutureLayout,
                >,
            ) -> *mut u8 {
                layout.write(#dylib_layout);

                extern crate alloc;
                unsafe { alloc::alloc::alloc(#state_layout) }
            }

            #[unsafe(export_name = #link_dealloc)]
            extern "C" fn __dealloc(ptr: *mut u8) {
                extern crate alloc;
                unsafe { alloc::alloc::dealloc(ptr, #state_layout) }
            }

            #[unsafe(export_name = #link_start)]
            extern "C" fn __start(
                __state: &'static mut #state,
            ) -> #crate_path::dylib::abi::GuestPoll {
                let #params { #(#inputs_ident),* } = unsafe {
                    __state.params.assume_init()
                };
                __state.future.write(#ident( #(#inputs_ident),* )); // start
                __poll(__state)
            }

            #[unsafe(export_name = #link_poll)]
            extern "C" fn __poll(
                state: &'static mut #state,
            ) -> #crate_path::dylib::abi::GuestPoll {
                unsafe {
                    let future =
                        #crate_path::edma::link::core::pin::Pin::new_unchecked(
                            state.future.assume_init_mut(),
                        );

                    match #crate_path::future::poll_once(future) {
                        #crate_path::edma::link::core::task::Poll::Pending => {
                            #crate_path::dylib::abi::GuestPoll::Pending
                        }
                        #crate_path::edma::link::core::task::Poll::Ready(
                            output,
                        ) => {
                            state.future.assume_init_drop();
                            state.ret.write(output);
                            #crate_path::dylib::abi::GuestPoll::Ready
                        }
                    }
                }
            }

            #[unsafe(export_name = #link_drop)]
            extern "C" fn __drop(state: &'static mut #state) {
                unsafe { state.future.assume_init_drop() }
            }

            #asyncness move {
                #(#stmts)*
            }
        }
    })
}
