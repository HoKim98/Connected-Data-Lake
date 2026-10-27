use convert_case::{Case, Casing};
use darling::FromMeta;
use proc_macro2::TokenStream;
use quote::quote;
use syn::{Error, Ident, ItemStruct, Path, Result, spanned::Spanned};

#[derive(Debug, Default, FromMeta)]
#[darling(default, derive_syn_parse)]
struct Args {
    crate_name: Option<Path>,
}

pub(super) fn expand(
    attrs_super: ::proc_macro::TokenStream,
    item: &mut ItemStruct,
) -> Result<TokenStream> {
    let ItemStruct {
        attrs,
        vis,
        struct_token,
        ident,
        generics,
        fields,
        semi_token,
    } = item;

    let Args { crate_name } = ::syn::parse(attrs_super)?;

    // Drop generics
    if !generics.params.is_empty() {
        let span = generics.params.span();
        let message = format_args!("cannot use generics with this trait");
        return Err(Error::new(span, message));
    }

    // Parse the crate paths
    let span = ident.span();
    let crate_path = crate_name.unwrap_or_else(|| super::get_crate_path(span));

    // Format the metadata
    let name = ident.to_string();
    let name_flat = name.to_case(Case::Flat);
    let builder_name = Ident::new(&format!("{name}Builder"), span);
    let element_name = Ident::new(&format!("{name}Element"), span);
    let future_name = Ident::new(&format!("__{name}Future"), span);

    Ok(quote! {
        #(#attrs)*
        #vis #struct_token #ident #generics #fields #semi_token

        #[derive_const(Default)]
        #vis #struct_token #builder_name {
            _private: (),
        }

        type #future_name = impl #crate_path::edma::link::core::future::Future<
            Output = #crate_path::result::Result<
                #crate_path::epipe::ElementResult
            >
        >;

        impl<U> #crate_path::epipe::ElementBuilder<U, #element_name> for #builder_name
        where
            U: #crate_path::primitive::BigPrimitive,
        {
            fn instantiate(
                &self,
                args: #crate_path::epipe::Value,
                ctx: &mut #crate_path::epipe::ElementContext<U>,
            ) -> Result<#element_name> {
                // instantiate
                let template = #crate_path::epipe::from_value(args)?;
                let element = #element_name {
                    future: #crate_path::edma::link::core::option::Option::None,
                    buf_srcs: ctx.get_source_buffer_pools_array()?,
                    buf_sinks: <#ident as #crate_path::epipe::StaticElement>::link_sinks::<U>(&template, ctx)?,
                    srcs: #crate_path::edma::link::core::default::Default::default(),
                    srcs_overflow: false,
                    instance: #crate_path::edma::link::core::option::Option::None,
                    template,
                };

                // return
                Ok(element)
            }

            #[inline]
            fn name(&self) -> &str {
                #name_flat
            }

            #[inline]
            fn num_srcs(&self) -> usize {
                <#ident as #crate_path::epipe::StaticElement>::NUM_SRCS
            }
        }

        impl<U> #crate_path::epipe::ElementBuilder<U> for #builder_name
        where
            U: #crate_path::primitive::BigPrimitive + 'static,
        {
            fn instantiate(
                &self,
                args: #crate_path::epipe::Value,
                ctx: &mut #crate_path::epipe::ElementContext<U>,
            ) -> Result<#crate_path::epipe::DynElement<U>> {
                extern crate alloc as __alloc;
                let mut element = #crate_path::epipe::ElementBuilder::<U, #element_name>::instantiate(
                    self, args, ctx,
                )?;
                Ok(__alloc::boxed::Box::pin(element))
            }

            #[inline]
            fn name(&self) -> &str {
                #crate_path::epipe::ElementBuilder::<U, #element_name>::name(self)
            }

            #[inline]
            fn num_srcs(&self) -> usize {
                #crate_path::epipe::ElementBuilder::<U, #element_name>::num_srcs(self)
            }
        }

        #vis #struct_token #element_name {
            future: Option<#future_name>,
            buf_srcs: [#crate_path::epipe::EPipeBufQueue; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SRCS)],
            buf_sinks: [#crate_path::epipe::EPipeBufQueue; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SINKS)],
            // double buffering
            srcs: [[Option<#crate_path::epipe::EPipeBuf>; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SRCS)]; 2],
            srcs_overflow: bool,
            instance: Option<#ident>,
            template: <#ident as #crate_path::epipe::StaticElement>::Template,
        }

        impl<U> #crate_path::epipe::Element<U> for #element_name
        where
            U: #crate_path::primitive::Primitive,
        {
            #[inline]
            fn feed(
                self: #crate_path::edma::link::core::pin::Pin<&mut Self>,
                index: U,
                src: #crate_path::epipe::EPipeBuf,
            ) -> #crate_path::epipe::ElementFeedResult {
                // SAFETY: pin-project
                let this = unsafe { self.get_unchecked_mut() };

                // Do nothing if the index is too big
                let index = match index.try_to_usize() {
                    #crate_path::edma::link::core::option::Option::Some(index) => index,
                    #crate_path::edma::link::core::option::Option::None => {
                        return #crate_path::epipe::ElementFeedResult::Continue; // consumed
                    }
                };

                // Do nothing if the index is out of array
                if index >= <#ident as #crate_path::epipe::StaticElement>::NUM_SRCS {
                    return #crate_path::epipe::ElementFeedResult::Continue; // consumed
                }

                // Write
                let [src0, src1] = &mut this.srcs;
                if src0[index].is_none() {
                    src0[index] = #crate_path::edma::link::core::option::Option::Some(src);
                    #crate_path::epipe::ElementFeedResult::Continue
                } else if src1[index].is_none() {
                    src1[index] = #crate_path::edma::link::core::option::Option::Some(src);
                    #crate_path::epipe::ElementFeedResult::Continue
                } else {
                    #crate_path::epipe::ElementFeedResult::Retry(src)
                }
            }

            #[inline]
            fn name(&self) -> &str {
                #name_flat
            }
        }

        impl #crate_path::edma::link::core::future::Future for #element_name {
            type Output = #crate_path::result::Result<#crate_path::epipe::ElementResult>;

            fn poll(
                self: #crate_path::edma::link::core::pin::Pin<&mut Self>,
                cx: &mut #crate_path::edma::link::core::task::Context<'_>,
            ) -> #crate_path::edma::link::core::task::Poll<Self::Output> {
                #[define_opaque(#future_name)]
                #[inline]
                fn call(
                    template: &'static <#ident as #crate_path::epipe::StaticElement>::Template,
                    instance: &'static mut #crate_path::edma::link::core::option::Option<#ident>,
                    buf_srcs: &'static [#crate_path::epipe::EPipeBufQueue; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SRCS)],
                    buf_sinks: &'static mut [#crate_path::epipe::EPipeBufQueue; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SINKS)],
                    srcs: [#crate_path::edma::link::core::option::Option<#crate_path::epipe::EPipeBuf>; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SRCS)],
                ) -> #future_name {
                    async {
                        // initialize
                        let instance = match instance.as_mut() {
                            #crate_path::edma::link::core::option::Option::Some(instance) => instance,
                            #crate_path::edma::link::core::option::Option::None => {
                                *instance = #crate_path::edma::link::core::option::Option::Some(<#ident as #crate_path::epipe::StaticElement>::init(
                                    template,
                                    buf_srcs,
                                    &*buf_sinks,
                                ).await?);
                                unsafe { instance.as_mut().unwrap_unchecked() }
                            }
                        };
                        // invoke
                        <#ident as #crate_path::epipe::StaticElement>::call(instance, srcs, buf_sinks).await
                    }
                }

                // SAFETY: pin-project
                let this = unsafe { self.get_unchecked_mut() };

                // Instantiate future
                let future = match this.future.as_mut() {
                    // SAFETY: pin-project
                    #crate_path::edma::link::core::option::Option::Some(future) => future,
                    #crate_path::edma::link::core::option::Option::None => {
                        // Get srcs
                        // SAFETY: the lifetime is bound to the future
                        let buf_srcs = unsafe {
                            #crate_path::edma::link::core::mem::transmute::<
                                &[#crate_path::epipe::EPipeBufQueue; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SRCS)],
                                &'static [#crate_path::epipe::EPipeBufQueue; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SRCS)],
                            >(&this.buf_srcs)
                        };

                        // Get sinks
                        // SAFETY: the lifetime is bound to the future
                        let buf_sinks = unsafe {
                            #crate_path::edma::link::core::mem::transmute::<
                                &mut [#crate_path::epipe::EPipeBufQueue; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SINKS)],
                                &'static mut [#crate_path::epipe::EPipeBufQueue; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SINKS)],
                            >(&mut this.buf_sinks)
                        };

                        // Get template
                        // SAFETY: the lifetime is bound to the future
                        let template = unsafe {
                            #crate_path::edma::link::core::mem::transmute::<
                                &<#ident as #crate_path::epipe::StaticElement>::Template,
                                &'static <#ident as #crate_path::epipe::StaticElement>::Template,
                            >(&this.template)
                        };

                        // Get instance
                        // SAFETY: the lifetime is bound to the future
                        let instance = unsafe {
                            #crate_path::edma::link::core::mem::transmute::<
                                &mut #crate_path::edma::link::core::option::Option<#ident>,
                                &'static mut #crate_path::edma::link::core::option::Option<#ident>,
                            >(&mut this.instance)
                        };

                        // Read buffers
                        let mut srcs = [#crate_path::edma::link::core::option::Option::None; #crate_path::edma::link::core::gca!(<#ident as #crate_path::epipe::StaticElement>::NUM_SRCS)];
                        let [src0, src1] = &mut this.srcs;
                        #crate_path::edma::link::core::mem::swap(&mut srcs, src0);
                        #crate_path::edma::link::core::mem::swap(src0, src1);

                        // Instantiate
                        let future = call(template, instance, buf_srcs, buf_sinks, srcs);

                        // Store
                        this.future = #crate_path::edma::link::core::option::Option::Some(future);
                        unsafe { this.future.as_mut().unwrap_unchecked() }
                    }
                };

                // Handle
                // SAFETY: pin-project
                let future = unsafe { #crate_path::edma::link::core::pin::Pin::new_unchecked(future) };
                match future.poll(cx) {
                    #crate_path::edma::link::core::task::Poll::Pending => #crate_path::edma::link::core::task::Poll::Pending,
                    #crate_path::edma::link::core::task::Poll::Ready(result) => {
                        // Drop
                        this.future.take();

                        // Requeue
                        let [src0, _] = &this.srcs;
                        if src0.iter().any(|src| src.is_some()) {
                            cx.waker().wake_by_ref()
                        }

                        // Yield
                        #crate_path::edma::link::core::task::Poll::Ready(result)
                    },
                }
            }
        }
    })
}
