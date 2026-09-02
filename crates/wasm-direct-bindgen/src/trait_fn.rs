use convert_case::{Case, Casing};
use proc_macro2::TokenStream;
use quote::quote;
use syn::{
    Attribute, Block, FnArg, Generics, Ident, Pat, PatType, Path, ReturnType,
    Visibility, punctuated::Punctuated, token,
};

/// The declared argument count `clippy::too_many_arguments` tolerates.
///
/// Clippy reports a function once its declared argument count passes
/// `too-many-arguments-threshold`, and a tree that carries no `clippy.toml`
/// runs that lint on the default this value mirrors. A generated wrapper
/// copies the annotated argument list, so the macro reaches the same count
/// ahead of expansion and marks the signatures that pass it.
const TOO_MANY_ARGUMENTS_THRESHOLD: usize = 7;

#[derive(Clone, Debug)]
pub(super) struct TraitFn<'a> {
    pub(super) attrs: &'a [Attribute],
    pub(super) asyncness: token::Async,
    pub(super) unsafety: &'a Option<token::Unsafe>,
    pub(super) fn_token: &'a token::Fn,
    pub(super) ident: &'a Ident,
    pub(super) generics: &'a Generics,
    pub(super) inputs: &'a Punctuated<FnArg, token::Comma>,
    pub(super) output: &'a ReturnType,
    pub(super) default: Option<Block>,
    pub(super) semi_token: &'a Option<token::Semi>,
}

impl TraitFn<'_> {
    fn format_extern_fn_name(&self) -> Ident {
        let ident = self.ident;
        let span = ident.span();
        Ident::new(&format!("__{ident}"), span)
    }

    /// Renders the suppression `clippy::too_many_arguments` calls for.
    ///
    /// `extra` counts the parameters a generated signature adds ahead of the
    /// annotated ones, such as a receiver or a return slot. The suppression
    /// reaches an emitted item whose total passes
    /// [`TOO_MANY_ARGUMENTS_THRESHOLD`], and an empty stream reaches every
    /// shorter one, which leaves clippy free to report a long interface
    /// method to the crate that declares it.
    fn format_arity_suppression(&self, extra: usize) -> TokenStream {
        let count = extra + self.format_input_fields().count();
        if count > TOO_MANY_ARGUMENTS_THRESHOLD {
            quote! {
                #[allow(
                    clippy::too_many_arguments,
                    reason = "the generated wrapper copies the annotated \
            argument list, whose length the declaring interface method fixes"
                )]
            }
        } else {
            TokenStream::new()
        }
    }

    fn format_export_name(&self, trait_name: &Ident) -> String {
        format!(
            "{namespace}::interface::{trait_name}::{ident}",
            namespace = super::NAMESPACE,
            trait_name = trait_name.to_string().to_case(Case::Kebab),
            ident = self.ident.to_string().to_case(Case::Kebab),
        )
    }

    fn format_input_fields(&self) -> impl Iterator<Item = &PatType> + Clone {
        self.inputs.iter().filter_map(|arg| match arg {
            FnArg::Receiver(_) => None,
            FnArg::Typed(arg) => Some(arg),
        })
    }

    fn format_input_idents(&self) -> impl Iterator<Item = &Pat> {
        self.format_input_fields().map(|arg| &*arg.pat)
    }

    fn format_options(&self) -> Ident {
        let ident = self.ident;
        let span = ident.span();
        Ident::new(
            &format!(
                "__{ident}_OPTIONS",
                ident = ident.to_string().to_case(Case::UpperSnake),
            ),
            span,
        )
    }

    fn format_output_ty(&self) -> TokenStream {
        match self.output {
            ReturnType::Default => quote! { "()" },
            ReturnType::Type(_, ty) => quote! { #ty },
        }
    }

    pub(super) fn has_default_impl(&self) -> bool {
        self.default.is_some()
    }

    pub(super) fn render_blocking_export(&self) -> TokenStream {
        let &Self {
            attrs,
            asyncness,
            unsafety,
            fn_token,
            ident,
            generics: _,
            inputs: _,
            output,
            ref default,
            semi_token: _,
        } = self;

        // Format the input types
        let input_fields = self.format_input_fields();

        let arity_suppression = self.format_arity_suppression(0);
        quote! {
            #(#attrs)*
            #arity_suppression
            pub #asyncness #unsafety #fn_token #ident
            (#(#input_fields),*) #output #default
        }
    }

    pub(super) fn render_blocking_trait(
        &self,
        crate_path: &Path,
    ) -> TokenStream {
        let &Self {
            attrs: _,
            ref asyncness,
            unsafety,
            fn_token,
            ident,
            inputs,
            generics: _,
            output,
            default: _,
            semi_token: _,
        } = self;

        // Format the input types
        let input_idents = self.format_input_idents();

        // Format the options function
        let options = self.format_options();

        quote! {
            #[doc(hidden)]
            const #options: #crate_path::edma::link::LinkOptions =
                #crate_path::edma::link::LinkOptions::POLL_ONCE;

            #[inline]
            #asyncness #unsafety #fn_token #ident (#inputs) #output {
                self::#ident(#(#input_idents),*).await
            }
        }
    }

    pub(super) fn render_guest(&self, crate_path: &Path) -> TokenStream {
        let &Self {
            attrs,
            ref asyncness,
            unsafety,
            fn_token,
            ident,
            generics: _,
            inputs,
            output,
            default: _,
            semi_token: _,
        } = self;

        // Format the external function name
        let extern_fn_name = self.format_extern_fn_name();

        // Format the input types
        let input_idents = self.format_input_idents();

        // Handle the extern call
        quote! {
            #(#attrs)*
            #asyncness #unsafety #fn_token #ident (#inputs) #output {
                // Call
                let __ret = #crate_path::edma::result::Return::uninit();
                let id = unsafe {
                    self::#extern_fn_name(&__ret, #(#input_idents),*)
                };

                // Detect whether the work is complete.
                if id.is_nil() {
                    // SAFETY: The work is complete.
                    return unsafe { __ret.take() };
                }

                // Wait
                __ret.wait(id).await
            }
        }
    }

    pub(super) fn render_guest_derive(
        &self,
        vis: &Visibility,
        crate_path: &Path,
        trait_name: &Ident,
    ) -> TokenStream {
        let &Self {
            attrs,
            ref asyncness,
            unsafety,
            fn_token,
            ident,
            generics,
            inputs: _,
            output,
            default: _,
            semi_token: _,
        } = self;

        // Format the input types
        let input_fields = self.format_input_fields();
        let input_idents = self.format_input_idents();

        let arity_suppression = self.format_arity_suppression(0);
        quote! {
            #(#attrs)*
            #arity_suppression
            #[inline]
            #vis #asyncness #unsafety #fn_token #ident #generics
            (#(#input_fields),*) #output {
                #trait_name::#ident(
                    {
                        const __GUEST: #crate_path::edma::guest::Guest
                            = #crate_path::edma::link::core::default::Default::default();
                        &__GUEST
                    },
                    #(#input_idents),*
                ).await
            }
        }
    }

    pub(super) fn render_guest_export(
        &self,
        vis: &Visibility,
        crate_path: &Path,
        trait_name: &Ident,
    ) -> TokenStream {
        let &Self {
            attrs,
            ref asyncness,
            unsafety,
            fn_token,
            ident,
            generics,
            inputs: _,
            output,
            default: _,
            semi_token: _,
        } = self;

        // Format the external function name
        let extern_fn_name = self.format_extern_fn_name();

        // Format the link name
        let export_name = self.format_export_name(trait_name);

        // Format the input types
        let input_fields: Vec<_> = self.format_input_fields().collect();
        let input_idents: Vec<_> = self.format_input_idents().collect();

        // Format the output types
        let output_ty = self.format_output_ty();

        let arity_suppression = self.format_arity_suppression(0);
        let arity_suppression_raw = self.format_arity_suppression(1);
        quote! {
            #(#attrs)*
            #arity_suppression_raw
            #[inline]
            #vis unsafe #fn_token #extern_fn_name(
                __ret: *const #crate_path::edma::result::IntoReturn<
                    #output_ty
                >,
                #(#input_fields),*
            ) -> #crate_path::runtime::WorkId {
                #[link(wasm_import_module = "env")]
                unsafe extern "C" {
                    #[link_name = #export_name]
                    unsafe fn __spawn(
                        __ret: *const #crate_path::edma::result::IntoReturn<
                            #output_ty
                        >,
                        #(#input_fields),*
                    ) -> #crate_path::runtime::WorkId;
                }

                // SAFETY: Valid ABI
                unsafe { __spawn(__ret, #(#input_idents),*) }
            }

            #(#attrs)*
            #arity_suppression
            #[inline]
            #vis #asyncness #unsafety #fn_token #ident #generics
            (#(#input_fields),*) #output {
                // Call
                let __ret = #crate_path::edma::result::Return::uninit();
                // SAFETY: `__ret` is this call's own return slot, live and
                // aligned for the whole call, which is the obligation the
                // wrapper takes on for the pointer it is handed.
                let id = unsafe {
                    self::#extern_fn_name(
                        &raw const __ret,
                        #(#input_idents),*
                    )
                };

                // Detect whether the work is complete.
                if id.is_nil() {
                    // SAFETY: The work is complete.
                    return unsafe { __ret.take() };
                }

                // Wait
                __ret.wait(id).await
            }
        }
    }

    pub(super) fn render_module_derive(
        &self,
        crate_path: &Path,
        trait_name: &Ident,
    ) -> TokenStream {
        let &Self {
            attrs: _,
            ref asyncness,
            unsafety,
            fn_token,
            ident,
            generics: _,
            inputs: _,
            output: _,
            default: _,
            semi_token: _,
        } = self;

        // Format the external function name
        let extern_fn_name = self.format_extern_fn_name();

        // Format the input types
        let input_fields = self.format_input_fields();
        let input_idents = self.format_input_idents();

        // Format the output types
        let output_ty = self.format_output_ty();

        // Format the options function
        let options = self.format_options();

        // Handle the extern call
        quote! {
            #unsafety #fn_token #extern_fn_name (
                &'static self,
                __ret: &'static #crate_path::edma::result::IntoReturn<
                    #output_ty
                >,
                #(#input_fields),*
            ) -> #crate_path::runtime::WorkId {
                // Build a future state
                let mut future = #trait_name::#ident(self, #(#input_idents),*);

                // Parse options
                let options = <__Module as #trait_name>::#options;

                // Block on
                if options.force_blocking() {
                    // Block on the future
                    let result = #crate_path::future::block_on(future);

                    // Store
                    __ret.write(result);

                    // Return
                    return #crate_path::runtime::WorkId::NIL;
                }

                // Poll once
                if options.poll_once() {
                    // Try polling the future once
                    // SAFETY: The future must be `Unpin`.
                    let future = unsafe {
                        #crate_path::edma::link::core::pin::Pin::new_unchecked(&mut future)
                    };
                    let poll = #crate_path::future::poll_once(future);

                    if let #crate_path::edma::link::core::task::Poll::Ready(result) = poll {
                        // Store
                        __ret.write(result);

                        // Return
                        return #crate_path::runtime::WorkId::NIL;
                    }
                }

                // Get the current ID
                let work_id = #crate_path::runtime::WorkId::current();

                // Spawn
                #crate_path::runtime::spawn_local(#asyncness move {
                    // Wait
                    let result = future.await;

                    // Store
                    __ret.write(result);

                    // Wake
                    work_id.wake();
                })
            }
        }
    }

    pub(super) fn render_module_link_module(
        &self,
        trait_name: &Ident,
    ) -> TokenStream {
        // Format the external function name
        let extern_fn_name = self.format_extern_fn_name();

        // Format the link name
        let export_name = self.format_export_name(trait_name);

        // Format the input types
        let input_idents: Vec<_> = self.format_input_idents().collect();

        // Handle the extern call
        quote! {{
            let name = #export_name;
            // SAFETY: `__ret` is the return slot the linker hands this call,
            // which is the obligation the wrapper takes on for its pointer.
            let f = |__ret, #(#input_idents),*| unsafe {
                self::#extern_fn_name(__ret, #(#input_idents),*)
            };
            linker.wrap_func(name, f)?
        }}
    }

    pub(super) fn render_module_link_runtime(
        &self,
        crate_path: &Path,
        trait_name: &Ident,
        module_name: &Ident,
        link_name: &Ident,
    ) -> TokenStream {
        let &Self {
            attrs: _,
            asyncness: _,
            unsafety: _,
            fn_token,
            ident: _,
            generics: _,
            inputs: _,
            output: _,
            default: _,
            semi_token: _,
        } = self;

        // Format the external function name
        let extern_fn_name = self.format_extern_fn_name();

        // Format the link name
        let export_name = self.format_export_name(trait_name);

        // Format the input types
        let input_fields = self.format_input_fields();
        let input_idents = self.format_input_idents();

        // Format the output types
        let output_ty = self.format_output_ty();

        // Handle the extern call
        quote! {
            #[unsafe(export_name = #export_name)]
            unsafe extern "C" #fn_token #extern_fn_name (
                __ret: &'static #crate_path::edma::result::IntoReturn<
                    #output_ty
                >,
                #(#input_fields),*
            ) -> #crate_path::runtime::WorkId {
                #link_name.with(|__module| match __module {
                    Some(__module) => {
                        // create a handler
                        let handler = ::core::panic::AssertUnwindSafe(move || {
                            #module_name::#extern_fn_name(
                                __module,
                                __ret,
                                #(#input_idents),*
                            )
                        });

                        // execute
                        match #crate_path::panic::try_catch_unwind(handler) {
                            Some(id) => id,
                            None => {
                                // Store
                                // NOTE: `panic` is a fairly expensive operation
                                // to use as an error handler. In other words,
                                // panicking to handle errors is only to
                                // prevent unexpected behavior, and it does not
                                // function as an error handler itself.
                                // Therefore, the error code should always be
                                // fixed to `Other` when a panic occurs.
                                __ret.write_err(
                                    #crate_path::error::ErrorKind::Other
                                );

                                // Return
                                #crate_path::runtime::WorkId::NIL
                            }
                        }
                    },
                    None => {
                        // Store
                        __ret.write_err(
                            #crate_path::error::ErrorKind::Unsupported
                        );

                        // Return
                        #crate_path::runtime::WorkId::NIL
                    }
                })
            }
        }
    }

    pub(super) fn render_module_trait(&self, crate_path: &Path) -> TokenStream {
        let &Self {
            attrs: _,
            asyncness: _,
            unsafety,
            fn_token,
            ident: _,
            generics: _,
            inputs: _,
            output: _,
            default: _,
            semi_token: _,
        } = self;

        // Format the external function name
        let extern_fn_name = self.format_extern_fn_name();

        // Format the input types
        let input_fields = self.format_input_fields();

        // Format the output types
        let output_ty = self.format_output_ty();

        // Handle the extern call
        let arity_suppression = self.format_arity_suppression(2);
        quote! {
            #arity_suppression
            #unsafety #fn_token #extern_fn_name (
                &'static self,
                __ret: &'static #crate_path::edma::result::IntoReturn<
                    #output_ty
                >,
                #(#input_fields),*
            ) -> #crate_path::runtime::WorkId;
        }
    }

    pub(super) fn render_trait(&self, crate_path: &Path) -> TokenStream {
        let &Self {
            attrs,
            ref asyncness,
            unsafety,
            fn_token,
            ident,
            generics,
            inputs,
            output,
            ref default,
            semi_token,
        } = self;

        // Format the options function
        let options = self.format_options();

        // Handle the extern call
        quote! {
            #[doc(hidden)]
            const #options: #crate_path::edma::link::LinkOptions =
                #crate_path::edma::link::core::default::Default::default();

            #[expect(
                async_fn_in_trait,
                reason = "`TraitFn` holds a mandatory `async` token, so \
        every emitted method is an async trait method, and this runtime drives \
        the returned future on the executor that owns the guest, which fixes \
        the auto-trait bounds the lint asks a caller to spell out"
            )]
            #(#attrs)*
            #asyncness #unsafety #fn_token #ident #generics (#inputs) #output
            #default #semi_token
        }
    }
}
