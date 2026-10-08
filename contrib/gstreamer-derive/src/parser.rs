//! The `Parser` derive: one element property per named field.

use convert_case::{Case, Casing};
use darling::{FromDeriveInput, FromField, ToTokens, ast::Data};
use proc_macro2::TokenStream;
use quote::quote;
use syn::{DeriveInput, Expr, Generics, Ident, Result, Type};

/// One named field and its `#[arg(...)]` options.
#[derive(Debug, FromField)]
#[darling(attributes(arg))]
struct Attribute {
    ident: Option<Ident>,
    ty: Type,

    /// The property takes its value at construction alone.
    #[darling(default)]
    construct_only: bool,

    /// The default value, parsed out of this string.
    #[darling(default)]
    default_value: Option<String>,

    /// The struct writes its own `default_<field>` function.
    #[darling(default)]
    default_value_external: bool,

    /// The default value as an expression.
    #[darling(default)]
    default_value_t: Option<Expr>,
}

/// The struct the derive reads.
#[derive(Debug, FromDeriveInput)]
#[darling(attributes(parser), supports(struct_named))]
struct Struct {
    ident: Ident,
    generics: Generics,
    data: Data<(), Attribute>,

    /// The path the GStreamer bindings go by in the caller, `gst` by default.
    #[darling(default)]
    module_gstreamer: Option<Ident>,
}

impl ToTokens for Struct {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        let Struct {
            ident,
            generics,
            data,
            module_gstreamer,
        } = self;

        let mod_gst = module_gstreamer
            .clone()
            .unwrap_or_else(|| Ident::new("gst", ident.span()));
        let mod_glib = quote! { ::#mod_gst::glib };

        let (imp, ty, wher) = generics.split_for_impl();
        let fields = data
            .as_ref()
            .take_struct()
            .expect("the derive takes named structs alone")
            .fields;

        let mut field_default_fn = Vec::with_capacity(fields.len());
        let mut field_default_kv = Vec::with_capacity(fields.len());
        let mut field_get = Vec::with_capacity(fields.len());
        let mut field_properties = Vec::with_capacity(fields.len());
        let mut field_set = Vec::with_capacity(fields.len());
        for Attribute {
            ident: field,
            ty,
            construct_only,
            default_value,
            default_value_external,
            default_value_t,
        } in fields
        {
            let field =
                field.as_ref().expect("a named struct names each field");
            let name = field.to_string().to_case(Case::Kebab);
            let default_fn =
                Ident::new(&format!("default_{field}"), field.span());
            let default_call = quote! { #ident::#default_fn() };

            if !*default_value_external {
                let value = match (default_value, default_value_t) {
                    (Some(value), _) => {
                        quote! { crate::parser::Field::parse_default(#value) }
                    }
                    (None, Some(value)) => quote! { #value },
                    (None, None) => {
                        quote! { ::std::default::Default::default() }
                    }
                };
                field_default_fn.push(quote! {
                    #[inline]
                    fn #default_fn() -> <#ty as crate::parser::Field<'static>>::Default {
                        #value
                    }
                });
            }

            field_default_kv.push(quote! { #field: #default_call.into() });

            field_get.push(quote! {
                #name => self.#field.to_value(),
            });

            let construct_only = construct_only.then(|| {
                quote! {
                    let builder = builder.construct_only();
                }
            });
            field_properties.push(quote! {{
                let builder = <#ty as crate::parser::Field>::builder(#name);
                let builder = <_ as crate::parser::Builder>::default_value(builder, #default_call);
                #construct_only
                builder.build()
            }});

            field_set.push(quote! {
                #name => {
                    let last = &self.#field;
                    let value = value.get().expect("Type checked upstream");
                    info!(
                        cat, imp = imp,
                        "Changing {name} from {last:?} to {value:?}",
                    );
                    self.#field = value;
                }
            });
        }

        tokens.extend(quote! {
            impl #imp #ident #ty #wher {
                #(#field_default_fn)*
            }

            impl #imp ::std::default::Default for #ident #ty #wher {
                fn default() -> Self {
                    Self {
                        #(#field_default_kv),*
                    }
                }
            }

            impl #imp Parser for #ident #ty #wher {
                type Store = ::std::sync::Mutex<Self>;

                #[inline]
                fn properties() -> &'static [#mod_glib::ParamSpec] {
                    use ::std::sync::LazyLock;

                    static ONCE: LazyLock<Vec<#mod_glib::ParamSpec>> = LazyLock::new(|| {
                        vec![#(#field_properties),*]
                    });
                    &*ONCE
                }

                #[inline]
                fn set_property(
                    &mut self,
                    cat: &#mod_gst::DebugCategory,
                    imp: &impl #mod_glib::subclass::types::ObjectSubclassExt,
                    id: usize,
                    value: &#mod_glib::Value,
                    pspec: &#mod_glib::ParamSpec,
                ) {
                    let name = pspec.name();
                    match name {
                        #(#field_set)*
                        _ => panic!("Invalid property: {name}"),
                    }
                }

                #[inline]
                fn property(&mut self, id: usize, pspec: &#mod_glib::ParamSpec) -> #mod_glib::Value {
                    let name = pspec.name();
                    match name {
                        #(#field_get)*
                        _ => panic!("Invalid property: {name}"),
                    }
                }
            }
        });
    }
}

/// Expands the derive for one struct.
pub(super) fn expand(input: &DeriveInput) -> Result<TokenStream> {
    let receiver = Struct::from_derive_input(input)?;
    Ok(quote!(#receiver))
}
