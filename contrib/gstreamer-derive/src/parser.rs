use convert_case::{Case, Casing};
use darling::{FromDeriveInput, FromField, ToTokens, ast::Data};
use proc_macro2::TokenStream;
use quote::quote;
use syn::{DeriveInput, Expr, Generics, Ident, Result, Type};

#[derive(Debug, FromField)]
#[darling(attributes(arg))]
struct Attribute {
    ident: Option<Ident>,
    ty: Type,

    #[darling(default)]
    construct_only: bool,

    #[darling(default)]
    default_value: Option<String>,

    #[darling(default)]
    default_value_external: bool,

    #[darling(default)]
    default_value_t: Option<Expr>,
}

#[derive(Debug, FromDeriveInput)]
#[darling(attributes(parser), supports(struct_named))]
struct Struct {
    ident: Ident,
    generics: Generics,
    data: Data<(), Attribute>,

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
        let _ = module_gstreamer;

        let (imp, ty, wher) = generics.split_for_impl();
        let fields = data
            .as_ref()
            .take_struct()
            .expect("Should never be enum")
            .fields;

        let field_default_value = fields
            .iter()
            .map(|Attribute { ident: field, .. }| {
                let field = field.as_ref().expect("Should be named");
                let name =
                    Ident::new(&format!("default_{field}"), ident.span());
                quote! { #ident::#name() }
            })
            .collect::<Vec<_>>();

        let field_default_kv = fields
            .iter()
            .zip(&field_default_value)
            .map(|(Attribute { ident, .. }, default_value)| {
                let ident = ident.as_ref().expect("Should be named");
                quote! { #ident: #default_value.into() }
            })
            .collect::<Vec<_>>();

        let field_default_fn = fields.iter().filter_map(
            |Attribute {
                 ident,
                 ty,
                 default_value,
                 default_value_external,
                 default_value_t,
                 ..
             }| {
                let ident = ident.as_ref().expect("Should be named");
                let name = Ident::new(&format!("default_{ident}"), ident.span());

                if *default_value_external {
                    return None;
                }
                let default_value = match default_value.as_deref() {
                    Some(value) => quote! { crate::parser::Field::parse_default(#value) },
                    None => match default_value_t.as_ref() {
                        Some(value) => quote! { #value },
                        None => quote! { ::std::default::Default::default() },
                    },
                };

                Some(quote! {
                    #[inline]
                    fn #name() -> <#ty as crate::parser::Field<'static>>::Default {
                        #default_value
                    }
                })
            },
        );

        let field_properties = fields.iter().zip(&field_default_value).map(
            |(
                Attribute {
                    ident,
                    ty,
                    construct_only,
                    default_value: _,
                    default_value_external: _,
                    default_value_t: _,
                },
                default_value,
            )| {
                let ident = ident.as_ref().expect("Should be named");
                let name = ident.to_string().to_case(Case::Kebab);

                let construct_only = if *construct_only {
                    Some(quote! {
                        let builder = builder.construct_only();
                    })
                } else {
                    None
                };

                quote! {{
                    let builder = <#ty as crate::parser::Field>::builder(#name);
                    let builder = <_ as crate::parser::Builder>::default_value(builder, #default_value);
                    #construct_only
                    builder.build()
                }}
            },
        );

        let field_set = fields.iter().map(|Attribute { ident, .. }| {
            let ident = ident.as_ref().expect("Should be named");
            let name = ident.to_string().to_case(Case::Kebab);

            quote! {
                #name => {
                    let last = &self.#ident;
                    let value = value.get().expect("Type checked upstream");
                    info!(
                        cat, imp = imp,
                        "Changing {name} from {last:?} to {value:?}",
                    );
                    self.#ident = value;
                }
            }
        });

        let field_get = fields.iter().map(|Attribute { ident, .. }| {
            let ident = ident.as_ref().expect("Should be named");
            let name = ident.to_string().to_case(Case::Kebab);

            quote! {
                #name => self.#ident.to_value(),
            }
        });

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

pub(super) fn expand(input: &DeriveInput) -> Result<TokenStream> {
    let receiver = Struct::from_derive_input(input)?;
    Ok(quote!(#receiver))
}
