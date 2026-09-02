use darling::FromMeta;
use proc_macro2::TokenStream;
use quote::quote;
use serde::Serialize;
use syn::{Error, Ident, ItemFn, Result, parse};

#[expect(
    clippy::upper_case_acronyms,
    non_camel_case_types,
    reason = "each variant is spelled the way the attribute renames it, so \
              the Rust name and the wire name are one spelling"
)]
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, FromMeta, Serialize)]
enum Architecture {
    #[darling(rename = "CPU")]
    CPU,
    #[darling(rename = "DPU")]
    DPU,
    #[darling(rename = "eBPF")]
    eBPF,
}

#[expect(
    clippy::upper_case_acronyms,
    reason = "each variant is the method name HTTP spells, so the Rust name \
              and the wire name are one spelling"
)]
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, FromMeta, Serialize)]
enum Method {
    #[darling(rename = "DELETE")]
    DELETE,
    #[darling(rename = "GET")]
    GET,
    #[darling(rename = "HEAD")]
    HEAD,
    #[darling(rename = "PATCH")]
    PATCH,
    #[darling(rename = "POST")]
    POST,
    #[darling(rename = "PUT")]
    PUT,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, FromMeta, Serialize)]
enum Protocol {
    #[darling(rename = "L7/http")]
    #[serde(rename = "L7/http")]
    L7Http,
}

#[derive(Serialize)]
struct Manifest {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    arch: Vec<Architecture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<Method>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    protocol: Vec<Protocol>,
    #[serde(rename = "path", skip_serializing_if = "Option::is_none")]
    route: Option<String>,
}

#[derive(Debug, Default, FromMeta)]
#[darling(default, derive_syn_parse)]
struct Args {
    #[darling(multiple)]
    arch: Vec<Architecture>,

    #[darling(default)]
    method: Option<Method>,

    #[darling(multiple)]
    protocol: Vec<Protocol>,

    #[darling(default)]
    route: Option<String>,
}

pub(super) fn expand(
    attrs: ::proc_macro::TokenStream,
    func: &mut ItemFn,
) -> Result<TokenStream> {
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
    let span = sig.ident.span();

    // Validate function name
    const NAME: &str = "handle";
    if ident != NAME {
        let message = format_args!("function name must be {NAME:?}");
        return Err(Error::new(span, message));
    }

    // Define a export function
    let export_ident = Ident::new(&format!("__{ident}_export"), span);
    let namespace = "rpc"; // static
    let name = "http"; // static

    // Format the link names
    let format_link =
        |kind: &str| format!("wasm-direct::guest::{namespace}::{name}::{kind}");

    let link_manifest_ptr = format_link("manifest-ptr");
    let link_manifest_len = format_link("manifest-len");

    // Format the manifest
    let manifest = Manifest {
        arch,
        method,
        protocol,
        route,
    };
    let manifest_str = match ::serde_json::to_string(&manifest) {
        Ok(mut s) => {
            // Append a trailing `\0`
            s.push('\0');
            s
        }
        Err(error) => {
            let message = format_args!("invalid manifest: {error}");
            return Err(Error::new(span, message));
        }
    };

    Ok(quote! {
        #(#fn_attrs)*
        #vis #sig #block

        #[doc(hidden)]
        #[export(
            crate_name = wasm_direct_core,
            namespace = #namespace,
            name = #name,
        )]
        async fn #export_ident(
            __handle: *mut LazyHttpHandle,
        ) -> Result<()> {
            // Defines a RPC manifest
            const _: () = {
                const MANIFEST: &str = #manifest_str;

                #[unsafe(export_name = #link_manifest_ptr)]
                extern "C" fn manifest_ptr() -> *const u8 {
                    MANIFEST.as_bytes().as_ptr()
                }

                #[unsafe(export_name = #link_manifest_len)]
                extern "C" fn manifest_len() -> usize {
                    MANIFEST.as_bytes().len()
                }
            };

            // SAFETY: The handle must be initialized by the host.
            let __handle = move || unsafe {
                __handle.as_mut_unchecked().assume_init()
            };

            if let Err(error) = handle(__handle()).await {
                let __handle = __handle();
                __handle.handle_error(error).await;
            }
            Ok(())
        }
    })
}
