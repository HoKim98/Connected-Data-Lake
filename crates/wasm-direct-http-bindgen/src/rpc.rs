use darling::FromMeta;
use proc_macro2::{Literal, TokenStream};
use quote::quote;
use serde::Serialize;
use syn::{Error, Ident, ItemFn, Result, parse2};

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

/// Answers the tokens one annotated handler is replaced by.
///
/// The attribute arrives as a [`TokenStream`] of the shared crate and not of
/// the compiler's own, because the compiler's is a handle into a running
/// expansion and exists nowhere else: a caller that is not a macro cannot
/// build one, so a test of what this writes could not be written at all.
pub(super) fn expand(
    attrs: TokenStream,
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
    } = parse2(attrs)?;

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

    let link_manifest = format_link("manifest");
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

    // The manifest as the image carries it. A host that has loaded this guest
    // calls the two readers below, and a compiler reading the container it
    // emitted calls nothing, so the bytes are also placed under a name of
    // their own: one array, three ways of being asked about it.
    let manifest_bytes = Literal::byte_string(manifest_str.as_bytes());
    let manifest_size = Literal::usize_unsuffixed(manifest_str.len());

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
                #[unsafe(export_name = #link_manifest)]
                static MANIFEST: [u8; #manifest_size] = *#manifest_bytes;

                #[unsafe(export_name = #link_manifest_ptr)]
                extern "C" fn manifest_ptr() -> *const u8 {
                    MANIFEST.as_ptr()
                }

                #[unsafe(export_name = #link_manifest_len)]
                extern "C" fn manifest_len() -> usize {
                    MANIFEST.len()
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

#[cfg(test)]
mod tests {
    use quote::quote;
    use syn::parse_quote;

    use super::*;

    /// The handler an annotated route is written around.
    fn handler() -> ItemFn {
        parse_quote! {
            fn handle(
                request: Request,
                response: Response,
            ) -> Result<Response> {
                response.with_body(&request, FileType::Json)
            }
        }
    }

    /// Answers one expansion as the text a reader would see.
    fn expanded(attrs: TokenStream) -> String {
        let mut func = handler();
        expand(attrs, &mut func)
            .expect("the attribute expands")
            .to_string()
    }

    /// A route places its manifest bytes under a name and reads them back.
    ///
    /// The three spellings are asked for together because they are one
    /// declaration: a host that loaded the guest calls the two readers, and a
    /// compiler reading the emitted container finds the array by its name. A
    /// reader that answered about a second copy of the bytes would pass a
    /// test of either one alone.
    #[test]
    fn a_route_declares_its_manifest_under_a_name_it_reads_back() {
        let written = expanded(quote! {
            route = r"^/?$",
            method = "GET",
            arch = "CPU",
            protocol = "L7/http"
        });

        assert!(
            written.contains(
                r#"export_name = "wasm-direct::guest::rpc::http::manifest""#
            ),
            "the manifest bytes are named: {written}"
        );
        assert!(
            written.contains(
                r#"static MANIFEST : [u8 ; 69] = * b"{\"arch\":[\"CPU\"],\"method\":\"GET\",\"protocol\":[\"L7/http\"],\"path\":\"^/?$\"}\0""#
            ),
            "the named array is the serialized manifest: {written}"
        );
        assert!(
            written.contains("MANIFEST . as_ptr ()")
                && written.contains("MANIFEST . len ()"),
            "both readers answer about the named array: {written}"
        );
    }

    /// A route that states nothing still publishes an empty manifest object.
    #[test]
    fn a_route_that_states_nothing_declares_an_empty_manifest() {
        let written = expanded(TokenStream::new());

        assert!(
            written.contains(r#"static MANIFEST : [u8 ; 3] = * b"{}\0""#),
            "the empty manifest is two braces and a terminator: {written}"
        );
    }

    /// A handler under another name is refused rather than renamed.
    #[test]
    fn a_handler_under_another_name_is_refused() {
        let mut func: ItemFn = parse_quote! {
            fn serve() -> Result<Response> {
                Err(Error)
            }
        };
        let refusal = expand(TokenStream::new(), &mut func)
            .expect_err("the attribute refuses");

        assert_eq!(refusal.to_string(), "function name must be \"handle\"");
    }
}
