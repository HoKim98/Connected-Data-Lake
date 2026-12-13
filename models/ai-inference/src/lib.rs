//! The model crate of every AI inference service: what each machine-
//! translated model crate repeats, defined once.
//!
//! A service crate holds one model's translated code alone, its `XxxConfig`
//! implementing [`config::Config`] and its `XxxForCausalLM` implementing
//! [`model::Model`] over the blocks of [`layer`] and [`rotary`], and one
//! [`serve!`] invocation. This crate supplies the rest: the OpenAI request
//! and response encodings ([`request`], [`response`], [`stream`],
//! [`error`]), the `tokenizer.json` reader ([`tokenizer`]), the chat
//! templates ([`template`]), the log-probability report ([`sampling`]), the
//! checkpoint placement ([`checkpoint`]), the generation loop
//! ([`generate`]) and the HTTP serving ([`serve`]).
//!
//! Source coordinates of the line notes below: APP = furiosa-llm 2026.3.0
//! `furiosa_llm/server/app.py`; the second line of each note names where
//! the call runs (`CPU` is the host).
#![feature(adt_const_params)]
#![feature(core_float_math)]
#![feature(decl_macro)]
#![no_std]

extern crate alloc;

pub mod checkpoint;
pub mod config;
pub mod consts;
pub mod error;
pub mod fp8;
pub mod generate;
pub mod layer;
pub mod model;
pub mod prompt;
pub mod request;
pub mod response;
pub mod rotary;
pub mod sampling;
pub mod serve;
pub mod stream;
pub mod template;
pub mod tensor;
pub mod tokenizer;

/// Registers the one HTTP handler of a model crate: `POST` on
/// `^/v1/(chat/)?completions/?$` over `L7/http`, serving `model` under
/// `name` from its checkpoint directory, chat requests through `template`
/// and text completion requests on their prompt as given. By default the
/// checkpoint is `name` under the gateway's `AI_INFERENCE_MODELS_ROOT`.
/// When unset, the guest uses the build account's value or the gateway's
/// working directory. A build account can supply its selected directory in
/// `AI_INFERENCE_CHECKPOINT`. An explicit `checkpoint` takes precedence.
///
/// ```ignore
/// ::cdl_model_ai_inference::serve! {
///     model = model::XxxForCausalLM,
///     template = ::cdl_model_ai_inference::template::Harmony,
///     name = "<organization>/<model>",
/// }
/// ```
///
/// The crate's `export` feature publishes the handler record and its route
/// manifest; a crate that links the model alone leaves it off.
pub macro serve(
    model = $model:ty,
    template = $template:path $({ $($field:tt)* })?,
    name = $name:literal
    $(, checkpoint = $checkpoint:literal)? $(,)?
) {
    #[cfg(feature = "export")]
    use $crate::serve::__private::{
        LazyHttpHandle, Result, export, wasm_direct_core,
    };

    /// The template type, named once so its fields build a struct literal.
    type Template = $template;

    static SERVICE: $crate::serve::Service<$model, Template> =
        // APP:483-484 OpenAIServingCompletion(llm, …), OpenAIServingChat(
        // CPU: the served model's state, built at compile time.
        $crate::serve_service!(
            $name,
            Template { $($($field)*)? }
            $(, $checkpoint)?
        );

    /// The one record `wasm-direct gateway` enters for every request this
    /// container's manifest selects.
    #[cfg_attr(
        feature = "export",
        $crate::serve::__private::offload(
            route = r"^/v1/(chat/)?completions/?$",
            method = "POST",
            protocol = "L7/http"
        )
    )]
    pub async fn handle(
        handle: $crate::serve::__private::HttpHandle,
    ) -> $crate::serve::__private::Result<
        $crate::serve::__private::HttpResponse,
    > {
        // APP:217,231 @router.post("/v1/completions"), ("/v1/chat/completions")
        // CPU: the handler; its model calls run as RNGD stages (model.rs).
        SERVICE.handle(handle).await
    }
}

#[doc(hidden)]
pub macro serve_service {
    ($name:literal, $template:expr, $checkpoint:literal) => {
        $crate::serve::Service::new($name, $checkpoint, $template)
    },
    ($name:literal, $template:expr) => {
        match option_env!("AI_INFERENCE_CHECKPOINT") {
            Some(directory) if !directory.is_empty() => {
                $crate::serve::Service::new($name, directory, $template)
            }
            _ => $crate::serve::Service::from_model_root(
                $name,
                option_env!("AI_INFERENCE_MODELS_ROOT"),
                $template,
            ),
        }
    },
}
