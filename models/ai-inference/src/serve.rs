//! Source coordinates of the line notes: furiosa-llm 2026.3.0 `furiosa_llm/`:
//! APP = `server/app.py`, BASE = `server/serving_base.py`, CHAT =
//! `server/serving_chat.py`, CHATUTILS = `server/chat_utils.py`,
//! COMPLETIONS = `server/serving_completions.py`, ENGINE = `llm_engine.py`,
//! ERRORS = `errors.py`, MODELS = `server/models.py`, OUTPUTS = `outputs.py`,
//! PARAMS = `sampling_params.py`, PROTOCOL = `server/protocol.py` and UTILS
//! = `server/utils.py`. The second line of each note names where the call
//! runs: `CPU` is the host, which answers every request, and `RNGD` names a
//! generation step, whose model calls run as the stages the notes of each
//! model's `model.rs` name.

//! The HTTP serving of one model crate: the request decoding, the checkpoint
//! placement, the generation loop and the response encoding behind the one
//! handler [`crate::serve!`] registers.
//!
//! [`Service::handle`] reads the body and answers by the request path. A
//! chat request parses through [`crate::request::Chat`], renders the
//! template's prompt, drives the generation over the placed checkpoint, and
//! answers either one whole `chat.completion` through
//! [`crate::response::Completion`] or the server-sent event stream through
//! [`crate::stream::Chunk`], one event per generated token as it is decoded.
//! A text completion request (`/v1/completions`) parses through
//! [`crate::request::Completions`], continues its token-id or text prompt
//! as given, and answers one whole `text_completion` through
//! [`crate::response::TextCompletion`] or its event stream through
//! [`crate::stream::TextChunk`]. Every failure answers as a value through
//! [`crate::error::Error`].

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};
use core::{
    fmt::Write,
    ptr,
    sync::atomic::{AtomicPtr, AtomicU8, Ordering},
};

use dynmodel::json::Text;
use wasm_direct_core::{
    builtins::{clock, pipe},
    error::ErrorKind,
    fd::AsRawFd,
    fs::{File, FileOptions},
    futures::stream,
    path::PathBuf,
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::{
    checkpoint::{self, Placement},
    consts::{
        SSE_DONE,
        checkpoint::{STATE_FAILED, STATE_IDLE, STATE_LOADING, STATE_PLACED},
        serve::*,
    },
    error::{Error, Rejection},
    generate::{Generation, Step},
    model::Model,
    request::{Chat, Completions, Prompt, Sampling},
    response::{Completion, Finish, TextCompletion, TextLogprobs},
    sampling::Sample,
    stream::{Chunk, Delta, TextChunk},
    template::{Grammar, Reader, Template, Visible},
    tokenizer::{Tokenizer, Utf8},
};

/// The names the handler [`crate::serve!`] writes reaches through this
/// crate.
#[doc(hidden)]
pub mod __private {
    pub use ::wasm_direct_core::{self, export, result::Result};
    pub use ::wasm_direct_http::{
        HttpHandle, HttpResponse, LazyHttpHandle, offload,
    };
}

/// One served model: its name, its checkpoint directory, its template and
/// the placement the first decoding request makes.
pub struct Service<M: Model, T: Template> {
    name: &'static str,
    checkpoint: Checkpoint,
    template: T,
    state: AtomicU8,
    held: AtomicPtr<Placement<M, T::Grammar>>,
}

enum Checkpoint {
    Directory(&'static str),
    Account {
        build_directory: Option<&'static str>,
        build_root: Option<&'static str>,
    },
}

#[derive(Default)]
struct AccountPaths {
    directory: Option<String>,
    root: Option<String>,
}

/// Reads the gateway's exec-time environment when its filesystem exposes
/// procfs.
async fn account_paths() -> Option<AccountPaths> {
    let path = PathBuf::try_from("/proc/self/environ").ok()?;
    let file = File::open(&path, FileOptions::default().read_only())
        .await
        .ok()?;
    let read = async {
        let mut bytes = Vec::new();
        let mut start = 0;
        let mut paths = AccountPaths::default();
        loop {
            let offset = i64::try_from(bytes.len()).ok()?;
            let count = pipe::pread(
                file.fd.as_raw_fd(),
                offset,
                &mut bytes,
                4096,
                false,
            )
            .await
            .ok()?;
            let complete = bytes[start..].split_inclusive(|byte| *byte == 0);
            for entry in complete {
                let Some(entry) = entry.strip_suffix(&[0]) else {
                    break;
                };
                start += entry.len() + 1;
                let Ok(entry) = core::str::from_utf8(entry) else {
                    continue;
                };
                if let Some(directory) = entry
                    .strip_prefix("AI_INFERENCE_CHECKPOINT=")
                    .filter(|value| !value.is_empty())
                {
                    paths.directory = Some(String::from(directory));
                    return Some(paths);
                }
                if let Some(root) = entry
                    .strip_prefix("AI_INFERENCE_MODELS_ROOT=")
                    .filter(|value| !value.is_empty())
                {
                    paths.root.get_or_insert_with(|| String::from(root));
                }
            }
            if count == 0 {
                return Some(paths);
            }
        }
    }
    .await;
    file.close().await.ok()?;
    read
}

/// Answers one rejection as the status code and the JSON error body the
/// client receives, stating `message`.
async fn failure(
    handle: HttpHandle,
    rejection: Rejection,
    message: &str,
) -> Result<HttpResponse> {
    // BASE:15 ErrorResponse(message=message, type=err_type, code=…)
    // CPU: the empty body text.
    let mut body = String::new();
    Error {
        message,
        // BASE:12 err_type: str = "BadRequestError"
        // CPU: the error family.
        kind: rejection.kind(),
        parameter: None,
        code: None,
    }
    // APP:238 ORJSONResponse(content=generator.model_dump(), …)
    // CPU: the error body.
    .write_json(&mut body)
    // APP:238 ORJSONResponse(content=generator.model_dump(), …)
    // CPU: a write failure.
    .map_err(|_| ErrorKind::OutOfMemory)?;
    // APP:238 status_code=generator.code
    // CPU: the status line through the gateway.
    let mut response = handle.response(rejection.status()).await?;
    // APP:238 ORJSONResponse  (application/json)
    // CPU: the content type.
    response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
    // APP:238 ORJSONResponse(content=…)
    // CPU: the body sent.
    response.body(body.as_bytes()).await
}

/// Answers one rejection with its own sentence.
async fn reject(
    handle: HttpHandle,
    rejection: Rejection,
) -> Result<HttpResponse> {
    // BASE:9-15 def create_error_response(self, message, …)
    // CPU: the rejection's own sentence.
    failure(handle, rejection, rejection.message()).await
}

/// `sampling` with the seed of its draws: the request's own, or a fresh one
/// where the selection draws.
async fn seeded(sampling: Sampling) -> Result<Sampling> {
    // PROTOCOL:413 seed: int | None = None
    // CPU: a seeded or greedy request keeps its sampling.
    if sampling.seed.is_some() || crate::sampling::greedy(&sampling) {
        // PROTOCOL:413 seed: int | None = None
        // CPU: the sampling as given.
        return Ok(sampling);
    }
    // ENGINE:63 seed: int | None = None
    // CPU: room for a fresh seed.
    let mut random = [0_u8; size_of::<u64>()];
    // ENGINE:128 'The seed to initialize the random number generator …'
    // CPU: host random bytes.
    clock::fill_random(&mut random).await?;
    // CHAT:224 sampling_params = request.to_sampling_params(…)
    // CPU: the sampling with the fresh seed.
    Ok(Sampling {
        // ENGINE:63 seed: int | None = None
        // CPU: the bytes as a u64 seed.
        seed: Some(u64::from_le_bytes(random)),
        ..sampling
    })
}

/// One fresh completion identifier after `prefix`.
async fn identifier(prefix: &str) -> Result<String> {
    let mut random = [0_u8; ID_BYTES];
    // UTILS:30 return str(uuid.uuid4().hex)
    // CPU: host random bytes.
    clock::fill_random(&mut random).await?;
    // CHAT:293 request_id = f"chat-{random_uuid()}"
    // CPU: the id's prefix.
    let mut id = String::from(prefix);
    for byte in random {
        // UTILS:30 uuid.uuid4().hex
        // CPU: each byte in hex.
        write!(&mut id, "{byte:02x}").map_err(|_| ErrorKind::OutOfMemory)?;
    }
    // UTILS:30 return str(uuid.uuid4().hex)
    // CPU: the id.
    Ok(id)
}

impl<M: Model, T: Template> Service<M, T> {
    /// The service of `name` over the checkpoint in `checkpoint`.
    pub const fn new(
        name: &'static str,
        checkpoint: &'static str,
        template: T,
    ) -> Self {
        Self::with_checkpoint(name, Checkpoint::Directory(checkpoint), template)
    }

    /// The service of `name`, which also names its directory under `root`.
    pub const fn from_model_root(
        name: &'static str,
        root: Option<&'static str>,
        template: T,
    ) -> Self {
        Self::from_account(name, None, root, template)
    }

    /// The service of `name` with checkpoint paths supplied by its account.
    #[doc(hidden)]
    pub const fn from_account(
        name: &'static str,
        build_directory: Option<&'static str>,
        build_root: Option<&'static str>,
        template: T,
    ) -> Self {
        Self::with_checkpoint(
            name,
            Checkpoint::Account {
                build_directory,
                build_root,
            },
            template,
        )
    }

    const fn with_checkpoint(
        name: &'static str,
        checkpoint: Checkpoint,
        template: T,
    ) -> Self {
        Self {
            name,
            checkpoint,
            template,
            // APP:456 llm = load_llm_from_args(args, …)
            // CPU: no placement yet.
            state: AtomicU8::new(STATE_IDLE),
            // APP:456 llm = load_llm_from_args(args, …)
            // CPU: no placement held.
            held: AtomicPtr::new(ptr::null_mut()),
        }
    }

    async fn checkpoint_directory(&self) -> Result<PathBuf> {
        match self.checkpoint {
            Checkpoint::Directory(directory) => PathBuf::try_from(directory),
            Checkpoint::Account {
                build_directory,
                build_root,
            } => {
                let paths = account_paths().await.unwrap_or_default();
                if let Some(directory) = paths.directory.as_deref() {
                    return PathBuf::try_from(directory);
                }
                if let Some(root) = paths.root.as_deref() {
                    return Ok(PathBuf::try_from(root)?.join(self.name));
                }
                if let Some(directory) =
                    build_directory.filter(|value| !value.is_empty())
                {
                    return PathBuf::try_from(directory);
                }
                match build_root.filter(|value| !value.is_empty()) {
                    Some(root) => Ok(PathBuf::try_from(root)?.join(self.name)),
                    None => PathBuf::try_from(self.name),
                }
            }
        }
    }

    /// The placement this container holds.
    fn held(&self) -> Option<&'static Placement<M, T::Grammar>> {
        // APP:456 llm  (the loaded LLM)
        // CPU: the published placement.
        let raw = self.held.load(Ordering::Acquire);
        // APP:456 llm  (the loaded LLM)
        // CPU: the placement borrowed for the process lifetime.
        // SAFETY: the single installer publishes the allocation after
        // initialization and keeps it for the process lifetime; readers
        // borrow it immutably.
        unsafe { raw.as_ref() }
    }

    /// The placement, made by the first decoding request; concurrent
    /// arrivals answer service-unavailable while it loads.
    async fn placement(
        &self,
    ) -> core::result::Result<&'static Placement<M, T::Grammar>, Rejection>
    {
        // APP:456 llm = load_llm_from_args(args, …)
        // CPU: a placement made earlier.
        if let Some(placement) = self.held() {
            // APP:456 llm
            // CPU: that placement.
            return Ok(placement);
        }
        // APP:127-130 if llm.engine.is_alive(): … 503
        // CPU: the first request takes the loading state.
        match self.state.compare_exchange(
            STATE_IDLE,
            STATE_LOADING,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {}
            // APP:130 return Response(status_code=503)
            // CPU: a request during the load answers 503.
            Err(STATE_LOADING) => return Err(Rejection::CheckpointAbsent),
            // APP:130 return Response(status_code=503)
            // CPU: a failed placement answers 503.
            Err(_) => return Err(Rejection::CheckpointRejected),
        }
        // MODELS:14 model: str = args.model
        // CPU: the checkpoint directory path.
        let placed = match self.checkpoint_directory().await {
            Ok(directory) => {
                // MODELS:41-56 return LLM(model, fxb=fxb, …)
                // CPU: the checkpoint read and placed (checkpoint.rs notes).
                checkpoint::place::<M, T>(&directory, &self.template).await
            }
            // MODELS:41 return LLM(model, …)
            // CPU: an invalid path answers 503.
            Err(_) => Err(Rejection::CheckpointRejected),
        };
        match placed {
            Ok(placed) => {
                // APP:456 llm = load_llm_from_args(args, …)
                // CPU: the placement boxed for the process lifetime.
                let raw = Box::into_raw(Box::new(placed));
                // APP:456 llm = load_llm_from_args(args, …)
                // CPU: the placement published.
                self.held.store(raw, Ordering::Release);
                // APP:127-128 if llm.engine.is_alive(): return Response(200)
                // CPU: the placed state.
                self.state.store(STATE_PLACED, Ordering::Release);
                // APP:456 llm
                // CPU: the placement borrowed for the process lifetime.
                // SAFETY: the allocation stays published for the process
                // lifetime.
                Ok(unsafe { &*raw })
            }
            // A placement that awaits host memory returns to idle, so the
            // next request places it again once memory frees.
            Err(Rejection::CheckpointAbsent) => {
                // APP:130 return Response(status_code=503)
                // CPU: back to idle; a later request places it again.
                self.state.store(STATE_IDLE, Ordering::Release);
                // APP:130 return Response(status_code=503)
                // CPU: 503 while host memory frees.
                Err(Rejection::CheckpointAbsent)
            }
            Err(rejection) => {
                // APP:130 return Response(status_code=503)
                // CPU: the failed state.
                self.state.store(STATE_FAILED, Ordering::Release);
                // APP:130 return Response(status_code=503)
                // CPU: the rejection.
                Err(rejection)
            }
        }
    }

    /// Whether `requested` names this service: its whole name, or the name
    /// after its organization.
    fn serves(&self, requested: &Text<'_>) -> bool {
        // APP:201-202 for model in …data: if model.id == model_id:
        // CPU: the whole served name.
        requested.is(self.name)
            || self
                .name
                // APP:202 if model.id == model_id:
                // CPU: the name after the organization.
                .rsplit_once(ORGANIZATION_SEPARATOR)
                // APP:202 if model.id == model_id:
                // CPU: equal to the request's name.
                .is_some_and(|(_, own)| requested.is(own))
    }

    /// Answers one `POST /v1/chat/completions` or `POST /v1/completions`.
    pub async fn handle(&self, mut handle: HttpHandle) -> Result<HttpResponse> {
        // UTILS:102 body = await raw_request.body()
        // CPU: the request body through the gateway.
        let body = handle.body().await?;
        // UTILS:102 body = await raw_request.body()
        // CPU: a body past the bound.
        if body.len() > REQUEST_BYTES {
            // UTILS:107 raise HTTPException(status_code=400, …)
            // CPU: 413.
            return reject(handle, Rejection::Oversized).await;
        }
        // APP:217 @router.post("/v1/completions")
        // CPU: the path's route.
        if handle.path().trim_end_matches('/') == COMPLETIONS_PATH {
            // APP:222 openai_serving_completion.create_completion(…)
            // CPU: the text completion.
            return self.complete(handle, &body).await;
        }
        // UTILS:103 data = orjson.loads(body)
        // CPU: the body as UTF-8.
        let Some(request) = core::str::from_utf8(&body)
            // UTILS:103 data = orjson.loads(body)
            // CPU: valid UTF-8 alone.
            .ok()
            // APP:235 parse_request(raw_request, ChatCompletionRequest)
            // CPU: the chat request parsed (request.rs notes).
            .and_then(|text| Chat::<MESSAGES>::parse(text, T::REASONING))
        else {
            // UTILS:107 raise HTTPException(status_code=400, …)
            // CPU: 400.
            return reject(handle, Rejection::Malformed).await;
        };
        // APP:201-202 if model.id == model_id:
        // CPU: the request's model checked.
        if !self.serves(&request.model) {
            // APP:204-213 "code": "model_not_found", status_code=404
            // CPU: 404.
            return reject(handle, Rejection::UnknownModel).await;
        }
        if request
            .max_tokens
            // ERRORS:50-51 total = prompt_tokens + …; if total > max_model_len
            // CPU: a limit past the generation capacity.
            .is_some_and(|limit| limit > GENERATION_CAPACITY)
        {
            // ERRORS:52 raise ContextLengthExceededError(
            // CPU: 400.
            return reject(handle, Rejection::LimitExceeded).await;
        }
        // CHAT:294 created_time = int(time.time())
        // CPU: the wall clock seconds.
        let created = u64::try_from(clock::wall_clock_now().await?.as_second())
            // CHAT:294 int(time.time())
            // CPU: a clock ahead of the epoch alone.
            .map_err(|_| ErrorKind::InvalidData)?;
        // PARAMS:309 "max_tokens must be at least 1"
        // CPU: a zero limit answers an empty completion.
        if request.max_tokens == Some(0) {
            // CHAT:1206 response = ChatCompletionResponse(
            // CPU: the empty body text.
            let mut answer = String::new();
            Completion {
                id: CONTROL_ID,
                created,
                model: self.name,
                content: "",
                finish: Finish::Length,
                prompt_tokens: 0,
                completion_tokens: 0,
            }
            // CHAT:1206-1216 ChatCompletionResponse(…)
            // CPU: the empty completion's body.
            .write_json(&mut answer)
            // CHAT:1206 ChatCompletionResponse(…)
            // CPU: a write failure.
            .map_err(|_| ErrorKind::OutOfMemory)?;
            // APP:240 ORJSONResponse(content=generator.model_dump())
            // CPU: 200.
            let mut response = handle.ok().await?;
            // APP:240 ORJSONResponse  (application/json)
            // CPU: the content type.
            response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
            // APP:127 if llm.engine.is_alive():
            // CPU: the gateway's idle-decoder control header.
            response.append_header(HEADER_CONTROL, CONTROL_DECODER_IDLE);
            // APP:240 ORJSONResponse(content=…)
            // CPU: the body sent.
            return response.body(answer.as_bytes()).await;
        }
        // APP:456 llm = load_llm_from_args(args, …)
        // CPU: the placement, made by the first request.
        let placement = match self.placement().await {
            Ok(placement) => placement,
            // APP:130 return Response(status_code=503)
            // CPU: 503 while the checkpoint loads.
            Err(rejection) => return reject(handle, rejection).await,
        };
        let tokenizer = &placement.tokenizer;
        // CHAT:200-217 _make_request_with_harmony(…) / preprocess_chat(
        // CPU: the template's prompt text (template notes).
        let prompt = match self.template.prompt(&request, created) {
            Ok(prompt) => prompt,
            // CHAT:219-221 return self.create_error_response(str(e))
            // CPU: 400.
            Err(rejection) => return reject(handle, rejection).await,
        };
        // CHATUTILS:1551-1555 tokenizer.encode, request_prompt, …
        // CPU: the prompt's token ids (tokenizer.rs notes).
        let Some(tokens) = tokenizer.encode(&prompt) else {
            let rejection = Rejection::UnencodablePrompt;
            // CHAT:221 return self.create_error_response(str(e))
            // CPU: the first byte outside the vocabulary.
            let message = match tokenizer.first_unencodable(&prompt) {
                // CHAT:221 return self.create_error_response(str(e))
                // CPU: the message naming it.
                Some((offset, fragment)) => alloc::format!(
                    "The vocabulary rejected prompt byte {offset}: {fragment:?}."
                ),
                // CHAT:221 return self.create_error_response(str(e))
                // CPU: the rejection's own sentence.
                None => rejection.message().to_string(),
            };
            // CHAT:221 return self.create_error_response(str(e))
            // CPU: 400.
            return failure(handle, rejection, &message).await;
        };
        // PROTOCOL:305 messages: list[ChatCompletionMessageParam]
        // CPU: an empty prompt.
        if tokens.is_empty() {
            // PROTOCOL:305 messages: list[ChatCompletionMessageParam]
            // CPU: 400.
            return reject(handle, Rejection::EmptyConversation).await;
        }
        // PROTOCOL:432-433 max_tokens = default_sampling_params.get(…)
        // CPU: the crate's default limit.
        let limit = request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
        // ERRORS:50-51 total = prompt_tokens + …; if total > max_model_len
        // CPU: the prompt and its limit against the context.
        if tokens.len().saturating_add(limit) > SERVED_CONTEXT {
            // ERRORS:52 raise ContextLengthExceededError(
            // CPU: 413.
            return reject(handle, Rejection::ContextExceeded).await;
        }
        // CHAT:360 harmony_parsers = […]; OUTPUTS:339 decoders
        // CPU: the reader of the generated tokens.
        let Some(reader) = self.template.reader(tokenizer) else {
            // CHAT:360 get_streamable_parser_for_assistant()
            // CPU: 503.
            return reject(handle, Rejection::CheckpointRejected).await;
        };
        let stops: &'static [usize] = if request.ignore_eos {
            &[]
        } else {
            &placement.stops
        };
        // CHAT:224 sampling_params = request.to_sampling_params(…)
        // CPU: the sampling with its seed.
        let sampling = seeded(request.sampling).await?;
        // CHAT:314-316 result_generator = self.async_llm_engine.generate(
        // CPU: the generation state over the placed model.
        let Some(generation) = Generation::new(
            &placement.model,
            &tokens,
            limit,
            // CHAT:146-147 self.output_refiner_cls = …("gpt_oss")
            // CPU: the template's grammar, its start position.
            placement.grammar.clone(),
            // LOGITS:106 logits[..., : self.org_vocab_size]  (the vocabulary)
            // CPU: the whole logits row; the selection clamps to its width.
            usize::MAX,
            stops,
            // PROTOCOL:473 logprobs=self.top_logprobs if self.logprobs …
            // CPU: the report width.
            request.logprobs.then_some(request.top_logprobs),
        ) else {
            // CHAT:343-344 return self.create_error_response(str(e))
            // CPU: 500.
            return reject(handle, Rejection::DecodeFailed).await;
        };
        // CHAT:224 sampling_params = request.to_sampling_params(…)
        // CPU: the draws and the penalty's token set.
        let generation = generation.with_sampling(sampling, &tokens);
        // CHAT:293 request_id = f"chat-{random_uuid()}"
        // CPU: a fresh id.
        let id = identifier(ID_PREFIX).await?;
        // CHAT:296-300 stream = (request.stream and …)
        // CPU: the streaming switch.
        if request.stream == Some(true) {
            let live = Live::<M, T> {
                id,
                created,
                name: self.name,
                generation,
                reader,
                tokenizer,
                // CHAT:433-435 prompt_token_ids=(res.prompt_token_ids if …)
                // CPU: the prompt ids on the first event.
                prompt: request.return_token_ids.then_some(tokens),
                phase: Phase::Role,
            };
            // CHAT:309-316 return self.chat_completion_stream_generator(
            // CPU: the event stream.
            let events = stream::unfold(live, |mut live| async move {
                // CHAT:409 async for res in result_generator:
                // RNGD: the step's model stages (model.rs); CPU: the event.
                let event = live.next()?;
                // CHAT:439 yield f"data: {data}\n\n"
                // CPU: the event yielded.
                Some((event, live))
            });
            // APP:242 StreamingResponse(content=generator, …)
            // CPU: 200.
            let mut response = handle.ok().await?;
            // APP:242 media_type="text/event-stream"
            // CPU: the content type.
            response.append_header(HEADER_CONTENT_TYPE, CONTENT_STREAM);
            // APP:242 StreamingResponse(content=generator, …)
            // CPU: each event sent as it is written.
            return response.send_stream(events).await;
        }
        // CHAT:330-336 return await self.chat_completion_full_generator(
        // RNGD: every step's model stages (model.rs); CPU: the picks.
        let Some(whole) = Whole::collect(generation, reader, tokenizer) else {
            // CHAT:343-344 return self.create_error_response(str(e))
            // CPU: 500.
            return reject(handle, Rejection::DecodeFailed).await;
        };
        // CHAT:1206 response = ChatCompletionResponse(
        // CPU: the empty body text.
        let mut answer = String::new();
        Completion {
            id: &id,
            created,
            model: self.name,
            content: &whole.content,
            finish: whole.finish,
            // CHAT:1192 prompt_tokens=usage_prompt_tokens
            // CPU: the prompt's token count.
            prompt_tokens: tokens.len(),
            // CHAT:1193 completion_tokens=usage_completion_tokens
            // CPU: the completion's token count.
            completion_tokens: whole.tokens.len(),
        }
        // CHAT:1206-1216 ChatCompletionResponse(id=…, choices=…, …)
        // CPU: the body (response.rs notes).
        .write_json_with_reasoning(
            &mut answer,
            // CHAT:1187 token_ids=output.token_ids if request.return_token_ids
            // CPU: the generated ids on request.
            request.return_token_ids.then_some(whole.tokens.as_slice()),
            // CHAT:1215 prompt_token_ids=result.prompt_token_ids if …
            // CPU: the prompt ids on request.
            request.return_token_ids.then_some(tokens.as_slice()),
            // CHAT:1196 cached_tokens=usage_cached_prompt_tokens
            // CPU: zero cached tokens.
            Some(0),
            // CHAT:1173 ChatMessage(role=role, reasoning=reasoning_content, …)
            // CPU: the reasoning of a reasoning template.
            T::REASONING.then_some(whole.reasoning.as_str()),
            // CHAT:1181 logprobs=logprobs
            // CPU: the report on request.
            request.logprobs.then_some(whole.samples.as_slice()),
            // BASE:42 return tokenizer.decode(token_id)
            // CPU: a token's bytes.
            |token| tokenizer.piece_bytes(token),
        )
        // CHAT:1206 ChatCompletionResponse(…)
        // CPU: a write failure.
        .map_err(|_| ErrorKind::OutOfMemory)?;
        // APP:240 ORJSONResponse(content=generator.model_dump())
        // CPU: 200.
        let mut response = handle.ok().await?;
        // APP:240 ORJSONResponse  (application/json)
        // CPU: the content type.
        response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
        // APP:240 ORJSONResponse(content=…)
        // CPU: the body sent.
        response.body(answer.as_bytes()).await
    }

    /// Answers one `POST /v1/completions` whose `body` the handler read:
    /// the generation continues the prompt as given, outside every
    /// template.
    async fn complete(
        &self,
        handle: HttpHandle,
        body: &[u8],
    ) -> Result<HttpResponse> {
        let Some(request) =
            // APP:221 parse_request(raw_request, CompletionRequest)
            // CPU: the completion request parsed (request.rs notes).
            core::str::from_utf8(body).ok().and_then(Completions::parse)
        else {
            // UTILS:107 raise HTTPException(status_code=400, …)
            // CPU: 400.
            return reject(handle, Rejection::Malformed).await;
        };
        // APP:201-202 if model.id == model_id:
        // CPU: the request's model checked.
        if !self.serves(&request.model) {
            // APP:204-213 "code": "model_not_found", status_code=404
            // CPU: 404.
            return reject(handle, Rejection::UnknownModel).await;
        }
        if request
            .max_tokens
            // ERRORS:50-51 total = prompt_tokens + …; if total > max_model_len
            // CPU: a limit past the generation capacity.
            .is_some_and(|limit| limit > GENERATION_CAPACITY)
        {
            // ERRORS:52 raise ContextLengthExceededError(
            // CPU: 400.
            return reject(handle, Rejection::LimitExceeded).await;
        }
        // COMPLETIONS:67 created_time = int(time.time())
        // CPU: the wall clock seconds.
        let created = u64::try_from(clock::wall_clock_now().await?.as_second())
            // COMPLETIONS:67 int(time.time())
            // CPU: a clock ahead of the epoch alone.
            .map_err(|_| ErrorKind::InvalidData)?;
        // APP:456 llm = load_llm_from_args(args, …)
        // CPU: the placement, made by the first request.
        let placement = match self.placement().await {
            Ok(placement) => placement,
            // APP:130 return Response(status_code=503)
            // CPU: 503 while the checkpoint loads.
            Err(rejection) => return reject(handle, rejection).await,
        };
        let tokenizer = &placement.tokenizer;
        let tokens = match request.prompt {
            Prompt::Tokens(tokens) => tokens,
            Prompt::Text(prompt) => {
                // COMPLETIONS:90-92 self.tokenizer.encode(prompt["content"], …)
                // CPU: the text prompt's token ids (tokenizer.rs notes).
                match tokenizer.encode(&prompt.chars().collect::<String>()) {
                    Some(tokens) => tokens,
                    None => {
                        // COMPLETIONS:119 self.create_error_response(str(e))
                        // CPU: 400.
                        return reject(handle, Rejection::UnencodablePrompt)
                            .await;
                    }
                }
            }
        };
        // COMPLETIONS:82 parse_and_batch_prompt(request.prompt)
        // CPU: an empty prompt.
        if tokens.is_empty() {
            // COMPLETIONS:82 parse_and_batch_prompt(request.prompt)
            // CPU: 400.
            return reject(handle, Rejection::EmptyPrompt).await;
        }
        // COMPLETIONS:88 TokensPrompt(prompt_token_ids=prompt["content"])
        // CPU: an id past the vocabulary.
        if tokens.iter().any(|&token| token >= tokenizer.len()) {
            // COMPLETIONS:119 return self.create_error_response(str(e))
            // CPU: 400.
            return reject(handle, Rejection::UnknownToken).await;
        }
        // PROTOCOL:671 max_tokens: int | None = 16
        // CPU: 16 by default.
        let limit = request.max_tokens.unwrap_or(DEFAULT_COMPLETION_TOKENS);
        // COMPLETIONS:95-99 …_context_length(max_model_len=…, …)
        // CPU: the prompt and its limit against the context.
        if tokens.len().saturating_add(limit) > SERVED_CONTEXT {
            // ERRORS:52 raise ContextLengthExceededError(
            // CPU: 413.
            return reject(handle, Rejection::ContextExceeded).await;
        }
        let stops: &'static [usize] = if request.ignore_eos {
            &[]
        } else {
            &placement.stops
        };
        // COMPLETIONS:71 sampling_params = request.to_sampling_params(…)
        // CPU: the sampling with its seed.
        let sampling = seeded(request.sampling).await?;
        // COMPLETIONS:109-112 self.async_llm_engine.generate(prompt, …)
        // CPU: the generation state over the placed model.
        let Some(generation) = Generation::<M, T::Grammar>::new(
            &placement.model,
            &tokens,
            limit,
            None,
            // LOGITS:106 logits[..., : self.org_vocab_size]  (the vocabulary)
            // CPU: the whole logits row; the selection clamps to its width.
            usize::MAX,
            stops,
            request.logprobs,
        ) else {
            // COMPLETIONS:121-122 return self.create_error_response(…)
            // CPU: 500.
            return reject(handle, Rejection::DecodeFailed).await;
        };
        // COMPLETIONS:71 sampling_params = request.to_sampling_params(…)
        // CPU: the draws and the penalty's token set.
        let generation = generation.with_sampling(sampling, &tokens);
        // COMPLETIONS:66 request_id = f"cmpl-{random_uuid()}"
        // CPU: a fresh id.
        let id = identifier(COMPLETION_ID_PREFIX).await?;
        // COMPLETIONS:75-79 stream = (request.stream and …)
        // CPU: the streaming switch.
        if request.stream == Some(true) {
            let live = Continuation::<M, T::Grammar> {
                id,
                created,
                name: self.name,
                generation,
                tokenizer,
                // OUTPUTS:339 decoders: list[StreamDecoder] = [
                // CPU: the stream decoder.
                text: Utf8::default(),
                offset: 0,
                ids: request.return_token_ids,
                // COMPLETIONS:169-170 prompt_token_ids_to_return = …
                // CPU: the prompt ids on the first event.
                prompt: request.return_token_ids.then_some(tokens),
                phase: Phase::Tokens,
            };
            // COMPLETIONS:129-135 return self.completion_stream_generator(
            // CPU: the event stream.
            let events = stream::unfold(live, |mut live| async move {
                // COMPLETIONS:161 async for prompt_idx, output in …:
                // RNGD: the step's model stages (model.rs); CPU: the event.
                let event = live.next()?;
                // COMPLETIONS:201 yield f"data: {response_json}\n\n"
                // CPU: the event yielded.
                Some((event, live))
            });
            // APP:228 StreamingResponse(content=generator, …)
            // CPU: 200.
            let mut response = handle.ok().await?;
            // APP:228 media_type="text/event-stream"
            // CPU: the content type.
            response.append_header(HEADER_CONTENT_TYPE, CONTENT_STREAM);
            // APP:228 StreamingResponse(content=generator, …)
            // CPU: each event sent as it is written.
            return response.send_stream(events).await;
        }
        // COMPLETIONS:138-143 response = await self.completion_full_…(
        // RNGD: every step's model stages (model.rs); CPU: the picks.
        let Some(whole) = Continued::collect(generation, tokenizer) else {
            // COMPLETIONS:146 return self.create_error_response(str(e))
            // CPU: 500.
            return reject(handle, Rejection::DecodeFailed).await;
        };
        // COMPLETIONS:311 return CompletionResponse(
        // CPU: the empty body text.
        let mut answer = String::new();
        TextCompletion {
            id: &id,
            created,
            model: self.name,
            text: &whole.text,
            finish: whole.finish,
            // COMPLETIONS:303 prompt_tokens=usage_prompt_tokens
            // CPU: the prompt's token count.
            prompt_tokens: tokens.len(),
            // COMPLETIONS:304 completion_tokens=usage_completion_tokens
            // CPU: the completion's token count.
            completion_tokens: whole.tokens.len(),
        }
        // COMPLETIONS:311-317 CompletionResponse(id=…, …)
        // CPU: the body (response.rs notes).
        .write_json(
            &mut answer,
            // COMPLETIONS:292 token_ids=token_ids if request.return_token_ids
            // CPU: the generated ids on request.
            request.return_token_ids.then_some(whole.tokens.as_slice()),
            // COMPLETIONS:291 prompt_token_ids=prompt_token_ids if …
            // CPU: the prompt ids on request.
            request.return_token_ids.then_some(tokens.as_slice()),
            // COMPLETIONS:274-280 logprobs = self._create_completion_logprobs(
            // CPU: the report on request.
            request.logprobs.map(|_| TextLogprobs {
                samples: &whole.samples,
                offsets: &whole.offsets,
            }),
            // BASE:42 return tokenizer.decode(token_id)
            // CPU: a token's bytes.
            |token| tokenizer.piece_bytes(token),
        )
        // COMPLETIONS:311 CompletionResponse(…)
        // CPU: a write failure.
        .map_err(|_| ErrorKind::OutOfMemory)?;
        // APP:226 ORJSONResponse(content=generator.model_dump())
        // CPU: 200.
        let mut response = handle.ok().await?;
        // APP:226 ORJSONResponse  (application/json)
        // CPU: the content type.
        response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
        // APP:226 ORJSONResponse(content=…)
        // CPU: the body sent.
        response.body(answer.as_bytes()).await
    }
}

/// One whole text completion.
struct Continued {
    text: String,
    tokens: Vec<usize>,
    samples: Vec<Sample>,
    /// The completion text offset of every token.
    offsets: Vec<usize>,
    finish: Finish,
}

impl Continued {
    /// Runs `generation` to its end, decoding every token's bytes.
    fn collect<M: Model, G: Grammar>(
        mut generation: Generation<'_, M, G>,
        tokenizer: &Tokenizer,
    ) -> Option<Self> {
        // OUTPUTS:339 decoders: list[StreamDecoder] = [
        // CPU: the UTF-8 reader.
        let mut held = Utf8::default();
        let mut whole = Self {
            // COMPLETIONS:273 output_text = output.text
            // CPU: the empty text.
            text: String::new(),
            // COMPLETIONS:271 token_ids = output.token_ids
            // CPU: no token yet.
            tokens: Vec::new(),
            // COMPLETIONS:272 out_logprobs = output.logprobs
            // CPU: no report yet.
            samples: Vec::new(),
            // COMPLETIONS:330 out_text_offset: list[int] = []
            // CPU: no offset yet.
            offsets: Vec::new(),
            finish: Finish::Length,
        };
        loop {
            // COMPLETIONS:246 async for prompt_idx, output in result_generator:
            // RNGD: the step's model stages (model.rs); CPU: the pick.
            match generation.step()? {
                Step::Token { token, sample } => {
                    // COMPLETIONS:371-374 out_text_offset.append(…)
                    // CPU: the token's text offset.
                    whole.offsets.push(whole.text.len());
                    // OUTPUTS:501-535 def push_decode(self, token_ids)
                    // CPU: the token's text once its UTF-8 closes.
                    whole.text.push_str(&held.push(tokenizer.piece(token)?)?);
                    // COMPLETIONS:271 token_ids = output.token_ids
                    // CPU: the token kept.
                    whole.tokens.push(token);
                    // COMPLETIONS:272 out_logprobs = output.logprobs
                    // CPU: the token's report kept.
                    whole.samples.extend(sample);
                }
                Step::Finish(finish) => {
                    // OUTPUTS:537-543 def flush(self) -> str
                    // CPU: the bytes still held.
                    whole.text.push_str(&held.finish());
                    whole.finish = finish;
                    // COMPLETIONS:247 last_outputs_only[prompt_idx] = output
                    // CPU: the whole completion.
                    return Some(whole);
                }
            }
        }
    }
}

/// One live text completion stream: every generated token answers one event
/// as soon as its decode step ends.
struct Continuation<M: Model, G: 'static> {
    id: String,
    created: u64,
    name: &'static str,
    generation: Generation<'static, M, G>,
    tokenizer: &'static Tokenizer,
    /// The bytes of a character the tokens decoded so far leave open.
    text: Utf8,
    /// The completion text offset of the next token.
    offset: usize,
    /// Whether every event carries its token ids.
    ids: bool,
    /// The prompt tokens the first event carries.
    prompt: Option<Vec<usize>>,
    phase: Phase,
}

impl<M: Model, G: Grammar> Continuation<M, G> {
    /// The next event of the stream.
    fn next(&mut self) -> Option<Result<Vec<u8>>> {
        let tokenizer = self.tokenizer;
        // BASE:42 return tokenizer.decode(token_id)
        // CPU: a token's bytes.
        let piece = |token| tokenizer.piece_bytes(token);
        // COMPLETIONS:200 response_json = chunk.model_dump_json(…)
        // CPU: the empty event text.
        let mut events = String::new();
        let written = match self.phase {
            // COMPLETIONS:161 async for prompt_idx, output in result_generator:
            // RNGD: the step's model stages (model.rs); CPU: the pick.
            Phase::Role | Phase::Tokens => match self.generation.step() {
                Some(Step::Token { token, sample }) => {
                    let text = tokenizer
                        // OUTPUTS:405 decoders[o.index].push_decode(…)
                        // CPU: the token's bytes.
                        .piece(token)
                        // OUTPUTS:501-535 def push_decode(self, token_ids)
                        // CPU: the text once its UTF-8 closes.
                        .and_then(|bytes| self.text.push(bytes));
                    let offset = self.offset;
                    // COMPLETIONS:164-170 prompt_token_ids_to_return
                    // CPU: the prompt ids on the first event alone.
                    let prompt = self.prompt.take();
                    // COMPLETIONS:185 chunk = CompletionStreamResponse(
                    // CPU: the event once the text holds.
                    text.ok_or(core::fmt::Error).and_then(|text| {
                        // COMPLETIONS:374 out_text_offset[-1] + last_token_len
                        // CPU: the next token's offset.
                        self.offset += text.len();
                        TextChunk {
                            id: &self.id,
                            created: self.created,
                            model: self.name,
                            text: &text,
                            finish: None,
                        }
                        // COMPLETIONS:185-201 CompletionStreamResponse(…)
                        // CPU: the event (stream.rs notes).
                        .write_event(
                            &mut events,
                            // COMPLETIONS:196 token_ids=o.token_ids if …
                            // CPU: the token's id on request.
                            self.ids.then_some(core::slice::from_ref(&token)),
                            // COMPLETIONS:195 prompt_token_ids=…
                            // CPU: the prompt ids.
                            prompt.as_deref(),
                            // COMPLETIONS:176-182 self._create_completion_…(
                            // CPU: the token's report on request.
                            sample.as_ref().map(|sample| TextLogprobs {
                                // COMPLETIONS:176-182 (token_ids=…)
                                // CPU: the one sample.
                                samples: core::slice::from_ref(sample),
                                // COMPLETIONS:326 initial_text_offset: int = 0
                                // CPU: the token's offset.
                                offsets: core::slice::from_ref(&offset),
                            }),
                            piece,
                        )
                    })
                }
                Some(Step::Finish(finish)) => {
                    self.phase = Phase::Done;
                    // OUTPUTS:537-543 def flush(self) -> str
                    // CPU: the bytes still held.
                    let text = self.text.finish();
                    TextChunk {
                        id: &self.id,
                        created: self.created,
                        model: self.name,
                        text: &text,
                        // COMPLETIONS:194 finish_reason=o.finish_reason
                        // CPU: the closing event's reason.
                        finish: Some(finish),
                    }
                    // COMPLETIONS:185-201 CompletionStreamResponse(…); yield
                    // CPU: the closing event with its finish reason.
                    .write_event(
                        &mut events,
                        // COMPLETIONS:196 token_ids=o.token_ids if …
                        // CPU: an empty id list on request.
                        self.ids.then_some(&[][..]),
                        None,
                        None,
                        piece,
                    )
                }
                // COMPLETIONS:205-207 except ValueError … yield
                // CPU: a failed step ends the stream.
                None => Err(core::fmt::Error),
            },
            Phase::Done => {
                self.phase = Phase::Closed;
                // COMPLETIONS:236 yield "data: [DONE]\n\n"
                // CPU: the closing marker.
                return Some(Ok(SSE_DONE.as_bytes().to_vec()));
            }
            Phase::Closed => return None,
        };
        match written {
            // COMPLETIONS:201 yield f"data: {response_json}\n\n"
            // CPU: the event's bytes.
            Ok(()) => Some(Ok(events.into_bytes())),
            Err(_) => {
                self.phase = Phase::Closed;
                // COMPLETIONS:205-207 yield f"data: {data}\n\n"  (the error)
                // CPU: the stream ends.
                Some(Err(ErrorKind::InvalidData.into()))
            }
        }
    }
}

/// One whole completion.
struct Whole {
    content: String,
    reasoning: String,
    tokens: Vec<usize>,
    samples: Vec<Sample>,
    finish: Finish,
}

impl Whole {
    /// Runs `generation` to its end, reading every token through `reader`.
    fn collect<M: Model, G: Grammar>(
        mut generation: Generation<'_, M, G>,
        mut reader: impl Reader,
        tokenizer: &Tokenizer,
    ) -> Option<Self> {
        let mut whole = Self {
            // CHAT:1173 content=content
            // CPU: the empty content.
            content: String::new(),
            // CHAT:1173 reasoning=reasoning_content
            // CPU: the empty reasoning.
            reasoning: String::new(),
            // CHAT:999 token_ids = output.token_ids
            // CPU: no token yet.
            tokens: Vec::new(),
            // CHAT:1000 out_logprobs = output.logprobs
            // CPU: no report yet.
            samples: Vec::new(),
            finish: Finish::Length,
        };
        loop {
            // ENGINE:677 async def generate(…)  (one step)
            // RNGD: the step's model stages (model.rs); CPU: the pick.
            match generation.step()? {
                Step::Token { token, sample } => {
                    // CHAT:1026 … = parse_chat_output(token_ids)
                    // CPU: the token's visible text (template notes).
                    whole.append(reader.push(tokenizer, token)?);
                    // CHAT:999 token_ids = output.token_ids
                    // CPU: the token kept.
                    whole.tokens.push(token);
                    // CHAT:1000 out_logprobs = output.logprobs
                    // CPU: the token's report kept.
                    whole.samples.extend(sample);
                }
                Step::Finish(finish) => {
                    // OUTPUTS:537-543 def flush(self) -> str
                    // CPU: the bytes still held.
                    whole.append(reader.finish());
                    whole.finish = finish;
                    // CHAT:1178-1188 ChatCompletionResponseChoice(
                    // CPU: the whole completion.
                    return Some(whole);
                }
            }
        }
    }

    /// Appends one token's visible text.
    fn append(&mut self, visible: Visible) {
        // CHAT:1173 content=content
        // CPU: the token's content text appended.
        self.content.push_str(&visible.content);
        // CHAT:1173 reasoning=reasoning_content
        // CPU: the token's reasoning text appended.
        self.reasoning.push_str(&visible.reasoning);
    }
}

/// Where one completion stream stands.
#[derive(Copy, Clone)]
enum Phase {
    /// The role event comes next.
    Role,
    /// Token events come next.
    Tokens,
    /// The closing event comes next.
    Done,
    /// The stream ended.
    Closed,
}

/// One live completion stream: every generated token answers as soon as
/// its decode step ends.
struct Live<M: Model, T: Template> {
    id: String,
    created: u64,
    name: &'static str,
    generation: Generation<'static, M, T::Grammar>,
    reader: T::Reader,
    tokenizer: &'static Tokenizer,
    /// The prompt tokens, when the request asks for token ids.
    prompt: Option<Vec<usize>>,
    phase: Phase,
}

impl<M: Model, T: Template> Live<M, T> {
    /// Appends one `chat.completion.chunk` event to `events`.
    fn event(
        &self,
        events: &mut String,
        delta: Delta<'_>,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
    ) -> Option<()> {
        Chunk {
            id: &self.id,
            created: self.created,
            model: self.name,
            delta,
        }
        // CHAT:791-799 chunk = ChatCompletionStreamResponse(…); data = …
        // CPU: one chunk event (stream.rs notes).
        .write_event_with_ids(events, token_ids, prompt_token_ids)
        // CHAT:799 data = chunk.model_dump_json(exclude_unset=True)
        // CPU: a write failure reads None.
        .ok()
    }

    /// The events of one token's visible text: the reasoning, then the
    /// content; with token ids every token answers one content event that
    /// carries its id.
    fn visible(
        &self,
        visible: &Visible,
        token: Option<usize>,
    ) -> Option<String> {
        // CHAT:798 data = chunk.model_dump_json(exclude_unset=True)
        // CPU: the empty event text.
        let mut events = String::new();
        // CHAT:506-508 elif cur_channel == "analysis":
        // CPU: a reasoning piece.
        if !visible.reasoning.is_empty() {
            // CHAT:507 delta_message = DeltaMessage(reasoning=delta_text)
            // CPU: the reasoning event.
            self.event(
                &mut events,
                // CHAT:507 DeltaMessage(reasoning=delta_text)
                // CPU: the reasoning delta.
                Delta::Reasoning(&visible.reasoning),
                None,
                None,
            )?;
        }
        // CHAT:780 token_ids=output.token_ids if request.return_token_ids
        // CPU: the token's id on request.
        let ids = self.prompt.as_ref().and(token);
        // CHAT:489-490 a delta without text or token ids: continue
        // CPU: a content piece or an id to carry.
        if !visible.content.is_empty() || ids.is_some() {
            // CHAT:504-505 if cur_channel == "final": DeltaMessage(content=…)
            // CPU: the content event.
            self.event(
                &mut events,
                // CHAT:505 DeltaMessage(content=delta_text)
                // CPU: the content delta.
                Delta::Content(&visible.content),
                // CHAT:780 token_ids=output.token_ids
                // CPU: the id as a one-element list.
                ids.as_ref().map(core::slice::from_ref),
                None,
            )?;
        }
        // CHAT:799 yield f"data: {data}\n\n"
        // CPU: the token's events.
        Some(events)
    }

    /// The next chunk of the stream that carries bytes.
    fn next(&mut self) -> Option<Result<Vec<u8>>> {
        // CHAT:803-805 data = self.create_streaming_error_response(str(e))
        // CPU: the stream's failure.
        let failed = || Some(Err(ErrorKind::InvalidData.into()));
        match self.phase {
            Phase::Role => {
                self.phase = Phase::Tokens;
                // CHAT:438 data = chunk.model_dump_json(exclude_unset=True)
                // CPU: the empty event text.
                let mut events = String::new();
                let delta = match self.prompt {
                    Some(_) => Delta::RoleWithEmptyContent,
                    None => Delta::Role,
                };
                // CHAT:417-439 DeltaMessage(role=role, content="")
                // CPU: the role event.
                match self.event(
                    &mut events,
                    delta,
                    None,
                    // CHAT:433-435 prompt_token_ids=(res.prompt_token_ids …)
                    // CPU: the prompt ids on request.
                    self.prompt.as_deref(),
                ) {
                    // CHAT:439 yield f"data: {data}\n\n"
                    // CPU: the role event's bytes.
                    Some(()) => Some(Ok(events.into_bytes())),
                    // CHAT:803-805 self.create_streaming_error_response(str(e))
                    // CPU: the stream's failure.
                    None => failed(),
                }
            }
            Phase::Tokens => loop {
                // CHAT:409 async for res in result_generator:
                // RNGD: the step's model stages (model.rs); CPU: the pick.
                let Some(step) = self.generation.step() else {
                    self.phase = Phase::Closed;
                    // CHAT:806-813 "internal server error", status_code=…
                    // CPU: the stream ends.
                    return failed();
                };
                match step {
                    Step::Token { token, .. } => {
                        let Some(events) =
                            // CHAT:475-487 harmony_parser.process(…)
                            // CPU: the token's visible text (template notes).
                            self.reader.push(self.tokenizer, token).and_then(
                                // CHAT:503-508 DeltaMessage(content=…)
                                // CPU: the token's events.
                                |visible| self.visible(&visible, Some(token)),
                            )
                        else {
                            self.phase = Phase::Closed;
                            // CHAT:806-813 "internal server error"
                            // CPU: the stream ends.
                            return failed();
                        };
                        // CHAT:489-490 a delta without text or ids: continue
                        // CPU: a token without visible text answers nothing.
                        if !events.is_empty() {
                            // CHAT:799 yield f"data: {data}\n\n"
                            // CPU: the events' bytes.
                            return Some(Ok(events.into_bytes()));
                        }
                    }
                    Step::Finish(finish) => {
                        self.phase = Phase::Done;
                        // OUTPUTS:537-543 def flush(self) -> str
                        // CPU: the bytes still held.
                        let rest = self.reader.finish();
                        let ids =
                            // CHAT:780 token_ids=output.token_ids if …
                            // CPU: an empty id list on request.
                            self.prompt.as_ref().map(|_| -> &[usize] { &[] });
                        let delta = match ids {
                            // CHAT:773-781 …StreamChoice(…, finish_reason=…)
                            // CPU: the finish delta with an empty content.
                            Some(_) => Delta::FinishWithEmptyContent(finish),
                            // CHAT:773-781 …StreamChoice(…, finish_reason=…)
                            // CPU: the finish delta.
                            None => Delta::Finish(finish),
                        };
                        let events =
                            // CHAT:503-508 DeltaMessage(content=…)
                            // CPU: the events of the held text.
                            self.visible(&rest, None).and_then(|mut events| {
                                // CHAT:791-799 ChatCompletionStreamResponse(
                                // CPU: the finish event.
                                self.event(&mut events, delta, ids, None)?;
                                // CHAT:799 yield f"data: {data}\n\n"
                                // CPU: the events.
                                Some(events)
                            });
                        return match events {
                            // CHAT:799 yield f"data: {data}\n\n"
                            // CPU: the events' bytes.
                            Some(events) => Some(Ok(events.into_bytes())),
                            // CHAT:803-805 create_streaming_error_…
                            // CPU: the stream's failure.
                            None => failed(),
                        };
                    }
                }
            },
            Phase::Done => {
                self.phase = Phase::Closed;
                // CHAT:843 yield "data: [DONE]\n\n"
                // CPU: the closing marker.
                Some(Ok(SSE_DONE.as_bytes().to_vec()))
            }
            Phase::Closed => None,
        }
    }
}
