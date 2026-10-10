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
    builtins::clock, error::ErrorKind, futures::stream, path::PathBuf,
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
    checkpoint: &'static str,
    template: T,
    state: AtomicU8,
    held: AtomicPtr<Placement<M, T::Grammar>>,
}

/// Answers one rejection as the status code and the JSON error body the
/// client receives, stating `message`.
async fn failure(
    handle: HttpHandle,
    rejection: Rejection,
    message: &str,
) -> Result<HttpResponse> {
    let mut body = String::new();
    Error {
        message,
        kind: rejection.kind(),
        parameter: None,
        code: None,
    }
    .write_json(&mut body)
    .map_err(|_| ErrorKind::OutOfMemory)?;
    let mut response = handle.response(rejection.status()).await?;
    response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
    response.body(body.as_bytes()).await
}

/// Answers one rejection with its own sentence.
async fn reject(
    handle: HttpHandle,
    rejection: Rejection,
) -> Result<HttpResponse> {
    failure(handle, rejection, rejection.message()).await
}

/// `sampling` with the seed of its draws: the request's own, or a fresh one
/// where the selection draws.
async fn seeded(sampling: Sampling) -> Result<Sampling> {
    if sampling.seed.is_some() || crate::sampling::greedy(&sampling) {
        return Ok(sampling);
    }
    let mut random = [0_u8; size_of::<u64>()];
    clock::fill_random(&mut random).await?;
    Ok(Sampling {
        seed: Some(u64::from_le_bytes(random)),
        ..sampling
    })
}

/// One fresh completion identifier after `prefix`.
async fn identifier(prefix: &str) -> Result<String> {
    let mut random = [0_u8; ID_BYTES];
    clock::fill_random(&mut random).await?;
    let mut id = String::from(prefix);
    for byte in random {
        write!(&mut id, "{byte:02x}").map_err(|_| ErrorKind::OutOfMemory)?;
    }
    Ok(id)
}

impl<M: Model, T: Template> Service<M, T> {
    /// The service of `name` over the checkpoint in `checkpoint`.
    pub const fn new(
        name: &'static str,
        checkpoint: &'static str,
        template: T,
    ) -> Self {
        Self {
            name,
            checkpoint,
            template,
            state: AtomicU8::new(STATE_IDLE),
            held: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// The placement this container holds.
    fn held(&self) -> Option<&'static Placement<M, T::Grammar>> {
        let raw = self.held.load(Ordering::Acquire);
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
        if let Some(placement) = self.held() {
            return Ok(placement);
        }
        match self.state.compare_exchange(
            STATE_IDLE,
            STATE_LOADING,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {}
            Err(STATE_LOADING) => return Err(Rejection::CheckpointAbsent),
            Err(_) => return Err(Rejection::CheckpointRejected),
        }
        let placed = match PathBuf::try_from(self.checkpoint) {
            Ok(directory) => {
                checkpoint::place::<M, T>(&directory, &self.template).await
            }
            Err(_) => Err(Rejection::CheckpointRejected),
        };
        match placed {
            Ok(placed) => {
                let raw = Box::into_raw(Box::new(placed));
                self.held.store(raw, Ordering::Release);
                self.state.store(STATE_PLACED, Ordering::Release);
                // SAFETY: the allocation stays published for the process
                // lifetime.
                Ok(unsafe { &*raw })
            }
            // A placement that awaits host memory returns to idle, so the
            // next request places it again once memory frees.
            Err(Rejection::CheckpointAbsent) => {
                self.state.store(STATE_IDLE, Ordering::Release);
                Err(Rejection::CheckpointAbsent)
            }
            Err(rejection) => {
                self.state.store(STATE_FAILED, Ordering::Release);
                Err(rejection)
            }
        }
    }

    /// Whether `requested` names this service: its whole name, or the name
    /// after its organization.
    fn serves(&self, requested: &Text<'_>) -> bool {
        requested.is(self.name)
            || self
                .name
                .rsplit_once(ORGANIZATION_SEPARATOR)
                .is_some_and(|(_, own)| requested.is(own))
    }

    /// Answers one `POST /v1/chat/completions` or `POST /v1/completions`.
    pub async fn handle(&self, mut handle: HttpHandle) -> Result<HttpResponse> {
        let body = handle.body().await?;
        if body.len() > REQUEST_BYTES {
            return reject(handle, Rejection::Oversized).await;
        }
        if handle.path().trim_end_matches('/') == COMPLETIONS_PATH {
            return self.complete(handle, &body).await;
        }
        let Some(request) = core::str::from_utf8(&body)
            .ok()
            .and_then(|text| Chat::<MESSAGES>::parse(text, T::REASONING))
        else {
            return reject(handle, Rejection::Malformed).await;
        };
        if !self.serves(&request.model) {
            return reject(handle, Rejection::UnknownModel).await;
        }
        if request
            .max_tokens
            .is_some_and(|limit| limit > GENERATION_CAPACITY)
        {
            return reject(handle, Rejection::LimitExceeded).await;
        }
        let created = u64::try_from(clock::wall_clock_now().await?.as_second())
            .map_err(|_| ErrorKind::InvalidData)?;
        if request.max_tokens == Some(0) {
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
            .write_json(&mut answer)
            .map_err(|_| ErrorKind::OutOfMemory)?;
            let mut response = handle.ok().await?;
            response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
            response.append_header(HEADER_CONTROL, CONTROL_DECODER_IDLE);
            return response.body(answer.as_bytes()).await;
        }
        let placement = match self.placement().await {
            Ok(placement) => placement,
            Err(rejection) => return reject(handle, rejection).await,
        };
        let tokenizer = &placement.tokenizer;
        let prompt = match self.template.prompt(&request, created) {
            Ok(prompt) => prompt,
            Err(rejection) => return reject(handle, rejection).await,
        };
        let Some(tokens) = tokenizer.encode(&prompt) else {
            let rejection = Rejection::UnencodablePrompt;
            let message = match tokenizer.first_unencodable(&prompt) {
                Some((offset, fragment)) => alloc::format!(
                    "The vocabulary rejected prompt byte {offset}: {fragment:?}."
                ),
                None => rejection.message().to_string(),
            };
            return failure(handle, rejection, &message).await;
        };
        if tokens.is_empty() {
            return reject(handle, Rejection::EmptyConversation).await;
        }
        let limit = request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
        if tokens.len().saturating_add(limit) > SERVED_CONTEXT {
            return reject(handle, Rejection::ContextExceeded).await;
        }
        let Some(reader) = self.template.reader(tokenizer) else {
            return reject(handle, Rejection::CheckpointRejected).await;
        };
        let stops: &'static [usize] = if request.ignore_eos {
            &[]
        } else {
            &placement.stops
        };
        let sampling = seeded(request.sampling).await?;
        let Some(generation) = Generation::new(
            &placement.model,
            &tokens,
            limit,
            placement.grammar.clone(),
            tokenizer.len(),
            stops,
            request.logprobs.then_some(request.top_logprobs),
        ) else {
            return reject(handle, Rejection::DecodeFailed).await;
        };
        let generation = generation.with_sampling(sampling, &tokens);
        let id = identifier(ID_PREFIX).await?;
        if request.stream == Some(true) {
            let live = Live::<M, T> {
                id,
                created,
                name: self.name,
                generation,
                reader,
                tokenizer,
                prompt: request.return_token_ids.then_some(tokens),
                phase: Phase::Role,
            };
            let events = stream::unfold(live, |mut live| async move {
                let event = live.next()?;
                Some((event, live))
            });
            let mut response = handle.ok().await?;
            response.append_header(HEADER_CONTENT_TYPE, CONTENT_STREAM);
            return response.send_stream(events).await;
        }
        let Some(whole) = Whole::collect(generation, reader, tokenizer) else {
            return reject(handle, Rejection::DecodeFailed).await;
        };
        let mut answer = String::new();
        Completion {
            id: &id,
            created,
            model: self.name,
            content: &whole.content,
            finish: whole.finish,
            prompt_tokens: tokens.len(),
            completion_tokens: whole.tokens.len(),
        }
        .write_json_with_reasoning(
            &mut answer,
            request.return_token_ids.then_some(whole.tokens.as_slice()),
            request.return_token_ids.then_some(tokens.as_slice()),
            Some(0),
            T::REASONING.then_some(whole.reasoning.as_str()),
            request.logprobs.then_some(whole.samples.as_slice()),
            |token| tokenizer.piece_bytes(token),
        )
        .map_err(|_| ErrorKind::OutOfMemory)?;
        let mut response = handle.ok().await?;
        response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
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
            core::str::from_utf8(body).ok().and_then(Completions::parse)
        else {
            return reject(handle, Rejection::Malformed).await;
        };
        if !self.serves(&request.model) {
            return reject(handle, Rejection::UnknownModel).await;
        }
        if request
            .max_tokens
            .is_some_and(|limit| limit > GENERATION_CAPACITY)
        {
            return reject(handle, Rejection::LimitExceeded).await;
        }
        let created = u64::try_from(clock::wall_clock_now().await?.as_second())
            .map_err(|_| ErrorKind::InvalidData)?;
        let placement = match self.placement().await {
            Ok(placement) => placement,
            Err(rejection) => return reject(handle, rejection).await,
        };
        let tokenizer = &placement.tokenizer;
        let tokens = match request.prompt {
            Prompt::Tokens(tokens) => tokens,
            Prompt::Text(prompt) => {
                match tokenizer.encode(&prompt.chars().collect::<String>()) {
                    Some(tokens) => tokens,
                    None => {
                        return reject(handle, Rejection::UnencodablePrompt)
                            .await;
                    }
                }
            }
        };
        if tokens.is_empty() {
            return reject(handle, Rejection::EmptyPrompt).await;
        }
        if tokens.iter().any(|&token| token >= tokenizer.len()) {
            return reject(handle, Rejection::UnknownToken).await;
        }
        let limit = request.max_tokens.unwrap_or(DEFAULT_COMPLETION_TOKENS);
        if tokens.len().saturating_add(limit) > SERVED_CONTEXT {
            return reject(handle, Rejection::ContextExceeded).await;
        }
        let stops: &'static [usize] = if request.ignore_eos {
            &[]
        } else {
            &placement.stops
        };
        let sampling = seeded(request.sampling).await?;
        let Some(generation) = Generation::<M, T::Grammar>::new(
            &placement.model,
            &tokens,
            limit,
            None,
            tokenizer.len(),
            stops,
            request.logprobs,
        ) else {
            return reject(handle, Rejection::DecodeFailed).await;
        };
        let generation = generation.with_sampling(sampling, &tokens);
        let id = identifier(COMPLETION_ID_PREFIX).await?;
        if request.stream == Some(true) {
            let live = Continuation::<M, T::Grammar> {
                id,
                created,
                name: self.name,
                generation,
                tokenizer,
                text: Utf8::default(),
                offset: 0,
                ids: request.return_token_ids,
                prompt: request.return_token_ids.then_some(tokens),
                phase: Phase::Tokens,
            };
            let events = stream::unfold(live, |mut live| async move {
                let event = live.next()?;
                Some((event, live))
            });
            let mut response = handle.ok().await?;
            response.append_header(HEADER_CONTENT_TYPE, CONTENT_STREAM);
            return response.send_stream(events).await;
        }
        let Some(whole) = Continued::collect(generation, tokenizer) else {
            return reject(handle, Rejection::DecodeFailed).await;
        };
        let mut answer = String::new();
        TextCompletion {
            id: &id,
            created,
            model: self.name,
            text: &whole.text,
            finish: whole.finish,
            prompt_tokens: tokens.len(),
            completion_tokens: whole.tokens.len(),
        }
        .write_json(
            &mut answer,
            request.return_token_ids.then_some(whole.tokens.as_slice()),
            request.return_token_ids.then_some(tokens.as_slice()),
            request.logprobs.map(|_| TextLogprobs {
                samples: &whole.samples,
                offsets: &whole.offsets,
            }),
            |token| tokenizer.piece_bytes(token),
        )
        .map_err(|_| ErrorKind::OutOfMemory)?;
        let mut response = handle.ok().await?;
        response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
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
        let mut held = Utf8::default();
        let mut whole = Self {
            text: String::new(),
            tokens: Vec::new(),
            samples: Vec::new(),
            offsets: Vec::new(),
            finish: Finish::Length,
        };
        loop {
            match generation.step()? {
                Step::Token { token, sample } => {
                    whole.offsets.push(whole.text.len());
                    whole.text.push_str(&held.push(tokenizer.piece(token)?)?);
                    whole.tokens.push(token);
                    whole.samples.extend(sample);
                }
                Step::Finish(finish) => {
                    whole.text.push_str(&held.finish());
                    whole.finish = finish;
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
        let piece = |token| tokenizer.piece_bytes(token);
        let mut events = String::new();
        let written = match self.phase {
            Phase::Role | Phase::Tokens => match self.generation.step() {
                Some(Step::Token { token, sample }) => {
                    let text = tokenizer
                        .piece(token)
                        .and_then(|bytes| self.text.push(bytes));
                    let offset = self.offset;
                    let prompt = self.prompt.take();
                    text.ok_or(core::fmt::Error).and_then(|text| {
                        self.offset += text.len();
                        TextChunk {
                            id: &self.id,
                            created: self.created,
                            model: self.name,
                            text: &text,
                            finish: None,
                        }
                        .write_event(
                            &mut events,
                            self.ids.then_some(core::slice::from_ref(&token)),
                            prompt.as_deref(),
                            sample.as_ref().map(|sample| TextLogprobs {
                                samples: core::slice::from_ref(sample),
                                offsets: core::slice::from_ref(&offset),
                            }),
                            piece,
                        )
                    })
                }
                Some(Step::Finish(finish)) => {
                    self.phase = Phase::Done;
                    let text = self.text.finish();
                    TextChunk {
                        id: &self.id,
                        created: self.created,
                        model: self.name,
                        text: &text,
                        finish: Some(finish),
                    }
                    .write_event(
                        &mut events,
                        self.ids.then_some(&[][..]),
                        None,
                        None,
                        piece,
                    )
                }
                None => Err(core::fmt::Error),
            },
            Phase::Done => {
                self.phase = Phase::Closed;
                return Some(Ok(SSE_DONE.as_bytes().to_vec()));
            }
            Phase::Closed => return None,
        };
        match written {
            Ok(()) => Some(Ok(events.into_bytes())),
            Err(_) => {
                self.phase = Phase::Closed;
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
            content: String::new(),
            reasoning: String::new(),
            tokens: Vec::new(),
            samples: Vec::new(),
            finish: Finish::Length,
        };
        loop {
            match generation.step()? {
                Step::Token { token, sample } => {
                    whole.append(reader.push(tokenizer, token)?);
                    whole.tokens.push(token);
                    whole.samples.extend(sample);
                }
                Step::Finish(finish) => {
                    whole.append(reader.finish());
                    whole.finish = finish;
                    return Some(whole);
                }
            }
        }
    }

    /// Appends one token's visible text.
    fn append(&mut self, visible: Visible) {
        self.content.push_str(&visible.content);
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
        .write_event_with_ids(events, token_ids, prompt_token_ids)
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
        let mut events = String::new();
        if !visible.reasoning.is_empty() {
            self.event(
                &mut events,
                Delta::Reasoning(&visible.reasoning),
                None,
                None,
            )?;
        }
        let ids = self.prompt.as_ref().and(token);
        if !visible.content.is_empty() || ids.is_some() {
            self.event(
                &mut events,
                Delta::Content(&visible.content),
                ids.as_ref().map(core::slice::from_ref),
                None,
            )?;
        }
        Some(events)
    }

    /// The next chunk of the stream that carries bytes.
    fn next(&mut self) -> Option<Result<Vec<u8>>> {
        let failed = || Some(Err(ErrorKind::InvalidData.into()));
        match self.phase {
            Phase::Role => {
                self.phase = Phase::Tokens;
                let mut events = String::new();
                let delta = match self.prompt {
                    Some(_) => Delta::RoleWithEmptyContent,
                    None => Delta::Role,
                };
                match self.event(
                    &mut events,
                    delta,
                    None,
                    self.prompt.as_deref(),
                ) {
                    Some(()) => Some(Ok(events.into_bytes())),
                    None => failed(),
                }
            }
            Phase::Tokens => loop {
                let Some(step) = self.generation.step() else {
                    self.phase = Phase::Closed;
                    return failed();
                };
                match step {
                    Step::Token { token, .. } => {
                        let Some(events) =
                            self.reader.push(self.tokenizer, token).and_then(
                                |visible| self.visible(&visible, Some(token)),
                            )
                        else {
                            self.phase = Phase::Closed;
                            return failed();
                        };
                        if !events.is_empty() {
                            return Some(Ok(events.into_bytes()));
                        }
                    }
                    Step::Finish(finish) => {
                        self.phase = Phase::Done;
                        let rest = self.reader.finish();
                        let ids =
                            self.prompt.as_ref().map(|_| -> &[usize] { &[] });
                        let delta = match ids {
                            Some(_) => Delta::FinishWithEmptyContent(finish),
                            None => Delta::Finish(finish),
                        };
                        let events =
                            self.visible(&rest, None).and_then(|mut events| {
                                self.event(&mut events, delta, ids, None)?;
                                Some(events)
                            });
                        return match events {
                            Some(events) => Some(Ok(events.into_bytes())),
                            None => failed(),
                        };
                    }
                }
            },
            Phase::Done => {
                self.phase = Phase::Closed;
                Some(Ok(SSE_DONE.as_bytes().to_vec()))
            }
            Phase::Closed => None,
        }
    }
}
