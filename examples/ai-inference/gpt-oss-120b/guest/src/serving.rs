//! The HTTP surface `wasm-direct gateway` serves this guest through.
//!
//! # How the gateway finds a route
//!
//! `crates/wasm-direct/src/gateway.rs` opens a `.poly` on the PolyASM lane,
//! walks every record identity the container publishes and keeps the first
//! record whose manifest deserializes as
//! `wasm_direct_http::HttpRoutePatternOwned`, a two-field structure reading
//! `path` and `method`. A manifest is not a type and carries no code: it is a
//! NUL-terminated byte string one work publishes, and a work publishes it in
//! three places that are one declaration.
//!
//! The bytes stand in the image as the data object
//! `wasm-direct::guest::rpc::http::manifest`, and the two exported readers
//! `wasm-direct::guest::rpc::http::manifest-ptr` and
//! `wasm-direct::guest::rpc::http::manifest-len` answer that object's address
//! and length. A loaded library or WebAssembly module is asked through the
//! readers, because a host holding it can call. A PolyASM frontend is a
//! compiler and calls nothing, so it reads the named object and copies those
//! bytes into the work table the container publishes; a work that declares no
//! such object publishes its own `namespace::name` label instead, which is
//! what a work with nothing to say about itself has always published.
//!
//! The `#[rpc]` attribute of `wasm-direct-http` emits exactly this shape over
//! a JSON string its proc macro serialized at compile time, so the
//! declaration below is the same bytes written where they are read, and it
//! holds this crate to `wasm-direct-core` alone.
//!
//! # What the record answers
//!
//! [`Serving::answer`] carries the whole exchange
//! `contrib/polytime-machine-npu/docs/furiosa/rngd/SERVING.md` section 4.1
//! defines: it reads an OpenAI-shaped chat completions request, drives the
//! decoder this crate already holds, and renders either one whole
//! `chat.completion` answer or the server-sent event stream, one event per
//! generated token, closed by a usage event and a `data: [DONE]` line. Every
//! failure is a [`Refusal`], which carries the status code that failure
//! answers with, so no path unwinds.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use wasm_direct_core::{
    error::{Error, ErrorKind},
    export,
    math::decoder::Math,
    result::Result,
};

use crate::{checkpoint, connection::Connection, json, json::Json, Decode, Model};

/// The route manifest this container publishes, with the terminator a host
/// reads it through.
///
/// The field set is the one `#[wasm_direct_http::offload(...)]` serializes:
/// `arch` and `protocol` travel as metadata the router ignores, and `path`
/// and `method` are the two fields
/// `wasm_direct_http::HttpRoutePatternOwned` reads. `path` is compiled with
/// `regex::Regex::new` and matched with `is_match` against the whole request
/// path, so it is anchored at both ends and selects exactly one path.
pub const ROUTE_MANIFEST: &str = concat!(
    r#"{"arch":["CPU"],"method":"POST","protocol":["L7/http"],"#,
    r#""path":"^/v1/chat/completions$"}"#,
    "\0",
);

/// The model identity a served request names.
pub const MODEL: &str = "gpt-oss-120b";

/// Output tokens a request that states no bound receives.
pub const DEFAULT_MAX_TOKENS: usize = 256;

/// Output tokens one request may ask for.
pub const MAX_OUTPUT_TOKENS: usize = 4096;

/// Tokens one served conversation reaches, prompt and completion together.
pub const SERVED_CONTEXT: usize = 8192;

/// The route manifest as the image carries it, under the name a compiler
/// reads a declaration by.
///
/// The bytes stand here once and every reader below answers about this
/// object. Two of them are the functions a loaded library or module is asked
/// through, and the name itself is the third: a PolyASM frontend reads the
/// work table out of an image it never runs, so it takes the bytes from the
/// data object a work declares rather than from a call, and
/// `wasm-direct::guest::rpc::http::manifest` is what it looks for beside the
/// five lifecycle records of the work `rpc::http`.
#[unsafe(export_name = "wasm-direct::guest::rpc::http::manifest")]
pub static ROUTE_MANIFEST_BYTES: [u8; ROUTE_MANIFEST.len()] =
    route_manifest_bytes();

/// Answers the route manifest as the byte array the image places.
///
/// A `&str` constant is a pointer and a length, and the image carries the
/// pointee under whatever name the compiler gave it. An array is the bytes
/// themselves, which is what lets the declaration above be named.
const fn route_manifest_bytes() -> [u8; ROUTE_MANIFEST.len()] {
    let source = ROUTE_MANIFEST.as_bytes();
    let mut bytes = [0; ROUTE_MANIFEST.len()];
    let mut at = 0;
    while at < bytes.len() {
        bytes[at] = source[at];
        at += 1;
    }
    bytes
}

/// Where the route manifest stands in guest memory.
///
/// The host reads this before it enters any record, so the reader carries no
/// state and answers the address of a constant the container already holds.
#[unsafe(export_name = "wasm-direct::guest::rpc::http::manifest-ptr")]
extern "C" fn manifest_ptr() -> *const u8 {
    ROUTE_MANIFEST_BYTES.as_ptr()
}

/// How many bytes of route manifest stand there, terminator included.
#[unsafe(export_name = "wasm-direct::guest::rpc::http::manifest-len")]
extern "C" fn manifest_len() -> usize {
    ROUTE_MANIFEST_BYTES.len()
}

/// The record `wasm-direct gateway` enters for every request this manifest
/// selects.
///
/// The one parameter is the address of a `wasm_direct_http::LazyHttpHandle`
/// holding the parsed exchange: the PolyASM lane allocates it inside this
/// guest's heap and copies each request into it, and the native lane hands
/// the server's own exchange. [`crate::connection`] states that shape and
/// reads it, because it is private to `wasm-direct-http` and this crate holds
/// `wasm-direct-core` alone. The record reads the request body through it,
/// answers with [`answer`], renders the wire form with [`Answer::http`] and
/// writes that onto the same descriptor.
///
/// Every refusal is a value: it becomes the status code and the JSON error
/// body the client receives. The record answers `Err` only where the
/// connection itself could not carry an answer, which is the one outcome no
/// status code reaches.
#[export(namespace = "rpc", name = "http")]
async fn handle(connection: usize) -> Result<()> {
    // SAFETY: the host entered this record with the address of an exchange it
    // initialised and keeps alive for the whole call.
    let Some(mut connection) = (unsafe { Connection::open(connection) }) else {
        return Err(Error::from_kind(ErrorKind::InvalidInput));
    };
    let answer = match connection.body().await {
        Ok(body) => answer(&body),
        Err(Refusal::ConnectionBroken) => {
            return Err(Error::from_kind(ErrorKind::BrokenPipe));
        }
        Err(refusal) => Answer::refused(refusal),
    };
    match connection.answer(&answer.http()).await {
        Ok(()) => Ok(()),
        Err(_) => Err(Error::from_kind(ErrorKind::BrokenPipe)),
    }
}

/// The answer one request body produces, from the checkpoint this container
/// holds.
///
/// The body is read before the checkpoint is, so a malformed request and a
/// request naming another model each answer what they are rather than what
/// this container is missing.
pub fn answer(body: &[u8]) -> Answer {
    let request = match ChatRequest::parse(body) {
        Ok(request) => request,
        Err(refusal) => return Answer::refused(refusal),
    };
    if request.model != MODEL {
        return Answer::refused(Refusal::UnknownModel);
    }
    match checkpoint::held() {
        Some(serving) => serving.answer(body),
        None => Answer::refused(Refusal::CheckpointAbsent),
    }
}

/// Why one request produced no completion.
///
/// Each variant carries the status code the exchange answers with, which is
/// what section 4.1 names `handle_error`: an error kind maps onto a status
/// code and the handler returns the error rather than unwinding.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The connection carried no answer.
    ConnectionBroken,
    /// The body did not arrive whole, or arrived under a framing this
    /// container does not read.
    BodyUnreadable,
    /// The body outruns the bound this endpoint reads a request at.
    BodyTooLarge,
    /// This container holds no checkpoint to decode with.
    CheckpointAbsent,
    /// The body is not an OpenAI-shaped chat completions request.
    MalformedBody,
    /// The body names a model this container does not hold.
    UnknownModel,
    /// The body carries no message to answer.
    EmptyConversation,
    /// The vocabulary covers no encoding of the prompt.
    UnencodablePrompt,
    /// The prompt and its bound outrun the context this guest serves.
    ContextExceeded,
    /// The checkpoint disagrees with the published decoder shape.
    CheckpointRejected,
    /// The decoder refused one step.
    DecodeRefused,
    /// The produced tokens carry no text.
    UndecodableCompletion,
}

impl Refusal {
    /// The status code this refusal answers with.
    pub const fn status(self) -> u16 {
        match self {
            Self::BodyUnreadable
            | Self::MalformedBody
            | Self::EmptyConversation
            | Self::UnencodablePrompt => 400,
            Self::UnknownModel => 404,
            Self::BodyTooLarge | Self::ContextExceeded => 413,
            Self::CheckpointAbsent | Self::CheckpointRejected => 503,
            Self::ConnectionBroken
            | Self::DecodeRefused
            | Self::UndecodableCompletion => 500,
        }
    }

    /// The error family this refusal belongs to.
    pub const fn kind(self) -> &'static str {
        match self {
            Self::BodyUnreadable
            | Self::BodyTooLarge
            | Self::MalformedBody
            | Self::EmptyConversation
            | Self::UnencodablePrompt
            | Self::ContextExceeded => "invalid_request_error",
            Self::UnknownModel => "model_not_found",
            Self::CheckpointAbsent | Self::CheckpointRejected => {
                "service_unavailable"
            }
            Self::ConnectionBroken
            | Self::DecodeRefused
            | Self::UndecodableCompletion => "internal_error",
        }
    }

    /// What this refusal states.
    pub const fn message(self) -> &'static str {
        match self {
            Self::ConnectionBroken => "the connection carried no answer",
            Self::BodyUnreadable => "the request body did not arrive whole",
            Self::BodyTooLarge => {
                "the request body outruns the bound this endpoint reads"
            }
            Self::CheckpointAbsent => {
                "this endpoint holds no checkpoint to decode with"
            }
            Self::MalformedBody => {
                "the body is not a chat completions request"
            }
            Self::UnknownModel => "this endpoint serves gpt-oss-120b",
            Self::EmptyConversation => "the request carries no message",
            Self::UnencodablePrompt => {
                "the vocabulary covers no encoding of the prompt"
            }
            Self::ContextExceeded => {
                "the prompt and its bound outrun the served context"
            }
            Self::CheckpointRejected => {
                "the checkpoint disagrees with the published decoder shape"
            }
            Self::DecodeRefused => "the decoder refused a step",
            Self::UndecodableCompletion => {
                "the produced tokens carry no text"
            }
        }
    }
}

/// One OpenAI-shaped chat completions request.
#[derive(Clone, Debug)]
pub struct ChatRequest {
    /// The model identity the body names.
    pub model: String,
    /// Every message, joined in the order the conversation carries them.
    pub prompt: String,
    /// Output tokens this request bounds the completion at.
    pub max_tokens: usize,
    /// Whether the answer is a server-sent event stream.
    pub stream: bool,
}

impl ChatRequest {
    /// Reads one request body.
    pub fn parse(body: &[u8]) -> core::result::Result<Self, Refusal> {
        let document = Json::parse(body).ok_or(Refusal::MalformedBody)?;
        let model = document
            .field("model")
            .and_then(Json::text)
            .ok_or(Refusal::MalformedBody)?;
        let messages = document
            .field("messages")
            .and_then(Json::list)
            .ok_or(Refusal::MalformedBody)?;
        if messages.is_empty() {
            return Err(Refusal::EmptyConversation);
        }
        let mut prompt = String::new();
        for message in messages {
            let role = message
                .field("role")
                .and_then(Json::text)
                .ok_or(Refusal::MalformedBody)?;
            let content = message
                .field("content")
                .and_then(Json::text)
                .ok_or(Refusal::MalformedBody)?;
            prompt.push_str(role);
            prompt.push('\n');
            prompt.push_str(content);
            prompt.push('\n');
        }
        let max_tokens = match document.field("max_tokens") {
            None | Some(Json::Null) => DEFAULT_MAX_TOKENS,
            Some(value) => {
                let bound = value
                    .count(MAX_OUTPUT_TOKENS)
                    .ok_or(Refusal::MalformedBody)?;
                if bound == 0 {
                    return Err(Refusal::MalformedBody);
                }
                bound
            }
        };
        let stream = match document.field("stream") {
            None | Some(Json::Null) => false,
            Some(value) => value.flag().ok_or(Refusal::MalformedBody)?,
        };
        Ok(Self {
            model: String::from(model),
            prompt,
            max_tokens,
            stream,
        })
    }
}

/// The token pieces one served conversation crosses the API boundary on.
///
/// The published release ships the pieces; this guest holds the algorithm
/// that joins them to text and splits text into them. Nothing here copies a
/// piece: the table stays borrowed for the same reason the checkpoint does.
#[derive(Copy, Clone, Debug)]
pub struct Vocabulary<'a> {
    pieces: &'a [&'a [u8]],
    stop: &'a [usize],
}

impl<'a> Vocabulary<'a> {
    /// A vocabulary over borrowed pieces, ending a completion on `stop`.
    pub const fn new(pieces: &'a [&'a [u8]], stop: &'a [usize]) -> Self {
        Self { pieces, stop }
    }

    /// The bytes one token carries.
    pub fn piece(&self, token: usize) -> Option<&'a [u8]> {
        self.pieces.get(token).copied()
    }

    /// Whether one token closes a completion.
    pub fn is_stop(&self, token: usize) -> bool {
        self.stop.contains(&token)
    }

    /// The tokens covering `text`, taking the longest piece at every step.
    pub fn encode(&self, text: &str) -> Option<Vec<usize>> {
        let bytes = text.as_bytes();
        let mut tokens = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let mut best: Option<(usize, usize)> = None;
            for (token, piece) in self.pieces.iter().enumerate() {
                if piece.is_empty() {
                    continue;
                }
                let end = at.checked_add(piece.len())?;
                if bytes.get(at..end) != Some(*piece) {
                    continue;
                }
                if best.is_none_or(|(held, _)| piece.len() > held) {
                    best = Some((piece.len(), token));
                }
            }
            let (length, token) = best?;
            tokens.push(token);
            at = at.checked_add(length)?;
        }
        Some(tokens)
    }

    /// The text one token run carries, one delta per token.
    ///
    /// A piece may hold part of a code point, so a delta is emitted only once
    /// the bytes behind it form text, and a run ending mid-point answers
    /// nothing rather than text with a replacement in it.
    pub fn deltas(&self, tokens: &[usize]) -> Option<Vec<String>> {
        let mut deltas = Vec::with_capacity(tokens.len());
        let mut held: Vec<u8> = Vec::new();
        for token in tokens {
            held.extend_from_slice(self.piece(*token)?);
            let taken = match core::str::from_utf8(&held) {
                Ok(text) => text.len(),
                Err(error) => error.valid_up_to(),
            };
            let text = core::str::from_utf8(held.get(..taken)?).ok()?;
            deltas.push(String::from(text));
            held.drain(..taken);
        }
        if held.is_empty() { Some(deltas) } else { None }
    }
}

/// What one served request answers with.
#[derive(Clone, Debug)]
pub struct Answer {
    /// The status code the exchange carries.
    pub status: u16,
    /// The media type the body is read as.
    pub content_type: &'static str,
    /// The bytes the body occupies.
    pub body: Vec<u8>,
}

impl Answer {
    /// The answer one refusal produces.
    pub fn refused(refusal: Refusal) -> Self {
        let mut body = String::from(r#"{"error":{"message":"#);
        json::write_text(&mut body, refusal.message());
        body.push_str(r#","type":"#);
        json::write_text(&mut body, refusal.kind());
        body.push_str(r#","code":"#);
        json::write_count(&mut body, usize::from(refusal.status()));
        body.push_str("}}");
        Self {
            status: refusal.status(),
            content_type: "application/json",
            body: body.into_bytes(),
        }
    }

    /// One whole `chat.completion` answer.
    pub fn completed(usage: Usage, content: &str, finish: Finish) -> Self {
        let mut body = String::from(r#"{"object":"chat.completion","model":"#);
        json::write_text(&mut body, MODEL);
        body.push_str(
            r#","choices":[{"index":0,"message":{"role":"assistant","content":"#,
        );
        json::write_text(&mut body, content);
        body.push_str(r#"},"finish_reason":"#);
        json::write_text(&mut body, finish.name());
        body.push_str(r#"}],"usage":"#);
        usage.write(&mut body);
        body.push('}');
        Self {
            status: 200,
            content_type: "application/json",
            body: body.into_bytes(),
        }
    }

    /// The server-sent event stream one completion produces.
    ///
    /// One event per generated token carrying `choices[0].delta.content`, a
    /// usage event, and the `data: [DONE]` line that closes the stream.
    pub fn streamed(
        usage: Usage,
        deltas: &[String],
        finish: Finish,
    ) -> Self {
        let mut body = String::new();
        for (index, delta) in deltas.iter().enumerate() {
            let last = index.saturating_add(1) == deltas.len();
            body.push_str("data: ");
            body.push_str(r#"{"object":"chat.completion.chunk","model":"#);
            json::write_text(&mut body, MODEL);
            body.push_str(r#","choices":[{"index":0,"delta":{"content":"#);
            json::write_text(&mut body, delta);
            body.push('}');
            if last {
                body.push_str(r#","finish_reason":"#);
                json::write_text(&mut body, finish.name());
            }
            body.push_str("}]}\n\n");
        }
        body.push_str("data: ");
        body.push_str(r#"{"object":"chat.completion.chunk","model":"#);
        json::write_text(&mut body, MODEL);
        body.push_str(r#","choices":[],"usage":"#);
        usage.write(&mut body);
        body.push_str("}\n\n");
        body.push_str("data: [DONE]\n\n");
        Self {
            status: 200,
            content_type: "text/event-stream",
            body: body.into_bytes(),
        }
    }

    /// The whole HTTP/1.1 response this answer occupies on a connection.
    pub fn http(&self) -> Vec<u8> {
        let mut wire = String::from("HTTP/1.1 ");
        json::write_count(&mut wire, usize::from(self.status));
        wire.push(' ');
        wire.push_str(reason(self.status));
        wire.push_str("\r\ncontent-type: ");
        wire.push_str(self.content_type);
        wire.push_str("\r\ncontent-length: ");
        json::write_count(&mut wire, self.body.len());
        wire.push_str("\r\n\r\n");
        let mut bytes = wire.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

/// What ended one completion.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Finish {
    /// The decoder produced a token the vocabulary ends a completion on.
    Stop,
    /// The completion reached the bound the request stated.
    Length,
}

impl Finish {
    /// The name the OpenAI shape carries this reason under.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Length => "length",
        }
    }
}

/// The token counts one exchange reports.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Usage {
    /// Tokens the prompt occupied.
    pub prompt_tokens: usize,
    /// Tokens the completion produced.
    pub completion_tokens: usize,
}

impl Usage {
    /// Writes the `usage` block this exchange reports.
    pub fn write(self, into: &mut String) {
        into.push_str(r#"{"prompt_tokens":"#);
        json::write_count(into, self.prompt_tokens);
        into.push_str(r#","completion_tokens":"#);
        json::write_count(into, self.completion_tokens);
        into.push_str(r#","total_tokens":"#);
        json::write_count(
            into,
            self.prompt_tokens.saturating_add(self.completion_tokens),
        );
        into.push('}');
    }
}

/// One guest instance serving the published checkpoint.
pub struct Serving<'a, M> {
    math: M,
    model: Model<'a>,
    vocabulary: Vocabulary<'a>,
    context: usize,
}

impl<'a, M> Serving<'a, M>
where
    M: Math,
{
    /// A serving instance over a checkpoint whose shape the decoder accepts.
    pub fn open(
        math: M,
        model: Model<'a>,
        vocabulary: Vocabulary<'a>,
    ) -> core::result::Result<Self, Refusal> {
        model.validate().ok_or(Refusal::CheckpointRejected)?;
        Ok(Self {
            math,
            model,
            vocabulary,
            context: SERVED_CONTEXT,
        })
    }

    /// Answers one request body, every failure as a value.
    pub fn answer(&mut self, body: &[u8]) -> Answer {
        match self.serve(body) {
            Ok(answer) => answer,
            Err(refusal) => Answer::refused(refusal),
        }
    }

    /// The exchange one request body produces.
    fn serve(&mut self, body: &[u8]) -> core::result::Result<Answer, Refusal> {
        let request = ChatRequest::parse(body)?;
        if request.model != MODEL {
            return Err(Refusal::UnknownModel);
        }
        let prompt = self
            .vocabulary
            .encode(&request.prompt)
            .ok_or(Refusal::UnencodablePrompt)?;
        if prompt.is_empty() {
            return Err(Refusal::EmptyConversation);
        }
        if prompt.len().saturating_add(request.max_tokens) > self.context {
            return Err(Refusal::ContextExceeded);
        }
        let (produced, finish) = self.complete(&prompt, request.max_tokens)?;
        let deltas = self
            .vocabulary
            .deltas(&produced)
            .ok_or(Refusal::UndecodableCompletion)?;
        let usage = Usage {
            prompt_tokens: prompt.len(),
            completion_tokens: produced.len(),
        };
        Ok(if request.stream {
            Answer::streamed(usage, &deltas, finish)
        } else {
            Answer::completed(usage, &deltas.concat(), finish)
        })
    }

    /// Consumes the prompt and generates up to `limit` tokens.
    fn complete(
        &mut self,
        prompt: &[usize],
        limit: usize,
    ) -> core::result::Result<(Vec<usize>, Finish), Refusal> {
        let mut decode = Decode::new(self.context);
        let (last, prefix) =
            prompt.split_last().ok_or(Refusal::EmptyConversation)?;
        for token in prefix {
            decode
                .step(&mut self.math, &self.model, *token)
                .ok_or(Refusal::DecodeRefused)?;
        }
        let mut token = *last;
        let mut produced = Vec::new();
        let mut finish = Finish::Length;
        while produced.len() < limit {
            let logits = decode
                .step(&mut self.math, &self.model, token)
                .ok_or(Refusal::DecodeRefused)?;
            let next = argmax(&logits).ok_or(Refusal::DecodeRefused)?;
            if self.vocabulary.is_stop(next) {
                finish = Finish::Stop;
                break;
            }
            produced.push(next);
            token = next;
        }
        Ok((produced, finish))
    }
}

/// The token one logit vector scores highest.
fn argmax(logits: &[f32]) -> Option<usize> {
    let mut best: Option<(usize, f32)> = None;
    for (token, score) in logits.iter().enumerate() {
        if best.is_none_or(|(_, held)| *score > held) {
            best = Some((token, *score));
        }
    }
    best.map(|(token, _)| token)
}

/// The reason phrase one status code carries.
fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Content Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

/// One whole count as the double a JSON number carries.
pub(crate) fn whole_to_double(value: usize) -> f64 {
    value as f64
}

/// One double as the whole count it truncates to.
pub(crate) fn double_to_whole(value: f64) -> usize {
    value as usize
}

/// The route the manifest publishes, for a reader that states the contract.
pub fn route() -> String {
    ROUTE_MANIFEST.trim_end_matches('\0').to_string()
}
