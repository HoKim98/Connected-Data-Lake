//! The serving loop of any autoregressive model.
//!
//! A guest implements [`Step`] (the logits row of the last fed position and
//! the positions its state holds) and [`Model`] (loading that state from the
//! files its deployment record names), keeps one [`Slot`] in a static and
//! answers its route with [`serve`]. The front reads the deployment record
//! `deployments/<model>` from the wasm-direct-fs root the gateway runs in,
//! renders the checkpoint's chat template, tokenizes, prefills only the part
//! of the prompt the held state lacks, samples, detokenizes and records the
//! request bodies its deployment replays on its next start.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{
    cell::UnsafeCell,
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
};

use serde_json::Value;
use wasm_direct_core::{builtins::clock, result::Result};
use wasm_direct_fs::Filesystem;
use wasm_direct_http::{HttpHandle, HttpResponse};

pub use crate::sampler::Logits;
use crate::{
    Fault,
    openai::{self, Emitted, Endpoint, Prompt, Request},
    sampler::{self, Random},
    template::{self, Template, V},
    tokenizer::Tokenizer,
    unicode::Unicode,
};

/// The root a gateway's guests name their files in: the gateway runs inside
/// its `--fs-root`.
pub const ROOT: &str = ".";

/// One model state that turns fed token ids into the logits of the last one.
pub trait Step {
    /// Feeds `ids` at `positions` and answers the logits row of the last.
    fn step(&mut self, ids: &[i64], positions: &[i64]) -> core::result::Result<Logits<'_>, Fault>;
    /// The positions the model state holds.
    fn capacity(&self) -> usize;
    /// Forgets every fed position.
    fn reset(&mut self);
}

/// A [`Step`] the front loads from a deployment.
pub trait Model: Step + Sized {
    /// Loads the model state from the files `deployment` names.
    fn open(fs: Filesystem, deployment: &Deployment) -> impl Future<Output = core::result::Result<Self, Fault>>;
}

/// A deployment record and the checkpoint data the front serves it with.
pub struct Deployment {
    pub name: String,
    pub record: Value,
    pub tokenizer: Tokenizer,
    pub unicode: Unicode,
    pub template: Option<Template>,
    pub specials: Vec<(String, String)>,
    pub stops: Vec<u32>,
    pub replay: usize,
    pub config: Value,
}

fn json_file(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

fn token_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(_) => value.get("content").and_then(Value::as_str).map(String::from),
        _ => None,
    }
}

fn id_list(value: Option<&Value>) -> Vec<u32> {
    match value {
        Some(Value::Number(id)) => id.as_u64().and_then(|id| u32::try_from(id).ok()).into_iter().collect(),
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_u64).filter_map(|id| u32::try_from(id).ok()).collect(),
        _ => Vec::new(),
    }
}

impl Deployment {
    /// The fs name the record gives the file `key`.
    pub fn file(&self, key: &str) -> Option<&str> {
        self.record.get("files")?.get(key)?.as_str()
    }

    async fn optional(fs: &Filesystem, record: &Value, key: &str) -> Option<Vec<u8>> {
        let name = record.get("files")?.get(key)?.as_str()?;
        fs.read(name).await.ok()
    }

    /// Reads `deployments/<name>` and the files it names; `guest` is the
    /// name of the module this front runs in.
    pub async fn open(fs: &Filesystem, name: &str, guest: &str) -> core::result::Result<Self, Fault> {
        let record = fs
            .read(&format!("deployments/{name}"))
            .await
            .map_err(|_| Fault::new(404, "model_not_found", format!("no deployment named {name}")))?;
        let record = json_file(&record);
        let module = record.get("module").and_then(Value::as_str).unwrap_or("");
        let stem = module.rsplit('/').next().unwrap_or("").split('.').next().unwrap_or("");
        if stem != guest {
            return Err(Fault::new(404, "model_not_found", format!("{name} is served by {module}")));
        }
        let tokenizer = Self::optional(fs, &record, "tokenizer").await.ok_or_else(|| Fault::server("the deployment names no readable tokenizer"))?;
        let tokenizer = Tokenizer::new(&tokenizer).map_err(Fault::server)?;
        let unicode = match Self::optional(fs, &record, "unicode").await {
            Some(data) => {
                let exclusions = Self::optional(fs, &record, "exclusions").await;
                Unicode::parse(&String::from_utf8_lossy(&data), exclusions.as_deref().map(|bytes| core::str::from_utf8(bytes).unwrap_or("")))
            }
            None => Unicode::default(),
        };
        let settings = Self::optional(fs, &record, "tokenizer_config").await.map(|bytes| json_file(&bytes)).unwrap_or(Value::Null);
        let mut source = Self::optional(fs, &record, "template").await.map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        if source.is_none() {
            source = match settings.get("chat_template") {
                Some(Value::String(text)) => Some(text.clone()),
                Some(Value::Array(named)) => named
                    .iter()
                    .find(|entry| entry.get("name").and_then(Value::as_str) == Some("default"))
                    .or_else(|| named.first())
                    .and_then(|entry| entry.get("template"))
                    .and_then(Value::as_str)
                    .map(String::from),
                _ => None,
            };
        }
        let template = match source {
            Some(source) => Some(Template::new(&source).map_err(|error| Fault::server(format!("chat template: {error}")))?),
            None => None,
        };
        let mut specials = Vec::new();
        for key in ["bos_token", "eos_token", "unk_token", "pad_token", "sep_token", "cls_token", "mask_token"] {
            if let Some(text) = settings.get(key).and_then(token_text) {
                specials.push((String::from(key), text));
            }
        }
        let config = Self::optional(fs, &record, "config").await.map(|bytes| json_file(&bytes)).unwrap_or(Value::Null);
        let generation = Self::optional(fs, &record, "generation").await.map(|bytes| json_file(&bytes)).unwrap_or(Value::Null);
        let mut stops = id_list(generation.get("eos_token_id"));
        stops.extend(id_list(config.get("eos_token_id")).into_iter().chain(id_list(config.get("text_config").and_then(|text| text.get("eos_token_id")))));
        if let Some(id) = specials.iter().find(|(key, _)| key == "eos_token").and_then(|(_, text)| tokenizer.id(text)) {
            stops.push(id);
        }
        stops.sort_unstable();
        stops.dedup();
        let replay = record.get("replay").and_then(Value::as_u64).map_or(8, |count| usize::try_from(count).unwrap_or(0));
        Ok(Self { name: String::from(name), record, tokenizer, unicode, template, specials, stops, replay, config })
    }

    /// The position limit the record sets, when it sets one.
    pub fn capacity(&self) -> Option<usize> {
        self.record.get("capacity").and_then(Value::as_u64).and_then(|count| usize::try_from(count).ok())
    }
}

struct Held<M> {
    deployment: Deployment,
    model: M,
    /// Token ids whose positions the model state holds, in order.
    fed: Vec<u32>,
    recorded: BTreeMap<String, Vec<Vec<u8>>>,
}

/// The model state of one guest instance.
pub struct Slot<M> {
    busy: AtomicBool,
    cell: UnsafeCell<Option<Held<M>>>,
}

// SAFETY: `busy` admits one holder at a time to `cell`.
unsafe impl<M> Sync for Slot<M> {}

impl<M> Slot<M> {
    pub const fn new() -> Self {
        Self { busy: AtomicBool::new(false), cell: UnsafeCell::new(None) }
    }
}

impl<M> Default for Slot<M> {
    fn default() -> Self {
        Self::new()
    }
}

struct Guard<M: 'static> {
    slot: &'static Slot<M>,
}

impl<M> Guard<M> {
    fn take(slot: &'static Slot<M>) -> Option<Self> {
        slot.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok().map(|_| Self { slot })
    }

    fn cell(&mut self) -> &mut Option<Held<M>> {
        // SAFETY: this guard holds `busy`.
        unsafe { &mut *self.slot.cell.get() }
    }
}

impl<M> Drop for Guard<M> {
    fn drop(&mut self) {
        self.slot.busy.store(false, Ordering::Release);
    }
}

/// The shape class of a body: its route, its length class and its numeric
/// and boolean top-level fields.
fn class(endpoint: Endpoint, body: &Value, length: usize) -> String {
    let mut parts = vec![String::from(if endpoint == Endpoint::Chat { "chat" } else { "text" }), format!("b{}", usize::BITS - length.leading_zeros())];
    if let Some(fields) = body.as_object() {
        for (key, value) in fields {
            if value.is_number() || value.is_boolean() {
                parts.push(format!("{key}{value}"));
            }
        }
    }
    let mut name: String = parts.join("-").chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    name.truncate(200);
    name
}

struct Generation<M: 'static> {
    guard: Guard<M>,
    request: Request,
    prompt: Vec<u32>,
    produced: Vec<u32>,
    emitted: Vec<Emitted>,
    text: Vec<u8>,
    sent: usize,
    reported: usize,
    finish: Option<&'static str>,
    random: Random,
    max: usize,
    id: String,
    created: u64,
    opened: bool,
}

impl<M: Model> Generation<M> {
    /// Runs one step; answers the token it produced.
    fn advance(&mut self) -> core::result::Result<Option<u32>, Fault> {
        if self.finish.is_some() {
            return Ok(None);
        }
        let prompt = self.prompt.clone();
        let last = self.produced.last().copied();
        let held = self.guard.cell().as_mut().ok_or_else(|| Fault::server("the model state is gone"))?;
        let feed: Vec<u32> = match last {
            None => {
                // The held state keeps every position it was fed: the prompt
                // prefix it shares with this one stays and only the rest runs.
                let mut common = held.fed.iter().zip(&prompt).take_while(|(a, b)| a == b).count();
                if common == prompt.len() {
                    common -= 1;
                }
                held.fed.truncate(common);
                prompt[common..].to_vec()
            }
            Some(token) => vec![token],
        };
        let start = held.fed.len();
        let positions: Vec<i64> = (start..start + feed.len()).map(|at| at as i64).collect();
        let ids: Vec<i64> = feed.iter().map(|id| i64::from(*id)).collect();
        let capacity = held.model.capacity();
        let mut seen = prompt.clone();
        seen.extend(&self.produced);
        let top = self.request.logprobs.unwrap_or(0);
        let report = self.request.logprobs.is_some();
        let sampling = self.request.sampling.clone();
        let produced = self.produced.clone();
        let random = &mut self.random;
        let held = self.guard.cell().as_mut().ok_or_else(|| Fault::server("the model state is gone"))?;
        let pick = {
            let logits = held.model.step(&ids, &positions)?;
            sampler::pick(&logits, &sampling, &seen, &produced, random, top, report)
        };
        // The held positions grow only by steps that finished.
        held.fed.extend(&feed);
        let tokenizer = &held.deployment.tokenizer;
        let stopped = !self.request.ignore_eos
            && self.produced.len() >= self.request.min_tokens
            && (held.deployment.stops.contains(&pick.token) || self.request.stop_ids.contains(&pick.token));
        let piece = tokenizer.piece(pick.token);
        let top_entries = pick.top.iter().map(|(id, logprob)| (*id, tokenizer.piece(*id), *logprob)).collect();
        self.produced.push(pick.token);
        self.emitted.push(Emitted { id: pick.token, text: piece, logprob: pick.logprob, top: top_entries });
        if stopped {
            self.finish = Some("stop");
        } else {
            if let Some(held) = self.guard.cell().as_ref() {
                self.text = held.deployment.tokenizer.decode(&self.produced, self.request.skip_special_tokens);
            }
            for stop in &self.request.stop {
                if let Some(at) = self.text.windows(stop.len().max(1)).position(|window| window == stop.as_bytes()) {
                    self.text.truncate(at);
                    self.finish = Some("stop");
                }
            }
            if self.finish.is_none() && (self.produced.len() >= self.max || start + feed.len() + 1 > capacity) {
                self.finish = Some("length");
            }
        }
        Ok(Some(pick.token))
    }

    /// The text produced since the last call that forms whole characters.
    fn delta(&mut self) -> String {
        let end = if self.finish.is_some() {
            self.text.len()
        } else {
            match core::str::from_utf8(&self.text[self.sent.min(self.text.len())..]) {
                Ok(_) => self.text.len(),
                Err(error) => self.sent + error.valid_up_to(),
            }
        };
        let start = self.sent.min(end);
        self.sent = end;
        String::from_utf8_lossy(&self.text[start..end]).into_owned()
    }
}

async fn reply(handle: HttpHandle, status: u16, kind: &str, body: &[u8]) -> Result<HttpResponse> {
    let mut response = if status == 200 { handle.ok().await? } else { handle.response(status).await? };
    response.append_header("Content-Type", kind);
    response.body(body).await
}

/// Keeps the request envelope (method, path, body) under
/// `requests/<deployment>/<class>/`, at most `replay` distinct ones per class.
async fn record<M>(fs: &Filesystem, held: &mut Held<M>, endpoint: Endpoint, request: &Request, path: &str, body: &[u8]) {
    let limit = held.deployment.replay;
    if limit == 0 {
        return;
    }
    let class = class(endpoint, &request.body, body.len());
    let envelope = serde_json::json!({"method": "POST", "path": path, "body": String::from_utf8_lossy(body)});
    let envelope = serde_json::to_vec(&envelope).unwrap_or_default();
    let body = envelope.as_slice();
    let directory = format!("requests/{}/{}", held.deployment.name, class);
    if !held.recorded.contains_key(&class) {
        let mut known = Vec::new();
        for name in fs.names(&directory).await.unwrap_or_default() {
            if let Ok(bytes) = fs.read(&format!("{directory}/{name}")).await {
                known.push(bytes);
            }
        }
        held.recorded.insert(class.clone(), known);
    }
    let Some(known) = held.recorded.get_mut(&class) else { return };
    if known.len() >= limit || known.iter().any(|bytes| bytes == body) {
        return;
    }
    if fs.write(&format!("{directory}/{}.json", known.len()), body).await.is_ok() {
        known.push(body.to_vec());
    }
}

fn prompt_ids<M>(held: &Held<M>, request: &Request, now: i64) -> core::result::Result<Vec<u32>, Fault> {
    let deployment = &held.deployment;
    match &request.prompt {
        Some(Prompt::Ids(ids)) => Ok(ids.clone()),
        Some(Prompt::Text(text)) => Ok(deployment.tokenizer.encode(&deployment.unicode, text, request.add_special_tokens)),
        None => {
            let template = deployment.template.as_ref().ok_or_else(|| Fault::invalid("the checkpoint carries no chat template"))?;
            let body = serde_json::to_vec(&request.body).unwrap_or_default();
            let raw = template::from_json(&body).unwrap_or(V::None);
            let mut context: Vec<(String, V)> = Vec::new();
            for (key, text) in &deployment.specials {
                context.push((key.clone(), V::text(text)));
            }
            for key in ["messages", "tools", "documents"] {
                let value = match &raw {
                    V::Map(entries) => entries.iter().find(|(name, _)| &**name == key).map(|(_, value)| value.clone()),
                    _ => None,
                };
                if let Some(value) = value {
                    context.push((String::from(key), value));
                }
            }
            if let V::Map(entries) = &raw {
                if let Some((_, V::Map(extra))) = entries.iter().find(|(name, _)| &**name == "chat_template_kwargs") {
                    for (key, value) in extra.iter() {
                        context.push((key.to_string(), value.clone()));
                    }
                }
            }
            context.push((String::from("add_generation_prompt"), V::Bool(request.add_generation_prompt && !request.continue_final_message)));
            let rendered = template.render(context, now).map_err(|error| Fault::invalid(format!("chat template: {error}")))?;
            Ok(deployment.tokenizer.encode(&deployment.unicode, &rendered, request.add_special_tokens))
        }
    }
}

async fn identifier(prefix: &str) -> String {
    let mut random = [0u8; 12];
    let _ = clock::fill_random(&mut random).await;
    let mut out = String::from(prefix);
    for byte in random {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

async fn prepare<M: Model>(endpoint: Endpoint, path: &str, body: &[u8], slot: &'static Slot<M>, guest: &str) -> core::result::Result<Generation<M>, Fault> {
    let request = Request::parse(endpoint, body)?;
    // The model state holds one sequence: a request arriving while another
    // holds it waits for its turn.
    let mut guard = loop {
        if let Some(guard) = Guard::take(slot) {
            break guard;
        }
        wasm_direct_core::future::yield_now().await;
    };
    let fs = Filesystem::new(ROOT);
    let current = guard.cell().as_ref().is_some_and(|held| held.deployment.name == request.model);
    if !current {
        *guard.cell() = None;
        let deployment = Deployment::open(&fs, &request.model, guest).await?;
        let model = M::open(fs, &deployment).await?;
        *guard.cell() = Some(Held { deployment, model, fed: Vec::new(), recorded: BTreeMap::new() });
    }
    let held = guard.cell().as_mut().ok_or_else(|| Fault::server("the model state is gone"))?;
    record(&fs, held, endpoint, &request, path, body).await;
    let now = clock::wall_clock_now().await.map(|now| now.as_second()).unwrap_or(0);
    let prompt = prompt_ids(held, &request, now)?;
    let capacity = held.model.capacity();
    if prompt.is_empty() {
        return Err(Fault::invalid("the prompt holds no tokens"));
    }
    if prompt.len() >= capacity {
        return Err(Fault::invalid(format!("the prompt holds {} tokens and the model state {capacity}", prompt.len())));
    }
    let room = capacity - prompt.len();
    let max = request.max_tokens.unwrap_or(if endpoint == Endpoint::Completions { 16.min(room) } else { room });
    if max > room {
        return Err(Fault::invalid(format!("{} prompt and {max} completion tokens exceed the {capacity} positions of the model state", prompt.len())));
    }
    let seed = match request.sampling.seed {
        Some(seed) => seed,
        None => {
            let mut bytes = [0u8; 8];
            let _ = clock::fill_random(&mut bytes).await;
            u64::from_le_bytes(bytes)
        }
    };
    let created = u64::try_from(now).unwrap_or(0);
    let id = identifier(if endpoint == Endpoint::Chat { "chatcmpl-" } else { "cmpl-" }).await;
    let finish = if max == 0 { Some("length") } else { None };
    Ok(Generation {
        guard,
        request,
        prompt,
        produced: Vec::new(),
        emitted: Vec::new(),
        text: Vec::new(),
        sent: 0,
        reported: 0,
        finish,
        random: Random::new(seed),
        max,
        id,
        created,
        opened: false,
    })
}

/// Answers one request on an OpenAI route with the model in `slot`;
/// `guest` names the module the caller runs in.
pub async fn serve<M: Model + 'static>(mut handle: HttpHandle, slot: &'static Slot<M>, guest: &'static str) -> Result<HttpResponse> {
    let path = String::from(handle.path());
    let endpoint = if path.contains("chat") { Endpoint::Chat } else { Endpoint::Completions };
    let body = handle.body().await?;
    let mut generation = match prepare::<M>(endpoint, &path, &body, slot, guest).await {
        Ok(generation) => generation,
        Err(fault) => return reply(handle, fault.status, "application/json", &openai::error(&fault)).await,
    };
    if !generation.request.stream {
        while generation.finish.is_none() {
            if let Err(fault) = generation.advance() {
                return reply(handle, fault.status, "application/json", &openai::error(&fault)).await;
            }
        }
        let text = String::from_utf8_lossy(&generation.text).into_owned();
        let finish = generation.finish.unwrap_or("length");
        let mut text = text;
        if generation.request.echo {
            if let Some(Prompt::Text(prompt)) = &generation.request.prompt {
                text = format!("{prompt}{text}");
            }
        }
        let answer = openai::answer(&generation.request, &generation.id, generation.created, &text, &generation.emitted, &generation.prompt, finish);
        return reply(handle, 200, "application/json", &serde_json::to_vec(&answer).unwrap_or_default()).await;
    }
    let stream = wasm_direct_core::futures::stream::unfold(Some(generation), |state| async move {
        let mut generation = state?;
        if generation.finish.is_some() && generation.reported >= generation.emitted.len() && generation.opened {
            let mut tail = Vec::new();
            if generation.request.usage_in_stream {
                tail.extend(openai::usage_chunk(&generation.request, &generation.id, generation.created, generation.prompt.len(), generation.produced.len()));
            }
            tail.extend_from_slice(openai::DONE);
            return Some((Ok(tail), None));
        }
        let mut out = Vec::new();
        if !generation.opened {
            generation.opened = true;
            if generation.request.endpoint == Endpoint::Chat {
                let prompt = generation.prompt.clone();
                out.extend(openai::chunk(&generation.request, &generation.id, generation.created, "", &[], 0, None, true, Some(&prompt)));
            }
        }
        if generation.finish.is_none() {
            if let Err(fault) = generation.advance() {
                out.extend(openai::event(&serde_json::json!({"error": {"message": fault.message, "type": fault.kind, "code": fault.status}})));
                generation.finish = Some("error");
                generation.reported = generation.emitted.len();
                return Some((Ok(out), Some(generation)));
            }
        }
        let offset = generation.sent;
        let delta = generation.delta();
        let tokens = generation.emitted[generation.reported..].to_vec();
        generation.reported = generation.emitted.len();
        let prompt = if generation.request.endpoint == Endpoint::Completions && offset == 0 && generation.produced.len() <= 1 { Some(generation.prompt.clone()) } else { None };
        out.extend(openai::chunk(&generation.request, &generation.id, generation.created, &delta, &tokens, offset, generation.finish, false, prompt.as_deref()));
        Some((Ok(out), Some(generation)))
    });
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", "text/event-stream");
    response.send_stream(stream).await
}
