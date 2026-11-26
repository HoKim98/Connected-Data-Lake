//! Source coordinates of the line notes: TEMPLATE = the published
//! `chat_template.jinja` of `furiosa-ai/gpt-oss-120b`, and in furiosa-llm
//! 2026.3.0 `furiosa_llm/server/`, CHAT = `serving_chat.py`, HARMONY =
//! `harmony_utils.py`, PROTOCOL = `protocol.py` and REFINER =
//! `output_refiners/harmony_output_refiner.py`. The second line of each note
//! names where the call runs: `CPU` is the host, which renders every prompt,
//! writes every grammar row and reads every token.

//! The Harmony template, the `<|start|>`/`<|channel|>` format: the prompt the
//! published chat template renders, the assistant grammar as a token bitmask,
//! and the channel reader that separates the final answer from the analysis.

use alloc::{string::String, vec::Vec};
use core::fmt::Write;

use wasm_direct_core::math::dense::{Operand, consts::Code};

use crate::{
    consts::template::*,
    error::Rejection,
    request::{Chat, Role},
    tensor::{self, Layout},
    tokenizer::{Tokenizer, Utf8},
};

use super::{Grammar, Reader, Template, Visible};

/// The Harmony template.
#[derive(Copy, Clone, Debug, Default)]
pub struct Harmony;

impl Harmony {
    /// Appends one message: its header, its channel when it names one, and
    /// its body.
    fn message(
        prompt: &mut String,
        role: &str,
        channel: Option<&str>,
        content: impl Iterator<Item = char>,
    ) {
        // TEMPLATE:324 "<|start|>user<|message|>" + message.content + …
        // CPU: the message's start control token text.
        prompt.push_str(HARMONY_START);
        // TEMPLATE:324 "<|start|>user …"  (the role)
        // CPU: the role name.
        prompt.push_str(role);
        if let Some(channel) = channel {
            // TEMPLATE:314 "<|start|>assistant<|channel|>final<|message|>" …
            // CPU: the channel control token text.
            prompt.push_str(HARMONY_CHANNEL);
            // TEMPLATE:314 <|channel|>final
            // CPU: the channel name.
            prompt.push_str(channel);
        }
        // TEMPLATE:324 <|message|>
        // CPU: the message control token text.
        prompt.push_str(HARMONY_MESSAGE);
        // TEMPLATE:324 + message.content
        // CPU: the decoded message text.
        prompt.extend(content);
        // TEMPLATE:324 + "<|end|>"
        // CPU: the end control token text.
        prompt.push_str(HARMONY_END);
    }
}

/// The Gregorian civil date of `days` since the Unix epoch (Hinnant's era
/// decomposition).
fn civil(days: u64) -> (u64, u64, u64) {
    let shifted = days + EPOCH_DAYS;
    let era = shifted / ERA_DAYS;
    let day_of_era = shifted % ERA_DAYS;
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524
        - day_of_era / 146_096)
        / 365;
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    // TEMPLATE:202 strftime_now("%Y-%m-%d")  (the year)
    // CPU: the civil year of the day count.
    let year = year_of_era + era * ERA_YEARS + u64::from(month <= 2);
    (year, month, day)
}

impl Template for Harmony {
    type Grammar = HarmonyGrammar;
    type Reader = HarmonyReader;

    const REASONING: bool = true;

    fn prompt<const MESSAGES: usize>(
        &self,
        request: &Chat<'_, MESSAGES>,
        created: u64,
    ) -> Result<String, Rejection> {
        // TEMPLATE:202 "Current date: " + strftime_now("%Y-%m-%d")
        // CPU: the request's creation day as a civil date.
        let (year, month, day) = civil(created / DAY_SECONDS);
        let reasoning = request
            .reasoning_effort
            // TEMPLATE:203-206 "Reasoning: " + reasoning_effort
            // CPU: the requested effort matched.
            .and_then(|value| {
                HARMONY_REASONINGS
                    // PROTOCOL:412 reasoning_effort: Literal["low", …]
                    // CPU: the three effort names.
                    .into_iter()
                    // PROTOCOL:412 reasoning_effort: Literal["low", …]
                    // CPU: the name equal to the request's text.
                    .find(|&effort| value.is(effort))
            })
            // TEMPLATE:203-205 {%- set reasoning_effort = "medium" %}
            // CPU: medium by default.
            .unwrap_or(HARMONY_REASONING);
        // TEMPLATE:200-201 model_identity + "\n" "Knowledge cutoff: 2024-06\n"
        // CPU: the identity and cutoff lines of the system text.
        let mut system = String::from(HARMONY_SYSTEM);
        // TEMPLATE:202 "Current date: " + strftime_now("%Y-%m-%d") + "\n\n"
        // CPU: the date as YYYY-MM-DD.
        write!(&mut system, "{year:04}-{month:02}-{day:02}")
            // TEMPLATE:202 strftime_now("%Y-%m-%d")
            // CPU: a write failure answers 500.
            .map_err(|_| Rejection::DecodeFailed)?;
        // TEMPLATE:206 "Reasoning: "
        // CPU: the reasoning label.
        system.push_str(HARMONY_SYSTEM_REASONING);
        // TEMPLATE:206 + reasoning_effort + "\n\n"
        // CPU: the effort name.
        system.push_str(reasoning);
        // TEMPLATE:219 "# Valid channels: analysis, commentary, final. …"
        // CPU: the channel line.
        system.push_str(HARMONY_SYSTEM_CHANNELS);
        // CHAT:1329 messages: list[OpenAIMessage] = []
        // CPU: the empty prompt text.
        let mut prompt = String::new();
        // TEMPLATE:229-231 "<|start|>system<|message|>" … "<|end|>"
        // CPU: the system message.
        Self::message(&mut prompt, Role::System.name(), None, system.chars());
        // CHAT:1345 dev_msg = get_developer_message(tools=request.tools)
        // CPU: the developer message.
        Self::message(
            &mut prompt,
            // HARMONY:111 Message.from_role_and_content(Role.DEVELOPER, …)
            // CPU: the developer role name.
            Role::Developer.name(),
            None,
            // HARMONY:92 dev_msg_content = DeveloperContent.new()
            // CPU: the empty developer body.
            core::iter::empty(),
        );
        let mut has_user = false;
        // CHAT:1349 parse_chat_inputs_to_harmony_messages(request.messages)
        // CPU: the request messages in order.
        let mut messages = request.messages.iter().flatten().peekable();
        // HARMONY:228-229 for chat_msg in normalized: msgs.extend(…)
        // CPU: each message.
        while let Some(message) = messages.next() {
            has_user |= message.role == Role::User;
            let channel =
                // HARMONY:306 .with_channel("final")
                // CPU: the final channel of an assistant turn.
                (message.role == Role::Assistant).then_some(HARMONY_FINAL);
            // HARMONY:306,308 Message.from_role_and_contents(role, contents)
            // CPU: one rendered message.
            Self::message(
                &mut prompt,
                // HARMONY:242 role = chat_msg.get("role")
                // CPU: the role name.
                message.role.name(),
                channel,
                // HARMONY:296-298 contents = [TextContent(text=raw_content)]
                // CPU: the JSON-escaped text decoded.
                message.content.chars(),
            );
            // The final assistant message a request continues stays open.
            if request.continue_final_message
                && message.role == Role::Assistant
                // PROTOCOL:1132 continue_final_message: bool = Field(
                // CPU: the last assistant turn checked.
                && messages.peek().is_none()
            {
                // PROTOCOL:1132 continue_final_message
                // CPU: its <|end|> taken off, the turn left open.
                prompt.truncate(prompt.len() - HARMONY_END.len());
            }
        }
        if !has_user {
            // PROTOCOL:305 messages: list[ChatCompletionMessageParam]
            // CPU: a conversation without a user turn answers 400.
            return Err(Rejection::EmptyConversation);
        }
        if request.add_generation_prompt {
            // TEMPLATE:329-330 {%- if add_generation_prompt -%} <|start|>
            // CPU: the generation's start control token text.
            prompt.push_str(HARMONY_START);
            // TEMPLATE:330 <|start|>assistant
            // CPU: the assistant role name.
            prompt.push_str(Role::Assistant.name());
        }
        // HARMONY:322-325 render_for_completion(messages)
        // CPU: the prompt text; the tokenizer reads its control tokens.
        Ok(prompt)
    }

    fn grammar(
        &self,
        tokenizer: &Tokenizer,
    ) -> Result<Option<HarmonyGrammar>, Rejection> {
        // CHAT:146-147 self.output_refiner_cls = …("gpt_oss")
        // CPU: the grammar over the tokenizer's ids.
        HarmonyGrammar::new(tokenizer)
            // REFINER:104-110 def to_guided_grammar(…): return _GRAMMAR
            // CPU: the grammar of every request.
            .map(Some)
            // REFINER:51-56 (the token range of the o200k_harmony vocabulary)
            // CPU: a tokenizer without the Harmony tokens answers 503.
            .ok_or(Rejection::CheckpointRejected)
    }

    fn reader(&self, tokenizer: &Tokenizer) -> Option<HarmonyReader> {
        // CHAT:360 harmony_parsers = [get_streamable_parser_for_assistant() …]
        // CPU: one Harmony parser a generation.
        Some(HarmonyReader {
            // REFINER:89 start_marker: <[200006]>
            // CPU: the added token's id.
            start: tokenizer.added(HARMONY_START)?,
            // REFINER:90 end_marker: <[200007]>
            // CPU: the added token's id.
            end: tokenizer.added(HARMONY_END)?,
            // REFINER:92 channel_marker: <[200005]>
            // CPU: the added token's id.
            channel: tokenizer.added(HARMONY_CHANNEL)?,
            // REFINER:91 message_marker: <[200008]>
            // CPU: the added token's id.
            message: tokenizer.added(HARMONY_MESSAGE)?,
            stage: Stage::Direct,
            has_channel: false,
            // HARMONY:488 StreamableParser(get_encoding(), role=Role.ASSISTANT)
            // CPU: the empty channel name.
            name: Vec::new(),
            // CHAT:483 delta_text = harmony_parser.last_content_delta
            // CPU: the final channel's UTF-8 reader.
            content: Utf8::default(),
            // CHAT:507 DeltaMessage(reasoning=delta_text)
            // CPU: the analysis channel's UTF-8 reader.
            reasoning: Utf8::default(),
        })
    }
}

/// A literal the grammar spells, one or more tokens.
#[derive(Copy, Clone, Debug)]
enum Word {
    Analysis,
    Final,
    Commentary,
    To,
    Equals,
    Functions,
    Format,
    Assistant,
}

/// The position of the next assistant token in the Harmony grammar.
#[derive(Copy, Clone, Debug)]
enum Phase {
    ChannelMarker,
    Channel,
    CommentaryTail,
    RecipientEquals,
    RecipientName,
    FunctionStart,
    FunctionName,
    Format,
    Message,
    Body,
    Start,
    Assistant,
    /// Inside a word of several tokens: the word, the position of its next
    /// token, and the phase after it.
    Spelling(Word, usize, &'static Phase),
}

/// The assistant grammar of Harmony over one tokenizer's tokens.
#[derive(Clone, Debug)]
pub struct HarmonyGrammar {
    /// Every token below this one is text.
    text: usize,
    channel: usize,
    message: usize,
    constrain: usize,
    end: usize,
    finish: usize,
    call: usize,
    start: usize,
    /// The tokens of every [`Word`], in declaration order.
    words: [Vec<usize>; 8],
    phase: Phase,
}

impl HarmonyGrammar {
    /// The grammar position before the first assistant token, every token
    /// resolved through `tokenizer`.
    pub fn new(tokenizer: &Tokenizer) -> Option<Self> {
        // REFINER:92 channel_marker: <[200005]>
        // CPU: the added token's id.
        let channel = tokenizer.added(HARMONY_CHANNEL)?;
        // REFINER:91 message_marker: <[200008]>
        // CPU: the added token's id.
        let message = tokenizer.added(HARMONY_MESSAGE)?;
        // REFINER:95 constrain_marker: <[200003]>
        // CPU: the added token's id.
        let constrain = tokenizer.added(HARMONY_CONSTRAIN)?;
        // REFINER:90 end_marker: <[200007]>
        // CPU: the added token's id.
        let end = tokenizer.added(HARMONY_END)?;
        // REFINER:93 return_marker: <[200002]>
        // CPU: the added token's id.
        let finish = tokenizer.added(HARMONY_RETURN)?;
        // REFINER:94 call_marker: <[200012]>
        // CPU: the added token's id.
        let call = tokenizer.added(HARMONY_CALL)?;
        // REFINER:89 start_marker: <[200006]>
        // CPU: the added token's id.
        let start = tokenizer.added(HARMONY_START)?;
        let word = |text: &str| {
            // REFINER:32-36 "analysis"=35644, "final"=17196, …
            // CPU: a word's token ids from the tokenizer.
            tokenizer.encode(text).filter(|tokens| !tokens.is_empty())
        };
        // REFINER:62-97 _GRAMMAR = """…"""
        // CPU: the grammar's token anchors.
        Some(Self {
            text: [channel, message, constrain, end, finish, call, start]
                // REFINER:87 non_special: <[^200000-200018]>
                // CPU: the special token ids.
                .into_iter()
                // REFINER:51-54 non_special admits the regular text tokens
                // CPU: the lowest special id bounds the text range.
                .min()?,
            channel,
            message,
            constrain,
            end,
            finish,
            call,
            start,
            words: [
                // REFINER:73 analysis_channel: <[35644]>
                // CPU: the word's token ids.
                word(HARMONY_ANALYSIS)?,
                // REFINER:74 final_channel: <[17196]>
                // CPU: the word's token ids.
                word(HARMONY_FINAL)?,
                // REFINER:75 commentary_channel: <[12606]> <[815]> …
                // CPU: the word's token ids.
                word(HARMONY_COMMENTARY)?,
                // REFINER:35,77 " to="=[316, 28]  (" to")
                // CPU: the word's token ids.
                word(HARMONY_TO)?,
                // REFINER:35,77 " to="=[316, 28]  ("=")
                // CPU: the word's token ids.
                word(HARMONY_EQUALS)?,
                // REFINER:35,77 "functions"=44580
                // CPU: the word's token ids.
                word(HARMONY_FUNCTIONS)?,
                // REFINER:36,83 constrain_format: <[4108]>  ("json")
                // CPU: the word's token ids.
                word(HARMONY_FORMAT)?,
                // REFINER:32,96 assistant_role: <[173781]>
                // CPU: the word's token ids.
                word(HARMONY_ASSISTANT)?,
            ],
            phase: Phase::ChannelMarker,
        })
    }

    /// The tokens of `word`.
    fn word(&self, word: Word) -> &[usize] {
        let index = match word {
            Word::Analysis => 0,
            Word::Final => 1,
            Word::Commentary => 2,
            Word::To => 3,
            Word::Equals => 4,
            Word::Functions => 5,
            Word::Format => 6,
            Word::Assistant => 7,
        };
        &self.words[index]
    }

    /// The first token of `word`.
    fn first(&self, word: Word) -> usize {
        // REFINER:73-77 (the first token of a channel or recipient word)
        // CPU: the word's first id.
        self.word(word)[0]
    }

    /// Whether the phase admits every text token, and the listed tokens it
    /// admits beside them.
    fn set(&self) -> (bool, [Option<usize>; 3]) {
        match self.phase {
            // REFINER:65 first_message: channel_marker …
            // CPU: <|channel|> alone.
            Phase::ChannelMarker => (false, [Some(self.channel), None, None]),
            Phase::Channel => (
                false,
                [
                    // REFINER:71,73 channel_section: analysis_channel | …
                    // CPU: the first id of "analysis".
                    Some(self.first(Word::Analysis)),
                    // REFINER:71,74 channel_section: … | final_channel | …
                    // CPU: the first id of "final".
                    Some(self.first(Word::Final)),
                    // REFINER:71,75 channel_section: … | commentary_channel
                    // CPU: the first id of "commentary".
                    Some(self.first(Word::Commentary)),
                ],
            ),
            Phase::CommentaryTail => (
                false,
                // REFINER:75,65 tool_call_extras? message_marker
                // CPU: " to" or <|message|>.
                [Some(self.first(Word::To)), Some(self.message), None],
            ),
            Phase::RecipientEquals => {
                // REFINER:77 <[316]> <[28]>  (the "=")
                // CPU: the id of "=".
                (false, [Some(self.first(Word::Equals)), None, None])
            }
            Phase::RecipientName => {
                // REFINER:77 <[44580]> function_name
                // CPU: the id of "functions".
                (false, [Some(self.first(Word::Functions)), None, None])
            }
            Phase::FunctionStart => (true, [None, None, None]),
            Phase::FunctionName => {
                // REFINER:79-81 function_name …; optional_constrain
                // CPU: text, <|constrain|> or <|message|>.
                (true, [Some(self.constrain), Some(self.message), None])
            }
            Phase::Format => {
                // REFINER:83 constrain_format: <[4108]>
                // CPU: the id of "json".
                (false, [Some(self.first(Word::Format)), None, None])
            }
            // REFINER:65 … message_marker content terminator
            // CPU: <|message|> alone.
            Phase::Message => (false, [Some(self.message), None, None]),
            Phase::Body => {
                // REFINER:69,85 content: non_specials; terminator
                // CPU: text or a terminator.
                (true, [Some(self.end), Some(self.finish), Some(self.call)])
            }
            // REFINER:67 rest_messages: ( start_marker assistant_role …
            // CPU: <|start|> alone.
            Phase::Start => (false, [Some(self.start), None, None]),
            Phase::Assistant => {
                // REFINER:67 start_marker assistant_role
                // CPU: the id of "assistant".
                (false, [Some(self.first(Word::Assistant)), None, None])
            }
            Phase::Spelling(word, at, _) => {
                // REFINER:75 <[12606]> <[815]>  (a word's next token)
                // CPU: the word's next id.
                (false, [self.word(word).get(at).copied(), None, None])
            }
        }
    }

    /// The phase after the first token of `word`: the rest of the word when
    /// it spans several tokens, `then` once it ends.
    fn spell(&self, word: Word, then: &'static Phase) -> Phase {
        // REFINER:75 commentary_channel: <[12606]> <[815]>
        // CPU: a word of several tokens.
        if self.word(word).len() > 1 {
            // REFINER:75 commentary_channel: <[12606]> <[815]>
            // CPU: the word's second token next.
            Phase::Spelling(word, 1, then)
        } else {
            *then
        }
    }
}

impl Grammar for HarmonyGrammar {
    /// The text range and the rest as two `Fill` rows, the listed tokens as
    /// one `Scatter` row.
    fn allowed(&self, allowed: Operand) -> Option<()> {
        let width = allowed.extents[0];
        // REFINER:62-97 _GRAMMAR  (the rule at this position)
        // CPU: the text range switch and the listed tokens.
        let (text, listed) = self.set();
        // REFINER:87 non_special: <[^200000-200018]>
        // CPU: the text range within the row.
        let below = if text { self.text.min(width) } else { 0 };
        if below > 0 {
            // REFINER:86-87 non_specials: non_special*
            // CPU: Fill of the text range (Generation::step runs on the host).
            tensor::full(allowed.slice(0, 0, below, 1), 1.0).ok()?;
        }
        if below < width {
            // REFINER:62-97 _GRAMMAR (every other token)
            // CPU: Fill of the rest with false.
            tensor::full(allowed.slice(0, below, width, 1), 0.0).ok()?;
        }
        let mut held = [0_i64; 3];
        let mut count = 0;
        // REFINER:89-96 the marker token ids
        // CPU: each listed id.
        for token in listed.into_iter().flatten() {
            if token < width {
                // REFINER:89-96 the marker token ids
                // CPU: the id as I64.
                held[count] = i64::try_from(token).ok()?;
                count += 1;
            }
        }
        if count > 0 {
            let ones = [true; 3];
            // REFINER:89-96 the marker token ids
            // CPU: Scatter of true at the listed ids.
            tensor::index_copy(
                allowed,
                0,
                // REFINER:89-96 the marker token ids
                // CPU: the ids' I64 view.
                Operand::of(&held[..count], Code::I64),
                // REFINER:89-96 the marker token ids
                // CPU: the true values' BOOL8 view.
                Operand::of(&ones[..count], Code::Bool8),
            )
            // REFINER:62-97 _GRAMMAR
            // CPU: the call's answer.
            .ok()?;
        }
        // REFINER:104-110 def to_guided_grammar(…)
        // CPU: the bitmask row written.
        Some(())
    }

    fn advance(&mut self, token: usize) {
        // REFINER:71 channel_section: analysis | final | commentary
        // CPU: the token against a word's first id.
        let is = |word: Word| self.first(word) == token;
        self.phase = match self.phase {
            Phase::ChannelMarker => Phase::Channel,
            // REFINER:75 commentary_channel
            // CPU: "commentary" selected.
            Phase::Channel if is(Word::Commentary) => {
                // REFINER:75 <[12606]> <[815]> tool_call_extras?
                // CPU: the rest of "commentary", then its tail.
                self.spell(Word::Commentary, &Phase::CommentaryTail)
            }
            // REFINER:73 analysis_channel: <[35644]>
            // CPU: "analysis" selected.
            Phase::Channel if is(Word::Analysis) => {
                // REFINER:65 channel_section message_marker
                // CPU: the rest of "analysis", then <|message|>.
                self.spell(Word::Analysis, &Phase::Message)
            }
            // REFINER:74 final_channel: <[17196]>
            // CPU: the rest of "final", then <|message|>.
            Phase::Channel => self.spell(Word::Final, &Phase::Message),
            // REFINER:77 tool_call_extras: <[316]> <[28]> …
            // CPU: " to" selected.
            Phase::CommentaryTail if is(Word::To) => {
                // REFINER:77 <[316]> <[28]>
                // CPU: the rest of " to", then "=".
                self.spell(Word::To, &Phase::RecipientEquals)
            }
            Phase::CommentaryTail => Phase::Body,
            Phase::RecipientEquals => {
                // REFINER:77 <[28]>
                // CPU: the rest of "=", then the recipient.
                self.spell(Word::Equals, &Phase::RecipientName)
            }
            Phase::RecipientName => {
                // REFINER:77 <[44580]> function_name
                // CPU: the rest of "functions", then the name.
                self.spell(Word::Functions, &Phase::FunctionStart)
            }
            Phase::FunctionStart => Phase::FunctionName,
            Phase::FunctionName if token == self.constrain => Phase::Format,
            Phase::FunctionName if token == self.message => Phase::Body,
            Phase::FunctionName => Phase::FunctionName,
            // REFINER:81-83 constrain_marker constrain_format
            // CPU: the rest of "json", then <|message|>.
            Phase::Format => self.spell(Word::Format, &Phase::Message),
            Phase::Message => Phase::Body,
            Phase::Body
                if token == self.end
                    || token == self.finish
                    || token == self.call =>
            {
                Phase::Start
            }
            Phase::Body => Phase::Body,
            Phase::Start => Phase::Assistant,
            Phase::Assistant => {
                // REFINER:67 start_marker assistant_role channel_marker
                // CPU: the rest of "assistant", then <|channel|>.
                self.spell(Word::Assistant, &Phase::ChannelMarker)
            }
            Phase::Spelling(word, at, then) => {
                // REFINER:75 <[12606]> <[815]>  (a word of several tokens)
                // CPU: the word's remaining tokens counted.
                if at + 1 < self.word(word).len() {
                    // REFINER:75 <[12606]> <[815]>
                    // CPU: the word's next token.
                    Phase::Spelling(word, at + 1, then)
                } else {
                    *then
                }
            }
        };
    }
}

/// Where the reader stands in the generated messages.
#[derive(Copy, Clone, Debug)]
enum Stage {
    /// Before any header: text is answer text.
    Direct,
    /// Inside a header.
    Header,
    /// Inside the body of a channel the answer leaves out.
    Hidden,
    /// Inside the body of the final channel.
    Content,
    /// Inside the body of the analysis channel.
    Reasoning,
}

/// Separates the final channel and the analysis channel of generated
/// Harmony messages.
pub struct HarmonyReader {
    start: usize,
    end: usize,
    channel: usize,
    message: usize,
    stage: Stage,
    has_channel: bool,
    name: Vec<u8>,
    content: Utf8,
    reasoning: Utf8,
}

impl Reader for HarmonyReader {
    fn push(&mut self, tokenizer: &Tokenizer, token: usize) -> Option<Visible> {
        // CHAT:483-485 delta_text = … or ""
        // CPU: the empty visible text.
        let mut visible = Visible::default();
        if token == self.start || token == self.end || token == self.channel {
            self.stage = Stage::Header;
            self.has_channel = token == self.channel;
            // CHAT:479 harmony_parser.process(token_id)
            // CPU: the channel name cleared at a header.
            self.name.clear();
        } else if token == self.message {
            self.stage =
                // CHAT:504 if cur_channel == "final":
                // CPU: the final channel's body.
                if !self.has_channel || self.name == HARMONY_FINAL.as_bytes() {
                    Stage::Content
                // CHAT:506 elif cur_channel == "analysis":
                // CPU: the analysis channel's body.
                } else if self.name == HARMONY_ANALYSIS.as_bytes() {
                    Stage::Reasoning
                } else {
                    Stage::Hidden
                };
            self.has_channel = false;
            // CHAT:479 harmony_parser.process(token_id)
            // CPU: the channel name cleared at <|message|>.
            self.name.clear();
        // CHAT:479 harmony_parser.process(token_id)
        // CPU: a text token.
        } else if !tokenizer.is_added(token) {
            // CHAT:483 harmony_parser.last_content_delta
            // CPU: the token's bytes.
            let piece = tokenizer.piece(token)?;
            match self.stage {
                Stage::Header if self.has_channel => {
                    // CHAT:480 cur_channel = harmony_parser.current_channel
                    // CPU: the channel name's bytes.
                    self.name.extend_from_slice(piece);
                }
                Stage::Direct | Stage::Content => {
                    // CHAT:505 DeltaMessage(content=delta_text)
                    // CPU: the final text once its UTF-8 closes.
                    visible.content = self.content.push(piece)?;
                }
                Stage::Reasoning => {
                    // CHAT:507 DeltaMessage(reasoning=delta_text)
                    // CPU: the analysis text once its UTF-8 closes.
                    visible.reasoning = self.reasoning.push(piece)?;
                }
                Stage::Header | Stage::Hidden => {}
            }
        }
        // CHAT:483 delta_text = harmony_parser.last_content_delta
        // CPU: the token's visible text.
        Some(visible)
    }

    fn finish(&mut self) -> Visible {
        Visible {
            // HARMONY:498-515 parse_chat_output(token_ids)  (final_content)
            // CPU: the final bytes still held.
            content: self.content.finish(),
            // HARMONY:498-515 parse_chat_output(…)  (reasoning_content)
            // CPU: the analysis bytes still held.
            reasoning: self.reasoning.finish(),
        }
    }
}
