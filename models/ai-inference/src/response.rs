//! Source coordinates of the line notes: furiosa-llm 2026.3.0
//! `furiosa_llm/server/`: APP = `app.py`, BASE = `serving_base.py`, CHAT =
//! `serving_chat.py`, COMPLETIONS = `serving_completions.py`, PROTOCOL =
//! `protocol.py`. The second line of each note names where the call runs:
//! `CPU` is the host, which writes every response body.

//! Chat-completion JSON written directly into caller-provided storage.

use alloc::{string::String, vec::Vec};
use core::fmt::{self, Write};

use crate::{consts::*, sampling::Sample};

/// Why a generation ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Finish {
    /// The completion reached its length limit.
    Length,
    /// The completion reached a stop token.
    Stop,
}

impl Finish {
    /// The OpenAI `finish_reason` spelling.
    pub fn name(self) -> &'static str {
        match self {
            Self::Length => FINISH_LENGTH,
            Self::Stop => FINISH_STOP,
        }
    }
}

/// One assistant completion and its measured token counts.
pub struct Completion<'a> {
    /// The completion id.
    pub id: &'a str,
    /// The creation time in seconds since the Unix epoch.
    pub created: u64,
    /// The served model name.
    pub model: &'a str,
    /// The completion text.
    pub content: &'a str,
    /// Why the generation ended.
    pub finish: Finish,
    /// The token count of the prompt.
    pub prompt_tokens: usize,
    /// The token count of the completion.
    pub completion_tokens: usize,
}

/// Escapes a complete JSON string, including surrounding quotes.
/// A writer failure leaves the prefix written so far in the caller's output.
pub fn text(output: &mut impl Write, value: &str) -> fmt::Result {
    // APP:240 ORJSONResponse(content=generator.model_dump())  (a string)
    // CPU: the opening quote.
    output.write_char('"')?;
    // APP:240 ORJSONResponse(content=…)  (the string's characters)
    // CPU: the text a character at a time.
    for value in value.chars() {
        match value {
            // APP:240 ORJSONResponse(content=…)  (a quote)
            // CPU: the quote escaped.
            '"' => output.write_str("\\\"")?,
            // APP:240 ORJSONResponse(content=…)  (a backslash)
            // CPU: the backslash escaped.
            '\\' => output.write_str("\\\\")?,
            // APP:240 ORJSONResponse(content=…)  (a line feed)
            // CPU: the \n escape.
            '\n' => output.write_str("\\n")?,
            // APP:240 ORJSONResponse(content=…)  (a carriage return)
            // CPU: the \r escape.
            '\r' => output.write_str("\\r")?,
            // APP:240 ORJSONResponse(content=…)  (a tab)
            // CPU: the \t escape.
            '\t' => output.write_str("\\t")?,
            value if value < JSON_CONTROL_LIMIT => {
                // APP:240 ORJSONResponse(content=…)  (a control character)
                // CPU: the character as a \u escape.
                write!(output, "\\u{:04x}", u32::from(value))?
            }
            // APP:240 ORJSONResponse(content=…)  (any other character)
            // CPU: the character as it stands.
            value => output.write_char(value)?,
        }
    }
    // APP:240 ORJSONResponse(content=…)  (a string)
    // CPU: the closing quote.
    output.write_char('"')
}

impl Completion<'_> {
    /// Overflowing usage counts fail before writing any response bytes.
    pub fn write_json(&self, output: &mut impl Write) -> fmt::Result {
        // APP:240 ORJSONResponse(content=generator.model_dump())
        // CPU: the body without its optional sections.
        self.write_json_with_sampling(output, None, None, None, None, |_| None)
    }

    /// Writes the completion with the requested token ids, the cached
    /// prompt prefix and the per-token log probabilities.
    pub fn write_json_with_sampling(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
        cached_prompt_tokens: Option<usize>,
        samples: Option<&[Sample]>,
        piece: impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        // CHAT:1206 response = ChatCompletionResponse(
        // CPU: the body without reasoning.
        self.write_json_with_reasoning(
            output,
            token_ids,
            prompt_token_ids,
            cached_prompt_tokens,
            None,
            samples,
            piece,
        )
    }

    /// Writes separated assistant reasoning and final text when requested.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one optional section of the OpenAI \
response body, and the callers name every section in place"
    )]
    pub fn write_json_with_reasoning(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
        cached_prompt_tokens: Option<usize>,
        reasoning: Option<&str>,
        samples: Option<&[Sample]>,
        piece: impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        let total = self
            .prompt_tokens
            // CHAT:1194 total_tokens=usage_prompt_tokens + usage_comp…
            // CPU: the total with its overflow checked.
            .checked_add(self.completion_tokens)
            // CHAT:1191 usage = UsageInfo(
            // CPU: an overflow fails ahead of every byte.
            .ok_or(fmt::Error)?;
        if cached_prompt_tokens
            // CHAT:1196 cached_tokens=usage_cached_prompt_tokens
            // CPU: a cached count past the prompt fails.
            .is_some_and(|cached| cached > self.prompt_tokens)
        {
            // CHAT:1196 cached_tokens=usage_cached_prompt_tokens
            // CPU: the body fails ahead of every byte.
            return Err(fmt::Error);
        }
        // CHAT:1207 id=request_id
        // CPU: the id key.
        output.write_str("{\"id\":")?;
        // CHAT:1207 id=request_id
        // CPU: the id as a JSON string.
        text(output, self.id)?;
        // PROTOCOL:901 object: Literal["chat.completion"]
        // CPU: the object key.
        output.write_str(",\"object\":")?;
        // PROTOCOL:901 object: Literal["chat.completion"]
        // CPU: the object name as a JSON string.
        text(output, OBJECT_COMPLETION)?;
        // CHAT:1208-1209 created=created_time, model=self.model_name
        // CPU: the creation seconds and the model key.
        write!(output, ",\"created\":{},\"model\":", self.created)?;
        // CHAT:1209 model=self.model_name
        // CPU: the model name as a JSON string.
        text(output, self.model)?;
        output
            // CHAT:1178-1180 ChatCompletionResponseChoice(index=…, message=
            // CPU: the choice, its message and the role key.
            .write_str(",\"choices\":[{\"index\":0,\"message\":{\"role\":")?;
        // CHAT:1173 ChatMessage(role=role, …)
        // CPU: "assistant" as a JSON string.
        text(output, ROLE_ASSISTANT)?;
        // CHAT:1173 content=content
        // CPU: the content key.
        output.write_str(",\"content\":")?;
        // PROTOCOL:871 content: str | None = None
        // CPU: an empty content beside a reasoning reads null.
        if reasoning.is_some() && self.content.is_empty() {
            // PROTOCOL:871 content: str | None = None
            // CPU: JSON null.
            output.write_str(VALUE_NULL)?;
        } else {
            // CHAT:1173 content=content
            // CPU: the text as a JSON string.
            text(output, self.content)?;
        }
        // CHAT:1173 reasoning=reasoning_content
        // CPU: the reasoning key.
        output.write_str(",\"reasoning\":")?;
        match reasoning {
            // CHAT:1173 reasoning=reasoning_content
            // CPU: the reasoning as a JSON string.
            Some(value) if !value.is_empty() => text(output, value)?,
            // PROTOCOL:872 reasoning: str | None = None
            // CPU: JSON null.
            _ => output.write_str(VALUE_NULL)?,
        }
        // PROTOCOL:873 tool_calls: list[ToolCall] = Field(default_factory=list)
        // CPU: empty tool_calls and the finish_reason key.
        output.write_str(",\"tool_calls\":[]},\"finish_reason\":")?;
        // CHAT:1185 else (output.finish_reason or "stop")
        // CPU: the reason as a JSON string.
        text(output, self.finish.name())?;
        if let Some(ids) = token_ids {
            // CHAT:1187 token_ids=output.token_ids if request.return_token_ids
            // CPU: the token_ids key.
            output.write_str(",\"token_ids\":")?;
            // CHAT:1187 token_ids=output.token_ids
            // CPU: the ids as a JSON array.
            write_ids(output, ids)?;
        }
        if let Some(samples) = samples {
            // CHAT:1181,1292 ChatCompletionLogProbs(content=
            // CPU: the logprobs object and its content list opened.
            output.write_str(",\"logprobs\":{\"content\":[")?;
            // CHAT:1261 for i, token_id in enumerate(token_ids):
            // CPU: each generated token's report.
            for (index, sample) in samples.iter().enumerate() {
                if index != 0 {
                    // CHAT:1277 logprobs_content.append(
                    // CPU: the separator.
                    output.write_char(',')?;
                }
                // CHAT:1278-1283 ChatCompletionLogProbsContent(token=…
                // CPU: the token text, its log probability and its bytes.
                write_probability(
                    output,
                    sample.token,
                    sample.logprob,
                    &piece,
                )?;
                // CHAT:1287 top_logprobs=self._get_top_logprobs(
                // CPU: the top_logprobs key.
                output.write_str(",\"top_logprobs\":[")?;
                for (index, &(token, probability)) in
                    // CHAT:1243 for i, p in enumerate(logprobs.items())
                    // CPU: each ranked alternative.
                    sample.top.iter().enumerate()
                {
                    if index != 0 {
                        // CHAT:1234 return [ChatCompletionLogProb(…) …]
                        // CPU: the separator.
                        output.write_char(',')?;
                    }
                    // CHAT:1235-1242 ChatCompletionLogProb(token=…, …)
                    // CPU: the alternative's text, log probability and bytes.
                    write_probability(output, token, probability, &piece)?;
                    // CHAT:1242 ChatCompletionLogProb(…) closes
                    // CPU: the alternative closed.
                    output.write_char('}')?;
                }
                // CHAT:1287-1292 top_logprobs=[…] closes the entry
                // CPU: the list and the entry closed.
                output.write_str("]}")?;
            }
            // CHAT:1292 return ChatCompletionLogProbs(content=logprobs_content)
            // CPU: the content list and the object closed.
            output.write_str("]}")?;
        }
        // CHAT:1214 prompt_logprobs=clamp_prompt_logprobs(…)
        // CPU: the choices closed and a null prompt_logprobs.
        output.write_str("}],\"prompt_logprobs\":null")?;
        if let Some(ids) = prompt_token_ids {
            // CHAT:1215 prompt_token_ids=result.prompt_token_ids if …
            // CPU: the prompt_token_ids key.
            output.write_str(",\"prompt_token_ids\":")?;
            // CHAT:1215 result.prompt_token_ids
            // CPU: the prompt ids as a JSON array.
            write_ids(output, ids)?;
        }
        // CHAT:1191-1194 UsageInfo(prompt_tokens=…, completion_tokens=…, total…
        // CPU: the usage counts.
        write!(
            output,
            ",\"usage\":{{\"prompt_tokens\":{},\"completion_tokens\":{},\"total_tokens\":{total}",
            self.prompt_tokens, self.completion_tokens
        )?;
        // CHAT:1195-1198 PromptTokensDetails(cached_tokens=…, audio_tokens=0)
        // CPU: the cached prompt count.
        write!(
            output,
            ",\"prompt_tokens_details\":{{\"cached_tokens\":{},\"audio_tokens\":0}}",
            // CHAT:1196 cached_tokens=usage_cached_prompt_tokens
            // CPU: zero for an uncached prompt.
            cached_prompt_tokens.unwrap_or(0)
        )?;
        // CHAT:1199 completion_tokens_details=CompletionTokenUsageInfo(
        // CPU: the details beside an empty reasoning.
        if reasoning.is_none_or(|value| value.is_empty()) {
            // CHAT:1199-1204 CompletionTokenUsageInfo(… = 0, …)
            // CPU: the zero counts.
            output.write_str(",\"completion_tokens_details\":{\"accepted_prediction_tokens\":0,\"audio_tokens\":0,\"reasoning_tokens\":0,\"rejected_prediction_tokens\":0}")?;
        }
        // CHAT:1210 usage=usage
        // CPU: the usage and the object closed.
        output.write_str("}}")
    }
}

/// Writes one `logprobs` entry of `token`, its closing brace left to the
/// caller.
fn write_probability(
    output: &mut impl Write,
    token: usize,
    logprob: f32,
    piece: &impl Fn(usize) -> Option<Vec<u8>>,
) -> fmt::Result {
    // BASE:42 return tokenizer.decode(token_id)
    // CPU: the token's bytes from the tokenizer vocabulary.
    let bytes = piece(token).ok_or(fmt::Error)?;
    // CHAT:1236 token=(token := self._get_decoded_token(…))
    // CPU: the token key.
    output.write_str("{\"token\":")?;
    // CHAT:1242 token.encode("utf-8", errors="replace")
    // CPU: the bytes read as text with replacement characters.
    text(output, &String::from_utf8_lossy(&bytes))?;
    // CHAT:1241 logprob=max(p[1].logprob, MIN_LOGPROB_FOR_JSON)
    // CPU: the logprob key.
    output.write_str(",\"logprob\":")?;
    // CHAT:1241 logprob=max(p[1].logprob, MIN_LOGPROB_FOR_JSON)
    // CPU: the log probability.
    write_logprob(output, logprob)?;
    // CHAT:1242 bytes=list(token.encode("utf-8", errors="replace"))
    // CPU: the bytes key.
    output.write_str(",\"bytes\":")?;
    // CHAT:1242 bytes=list(token.encode("utf-8", errors="replace"))
    // CPU: the bytes as a JSON array.
    write_ids(output, bytes.as_slice())
}

/// Writes one log probability; a token of zero probability reports
/// [`LOGPROB_FLOOR`].
fn write_logprob(output: &mut impl Write, logprob: f32) -> fmt::Result {
    // CHAT:1282 logprob=max(step_token.logprob, -9999.0)
    // CPU: a finite log probability checked.
    let probability = if logprob.is_finite() {
        // CHAT:1282 step_token.logprob
        // CPU: the f32 widened to f64.
        f64::from(logprob)
    } else {
        LOGPROB_FLOOR
    };
    // CHAT:1282 logprob=max(step_token.logprob, -9999.0)
    // CPU: the number as JSON.
    write!(output, "{probability}")
}

/// Writes the text of `token` as one JSON string.
fn write_piece(
    output: &mut impl Write,
    token: usize,
    piece: &impl Fn(usize) -> Option<Vec<u8>>,
) -> fmt::Result {
    // BASE:42 return tokenizer.decode(token_id)
    // CPU: the token's bytes from the tokenizer vocabulary.
    let bytes = piece(token).ok_or(fmt::Error)?;
    // COMPLETIONS:349-351 token = self._get_decoded_token(…)
    // CPU: the bytes as a JSON string with replacement characters.
    text(output, &String::from_utf8_lossy(&bytes))
}

/// The log-probability report of text completion tokens: each token's
/// report and its offset into the completion text.
#[derive(Copy, Clone)]
pub struct TextLogprobs<'a> {
    /// The report of every token, in generation order.
    pub samples: &'a [Sample],
    /// The completion text offset of every token.
    pub offsets: &'a [usize],
}

impl TextLogprobs<'_> {
    /// Writes the `logprobs` object of a text completion choice: the text
    /// offsets, the log probabilities, the token texts and the ranked
    /// alternatives of every token.
    pub fn write_json(
        &self,
        output: &mut impl Write,
        piece: &impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        // COMPLETIONS:378 text_offset=out_text_offset
        // CPU: the text_offset key.
        output.write_str("{\"text_offset\":")?;
        // COMPLETIONS:371-374 out_text_offset.append(…)
        // CPU: the offsets as a JSON array.
        write_ids(output, self.offsets)?;
        // COMPLETIONS:379 token_logprobs=out_token_logprobs
        // CPU: the token_logprobs key.
        output.write_str(",\"token_logprobs\":[")?;
        // COMPLETIONS:338 for i, token_id in enumerate(token_ids):
        // CPU: each generated token's report.
        for (index, sample) in self.samples.iter().enumerate() {
            if index != 0 {
                // COMPLETIONS:356 out_token_logprobs.append(token_logprob)
                // CPU: the separator.
                output.write_char(',')?;
            }
            // COMPLETIONS:352 token_logprob = max(step_token.logprob, -9999.0)
            // CPU: the log probability.
            write_logprob(output, sample.logprob)?;
        }
        // COMPLETIONS:380 tokens=out_tokens
        // CPU: the tokens key.
        output.write_str("],\"tokens\":[")?;
        // COMPLETIONS:338 for i, token_id in enumerate(token_ids):
        // CPU: each generated token's report.
        for (index, sample) in self.samples.iter().enumerate() {
            if index != 0 {
                // COMPLETIONS:355 out_tokens.append(token)
                // CPU: the separator.
                output.write_char(',')?;
            }
            // COMPLETIONS:349-351 token = self._get_decoded_token(…)
            // CPU: the token text as a JSON string.
            write_piece(output, sample.token, piece)?;
        }
        // COMPLETIONS:381 top_logprobs=out_top_logprobs
        // CPU: the top_logprobs key.
        output.write_str("],\"top_logprobs\":[")?;
        // COMPLETIONS:338 for i, token_id in enumerate(token_ids):
        // CPU: each generated token's report.
        for (index, sample) in self.samples.iter().enumerate() {
            if index != 0 {
                // COMPLETIONS:358 out_top_logprobs.append(
                // CPU: the separator.
                output.write_char(',')?;
            }
            // COMPLETIONS:359 {  (one dict a token)
            // CPU: the alternatives object opened.
            output.write_char('{')?;
            // COMPLETIONS:366-367 for i, top_lp in enumerate(step_top_logprobs…
            // CPU: each ranked alternative.
            for (rank, &(token, logprob)) in sample.top.iter().enumerate() {
                if rank != 0 {
                    // COMPLETIONS:360-366 {…: … for i, top_lp in …}
                    // CPU: the separator.
                    output.write_char(',')?;
                }
                // COMPLETIONS:360-364 self._get_decoded_token(top_lp[1], …)
                // CPU: the alternative's text as the key.
                write_piece(output, token, piece)?;
                // COMPLETIONS:365 ): max(top_lp[1].logprob, -9999.0)
                // CPU: the colon.
                output.write_char(':')?;
                // COMPLETIONS:365 max(top_lp[1].logprob, -9999.0)
                // CPU: the log probability.
                write_logprob(output, logprob)?;
            }
            // COMPLETIONS:368 }  (the dict closes)
            // CPU: the alternatives object closed.
            output.write_char('}')?;
        }
        // COMPLETIONS:377-382 return CompletionLogProbs(…)
        // CPU: the list and the object closed.
        output.write_str("]}")
    }
}

/// One whole text completion and its measured token counts.
pub struct TextCompletion<'a> {
    /// The completion id.
    pub id: &'a str,
    /// The creation time in seconds since the Unix epoch.
    pub created: u64,
    /// The served model name.
    pub model: &'a str,
    /// The completion text.
    pub text: &'a str,
    /// Why the generation ended.
    pub finish: Finish,
    /// The token count of the prompt.
    pub prompt_tokens: usize,
    /// The token count of the completion.
    pub completion_tokens: usize,
}

impl TextCompletion<'_> {
    /// Writes the `text_completion` object with the requested token ids,
    /// prompt token ids and log-probability report. Overflowing usage
    /// counts fail before writing any response bytes.
    pub fn write_json(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
        logprobs: Option<TextLogprobs<'_>>,
        piece: impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        let total = self
            .prompt_tokens
            // COMPLETIONS:305 total_tokens=usage_prompt_tokens + …
            // CPU: the total with its overflow checked.
            .checked_add(self.completion_tokens)
            // COMPLETIONS:302 usage = UsageInfo(
            // CPU: an overflow fails ahead of every byte.
            .ok_or(fmt::Error)?;
        // COMPLETIONS:312 id=request_id
        // CPU: the id key.
        output.write_str("{\"id\":")?;
        // COMPLETIONS:312 id=request_id
        // CPU: the id as a JSON string.
        text(output, self.id)?;
        // PROTOCOL:832 object: str = "text_completion"
        // CPU: the object key.
        output.write_str(",\"object\":")?;
        // PROTOCOL:832 object: str = "text_completion"
        // CPU: the object name as a JSON string.
        text(output, OBJECT_TEXT_COMPLETION)?;
        // COMPLETIONS:313-314 created=created_time, model=self.model_name
        // CPU: the creation seconds and the model key.
        write!(output, ",\"created\":{},\"model\":", self.created)?;
        // COMPLETIONS:314 model=self.model_name
        // CPU: the model name as a JSON string.
        text(output, self.model)?;
        // COMPLETIONS:285-287 CompletionResponseChoice(index=…, text=
        // CPU: the choice's index and text key.
        output.write_str(",\"choices\":[{\"index\":0,\"text\":")?;
        // COMPLETIONS:287 text=output_text
        // CPU: the text as a JSON string.
        text(output, self.text)?;
        // COMPLETIONS:288 logprobs=logprobs
        // CPU: the logprobs key.
        output.write_str(",\"logprobs\":")?;
        match logprobs {
            // COMPLETIONS:274-280 logprobs = self._create_completion_logprobs(
            // CPU: the host report of the tokens' log probabilities.
            Some(logprobs) => logprobs.write_json(output, &piece)?,
            // COMPLETIONS:283 logprobs = None
            // CPU: JSON null.
            None => output.write_str(VALUE_NULL)?,
        }
        // COMPLETIONS:289 finish_reason=output.finish_reason
        // CPU: the finish_reason key.
        output.write_str(",\"finish_reason\":")?;
        // COMPLETIONS:289 finish_reason=output.finish_reason
        // CPU: the reason as a JSON string.
        text(output, self.finish.name())?;
        if let Some(ids) = token_ids {
            // COMPLETIONS:292 token_ids=token_ids if request.return_token_ids
            // CPU: the token_ids key.
            output.write_str(",\"token_ids\":")?;
            // COMPLETIONS:292 token_ids=token_ids
            // CPU: the ids as a JSON array.
            write_ids(output, ids)?;
        }
        // COMPLETIONS:315 choices=choices
        // CPU: the choice and the list closed.
        output.write_str("}]")?;
        if let Some(ids) = prompt_token_ids {
            // COMPLETIONS:291 prompt_token_ids=prompt_token_ids if …
            // CPU: the prompt_token_ids key.
            output.write_str(",\"prompt_token_ids\":")?;
            // COMPLETIONS:291 prompt_token_ids=prompt_token_ids
            // CPU: the prompt ids as a JSON array.
            write_ids(output, ids)?;
        }
        // COMPLETIONS:302-305 UsageInfo(prompt_tokens=…, completion_tokens=…
        // CPU: the usage counts and the object closed.
        write!(
            output,
            ",\"usage\":{{\"prompt_tokens\":{},\"completion_tokens\":{},\"total_tokens\":{total}}}}}",
            self.prompt_tokens, self.completion_tokens
        )
    }
}

/// Writes `ids`, token ids or bytes, as a JSON array.
pub(crate) fn write_ids(
    output: &mut impl Write,
    ids: &[impl fmt::Display],
) -> fmt::Result {
    // APP:226 ORJSONResponse(content=generator.model_dump())  (a list)
    // CPU: the opening bracket.
    output.write_char('[')?;
    // APP:226 ORJSONResponse(content=…)  (the list's items)
    // CPU: each id.
    for (index, id) in ids.iter().enumerate() {
        if index != 0 {
            // APP:226 ORJSONResponse(content=…)  (a list)
            // CPU: the separator.
            output.write_char(',')?;
        }
        // APP:226 ORJSONResponse(content=…)  (an int)
        // CPU: the id in decimal.
        write!(output, "{id}")?;
    }
    // APP:226 ORJSONResponse(content=…)  (a list)
    // CPU: the closing bracket.
    output.write_char(']')
}
