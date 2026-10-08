"""The furiosa-llm surface, served by the OpenAI-compatible routes of
`wasm-direct gateway`.

`LLM` names a deployment of the gateway: `served_model_name`, else the model
id. Each prompt travels as one request to `<endpoint>/completions` or
`<endpoint>/chat/completions`, where the ai-inference front runs the PolyASM
model guest and polytime places its stages on the CPU lane or on the RNGD
cards polylogy leases. The endpoint is `FURIOSA_LLM_ENDPOINT`, by default
`http://127.0.0.1:8000/v1`.
"""

import enum
import os

import openai

__all__ = [
    "LLM",
    "CompletionOutput",
    "Logprob",
    "RequestOutput",
    "RequestOutputKind",
    "SamplingParams",
]

DEFAULT_ENDPOINT = "http://127.0.0.1:8000/v1"

# The sampling fields the front parses, sent when set.
_SAMPLING_FIELDS = (
    "best_of",
    "ignore_eos",
    "max_tokens",
    "min_p",
    "min_tokens",
    "n",
    "repetition_penalty",
    "skip_special_tokens",
    "stop_token_ids",
    "temperature",
    "top_k",
    "top_p",
)


class RequestOutputKind(enum.Enum):
    """What each output of a request carries."""

    CUMULATIVE = 0
    DELTA = 1
    FINAL_ONLY = 2


class SamplingParams:
    """How the model samples each token, with the official keywords and
    defaults."""

    def __init__(self, *, n=1, best_of=None, repetition_penalty=1.0, temperature=1.0, top_p=1.0, top_k=-1, min_p=0.0,
                 stop_token_ids=None, ignore_eos=False, use_beam_search=False, length_penalty=1.0,
                 early_stopping=False, max_tokens=16, min_tokens=0, skip_special_tokens=True, logprobs=None,
                 prompt_logprobs=None, output_kind=RequestOutputKind.CUMULATIVE, structured_outputs=None):
        self.n = n
        self.best_of = best_of
        self.repetition_penalty = repetition_penalty
        self.temperature = temperature
        self.top_p = top_p
        self.top_k = top_k
        self.min_p = min_p
        self.stop_token_ids = list(stop_token_ids or [])
        self.ignore_eos = ignore_eos
        self.use_beam_search = use_beam_search
        self.length_penalty = length_penalty
        self.early_stopping = early_stopping
        self.max_tokens = max_tokens
        self.min_tokens = min_tokens
        self.skip_special_tokens = skip_special_tokens
        self.logprobs = logprobs
        self.prompt_logprobs = prompt_logprobs
        self.output_kind = output_kind
        self.structured_outputs = structured_outputs

    def __repr__(self):
        fields = ", ".join(f"{key}={value!r}" for key, value in vars(self).items())
        return f"SamplingParams({fields})"

    def body(self, chat):
        """The request fields of these parameters."""
        body = {name: getattr(self, name) for name in _SAMPLING_FIELDS if getattr(self, name) is not None}
        if self.logprobs is not None:
            body.update({"logprobs": True, "top_logprobs": self.logprobs} if chat else {"logprobs": self.logprobs})
        return body


class Logprob:
    """The log probability of one token, its rank and its text."""

    def __init__(self, logprob, rank=None, decoded_token=None):
        self.logprob = logprob
        self.rank = rank
        self.decoded_token = decoded_token

    def __repr__(self):
        return f"Logprob(logprob={self.logprob!r}, rank={self.rank!r}, decoded_token={self.decoded_token!r})"


class CompletionOutput:
    """One generated sequence."""

    def __init__(self, index, text, token_ids, logprobs=None, finish_reason=None):
        self.index = index
        self.text = text
        self.token_ids = token_ids
        self.logprobs = logprobs
        self.finish_reason = finish_reason

    def __repr__(self):
        return (f"CompletionOutput(index={self.index}, text={self.text!r}, token_ids={self.token_ids}, "
                f"logprobs={self.logprobs}, finish_reason={self.finish_reason!r})")


class RequestOutput:
    """The answer to one prompt."""

    def __init__(self, request_id, prompt, prompt_token_ids, prompt_logprobs, outputs, finished,
                 num_cached_tokens=0):
        self.request_id = request_id
        self.prompt = prompt
        self.prompt_token_ids = prompt_token_ids
        self.prompt_logprobs = prompt_logprobs
        self.outputs = outputs
        self.finished = finished
        self.num_cached_tokens = num_cached_tokens

    def __repr__(self):
        return (f"RequestOutput(request_id={self.request_id!r}, prompt={self.prompt!r}, "
                f"prompt_token_ids={self.prompt_token_ids}, outputs={self.outputs}, finished={self.finished})")


def _logprobs(logprobs, token_ids):
    """One `{token id: Logprob}` per generated token, from the completion or
    the chat shape of an answer."""
    if not logprobs:
        return None
    if logprobs.content is not None:
        entries = [(entry.token, entry.logprob, [top.logprob for top in entry.top_logprobs or []])
                   for entry in logprobs.content]
    else:
        tops = logprobs.top_logprobs or [None] * len(logprobs.tokens)
        entries = [(token, logprob, list((top.model_dump() if top else {}).values()))
                   for token, logprob, top in zip(logprobs.tokens, logprobs.token_logprobs, tops)]
    return [{token_id: Logprob(logprob, 1 + sum(other > logprob for other in others), token)}
            for token_id, (token, logprob, others) in zip(token_ids, entries)]


class LLM:
    """A served model of `wasm-direct gateway`."""

    def __init__(self, model_id_or_path, *, fxb=None, revision=None, devices=None, data_parallel_size=None,
                 pipeline_parallel_size=None, tokenizer=None, seed=None, served_model_name=None, **kwargs):
        if isinstance(served_model_name, (list, tuple)):
            served_model_name = served_model_name[0] if served_model_name else None
        self.model = served_model_name or str(model_id_or_path)
        self.model_id_or_path = model_id_or_path
        self.revision = revision
        self.devices = devices
        self.data_parallel_size = data_parallel_size
        self.pipeline_parallel_size = pipeline_parallel_size
        self.tokenizer = tokenizer
        self.seed = seed
        self.options = kwargs
        self.endpoint = os.environ.get("FURIOSA_LLM_ENDPOINT", DEFAULT_ENDPOINT)
        self._client = openai.OpenAI(base_url=self.endpoint, api_key="EMPTY")

    @classmethod
    def load_artifact(cls, model_id_or_path, **kwargs):
        """The same as `LLM(model_id_or_path, **kwargs)`."""
        return cls(model_id_or_path, **kwargs)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.shutdown()

    def get_default_sampling_params(self):
        """The sampling parameters a request without its own takes."""
        return SamplingParams()

    def _body(self, sampling_params, chat):
        body = (sampling_params or self.get_default_sampling_params()).body(chat)
        body["return_token_ids"] = True
        if self.seed is not None:
            body["seed"] = self.seed
        return body

    def _output(self, answer, prompt, prompt_token_ids):
        outputs = []
        for choice in answer.choices:
            text = choice.text if choice.message is None else choice.message.content
            token_ids = choice.token_ids or []
            outputs.append(CompletionOutput(choice.index, text, token_ids, _logprobs(choice.logprobs, token_ids),
                                            choice.finish_reason))
        prompt_token_ids = prompt_token_ids or answer.prompt_token_ids
        return RequestOutput(answer.id, prompt, prompt_token_ids, None, outputs, True)

    def generate(self, prompts=None, sampling_params=None, prompt_token_ids=None, tokenizer_kwargs=None):
        """Completes each prompt, text or token ids, and answers one
        `RequestOutput` per prompt."""
        if isinstance(prompts, str):
            prompts = [prompts]
        if prompt_token_ids and isinstance(prompt_token_ids[0], int):
            prompt_token_ids = [prompt_token_ids]
        requests = [(text, None, text) for text in prompts or []]
        requests += [(None, ids, ids) for ids in prompt_token_ids or []]
        body = self._body(sampling_params, False)
        results = []
        for text, ids, prompt in requests:
            answer = self._client.completions.create(model=self.model, prompt=prompt, extra_body=body)
            choice = answer.choices[0] if answer.choices else None
            results.append(self._output(answer, text, ids or (choice.prompt_token_ids if choice else None)))
        return results

    def chat(self, messages, sampling_params=None, chat_template=None, chat_template_content_format="string",
             add_generation_prompt=True, continue_final_message=False, tools=None, chat_template_kwargs=None):
        """Answers one conversation, or each of a list of conversations."""
        conversations = messages if messages and isinstance(messages[0], (list, tuple)) else [messages]
        body = self._body(sampling_params, True)
        body.update(add_generation_prompt=add_generation_prompt, continue_final_message=continue_final_message,
                    chat_template=chat_template, chat_template_kwargs=chat_template_kwargs, tools=tools)
        body = {key: value for key, value in body.items() if value is not None}
        return [self._output(self._client.chat.completions.create(model=self.model, messages=list(conversation),
                                                                  extra_body=body), None, None)
                for conversation in conversations]

    async def stream_generate(self, prompt, sampling_params=None, prompt_token_ids=None, tokenizer_kwargs=None):
        """Yields the text of each generated token as it arrives."""
        client = openai.AsyncOpenAI(base_url=self.endpoint, api_key="EMPTY")
        stream = await client.completions.create(model=self.model, prompt=prompt_token_ids or prompt, stream=True,
                                                 extra_body=self._body(sampling_params, False))
        async for chunk in stream:
            for choice in chunk.choices:
                if choice.text:
                    yield choice.text

    def shutdown(self):
        """Every request closes its own connection."""
        self._client.close()
