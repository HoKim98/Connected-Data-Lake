"""The OpenAI client surface, served by the OpenAI-compatible routes of
`wasm-direct gateway`.

The client speaks HTTP/1.1 through `http.client`, which the PolyASM
interpreter carries over its socket module and the eDMA socket ring of
wasm-direct. The interpreter runs one thread, so `AsyncOpenAI` reads inside
its coroutines and yields to the event loop between stream chunks.
"""

import asyncio
import http.client
import json
import os
import urllib.parse

__all__ = [
    "APIConnectionError",
    "APIError",
    "APIStatusError",
    "AsyncOpenAI",
    "AsyncStream",
    "BaseModel",
    "OpenAI",
    "OpenAIError",
    "Stream",
]

DEFAULT_BASE_URL = "http://127.0.0.1:8000/v1"
DEFAULT_TIMEOUT = 600.0


class OpenAIError(Exception):
    """The base of every error this client raises."""


class APIError(OpenAIError):
    """A request that ended without an answer."""

    def __init__(self, message, request=None, *, body=None):
        super().__init__(message)
        self.message = message
        self.request = request
        self.body = body


class APIConnectionError(APIError):
    """A request that reached no server."""

    def __init__(self, *, message="Connection error.", request=None):
        super().__init__(message, request)


class APIStatusError(APIError):
    """An answer with a status of 400 or above."""

    def __init__(self, message, *, response=None, body=None, status_code=None):
        super().__init__(message, body=body)
        self.response = response
        self.status_code = status_code


class BaseModel:
    """A JSON object read by attribute, the way the official response types
    read; an absent field reads as None."""

    def __init__(self, data):
        object.__setattr__(self, "_data", data)
        for key, value in data.items():
            object.__setattr__(self, key, _model(value))

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return None

    def __getitem__(self, key):
        return getattr(self, key)

    def __iter__(self):
        return iter(self.data or ())

    def __repr__(self):
        return f"{type(self).__name__}({self.model_dump_json()})"

    def model_dump(self):
        """The object as plain JSON values."""
        return self._data

    def model_dump_json(self, indent=None):
        """The object as JSON text."""
        return json.dumps(self._data, indent=indent)

    to_dict = model_dump
    to_json = model_dump_json


def _model(value):
    if isinstance(value, dict):
        return BaseModel(value)
    if isinstance(value, list):
        return [_model(item) for item in value]
    return value


class _Transport:
    """One server: its address, path prefix and headers."""

    def __init__(self, base_url, api_key, timeout, default_headers):
        url = urllib.parse.urlsplit(base_url.rstrip("/"))
        self.host = url.hostname or "127.0.0.1"
        self.port = url.port or 80
        self.prefix = url.path
        self.timeout = timeout
        self.headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if api_key:
            self.headers["Authorization"] = f"Bearer {api_key}"
        self.headers.update(default_headers or {})

    def open(self, method, path, body=None):
        """Sends one request and answers the connection and its response."""
        connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        payload = None if body is None else json.dumps(body).encode()
        try:
            connection.request(method, self.prefix + path, body=payload, headers=self.headers)
            response = connection.getresponse()
        except OSError as error:
            connection.close()
            raise APIConnectionError(message=f"{method} {self.prefix}{path}: {error}") from error
        if response.status >= 400:
            text = response.read().decode("utf-8", "replace")
            connection.close()
            try:
                body = json.loads(text)
            except ValueError:
                body = text
            raise APIStatusError(f"Error code: {response.status} - {text}", response=response, body=body,
                                 status_code=response.status)
        return connection, response

    def json(self, method, path, body=None):
        """The JSON answer of one request."""
        connection, response = self.open(method, path, body)
        try:
            return json.loads(response.read())
        finally:
            connection.close()

    def events(self, path, body):
        """The JSON payload of each server-sent `data:` line, up to
        `data: [DONE]`."""
        connection, response = self.open("POST", path, body)
        try:
            while line := response.readline():
                line = line.strip()
                if not line.startswith(b"data:"):
                    continue
                data = line[5:].strip()
                if data == b"[DONE]":
                    return
                yield json.loads(data)
        finally:
            connection.close()


class Stream:
    """The chunks of a streamed answer."""

    def __init__(self, events):
        self._events = events

    def __iter__(self):
        for event in self._events:
            yield BaseModel(event)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        """Closes the connection."""
        self._events.close()


class AsyncStream:
    """The chunks of a streamed answer, read by `async for`."""

    def __init__(self, events):
        self._events = events

    def __aiter__(self):
        return self

    async def __anext__(self):
        await asyncio.sleep(0)
        try:
            return BaseModel(next(self._events))
        except StopIteration:
            raise StopAsyncIteration from None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close()

    async def close(self):
        """Closes the connection."""
        self._events.close()


class Completions:
    """`completions` and `chat.completions`: one route each."""

    def __init__(self, transport, path):
        self._transport = transport
        self._path = path

    def _create(self, stream_type, model, stream, extra_body, params):
        body = {"model": model, **{key: value for key, value in params.items() if value is not None}}
        body.update(extra_body or {})
        if stream:
            body["stream"] = True
            return stream_type(self._transport.events(self._path, body))
        return BaseModel(self._transport.json("POST", self._path, body))

    def create(self, *, model, stream=False, extra_body=None, extra_headers=None, extra_query=None, timeout=None,
               **params):
        """Sends one request; `stream=True` answers a `Stream` of chunks."""
        return self._create(Stream, model, stream, extra_body, params)


class AsyncCompletions(Completions):
    """`completions` and `chat.completions` of `AsyncOpenAI`."""

    async def create(self, *, model, stream=False, extra_body=None, extra_headers=None, extra_query=None,
                     timeout=None, **params):
        """Sends one request; `stream=True` answers an `AsyncStream` of
        chunks."""
        await asyncio.sleep(0)
        return self._create(AsyncStream, model, stream, extra_body, params)


class Chat:
    """`chat`: its `completions`."""

    def __init__(self, completions):
        self.completions = completions


class Models:
    """`models`: the served model list."""

    def __init__(self, transport):
        self._transport = transport

    def list(self):
        """The served models; iterating answers each one."""
        return BaseModel(self._transport.json("GET", "/models"))


class AsyncModels(Models):
    """`models` of `AsyncOpenAI`."""

    async def list(self):
        """The served models; iterating answers each one."""
        await asyncio.sleep(0)
        return Models.list(self)


class OpenAI:
    """A client of one OpenAI-compatible server."""

    _completions = Completions
    _models = Models

    def __init__(self, *, api_key=None, organization=None, project=None, base_url=None, timeout=DEFAULT_TIMEOUT,
                 max_retries=2, default_headers=None, default_query=None, http_client=None):
        self.api_key = api_key if api_key is not None else os.environ.get("OPENAI_API_KEY", "")
        self.base_url = base_url or os.environ.get("OPENAI_BASE_URL") or DEFAULT_BASE_URL
        self.timeout = timeout
        self.max_retries = max_retries
        transport = _Transport(str(self.base_url), self.api_key, timeout, default_headers)
        self.completions = self._completions(transport, "/completions")
        self.chat = Chat(self._completions(transport, "/chat/completions"))
        self.models = self._models(transport)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        """Every request closes its own connection."""


class AsyncOpenAI(OpenAI):
    """A client of one OpenAI-compatible server, for coroutines."""

    _completions = AsyncCompletions
    _models = AsyncModels

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close()

    async def close(self):
        """Every request closes its own connection."""
