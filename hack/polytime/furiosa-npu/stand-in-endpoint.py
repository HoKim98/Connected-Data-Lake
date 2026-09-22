#!/usr/bin/env python3
"""A local stand-in for an OpenAI chat-completions endpoint.

This server answers `POST /v1/chat/completions` with a fixed body under a
delay the caller controls, so the measurement harness's own behaviour is
observable without an accelerator. It generates no text: it replays one
constant answer token by token on a schedule.

Two delays shape every answer:

  --prefill-ms   Time from the request arriving to the first output token.
  --tpot-ms      Time between one output token and the next.

So a streamed answer of `n` tokens occupies `prefill + (n - 1) * tpot`
milliseconds, its true time per output token is `--tpot-ms`, and its
prefill is `--prefill-ms`. Those two figures are what a harness reading
the stream is measured against.

`--header-flush` selects when the response head reaches the socket:

  early             The status line and headers go out before the prefill
                    delay. This is what a streaming server does.
  with-first-token  The head and the first token go out together, after
                    the prefill delay.

A request MAY override either delay with the query parameters
`prefill_ms` and `tpot_ms`, and the token count with `tokens`, so one
running server serves several delay profiles.

Every failure answers as a value: an unparsable body, an unknown route
and an unsupported method each produce an HTTP status and a JSON error
object, and no request tears the server down.

Usage:
  stand-in-endpoint.py --port 9101 --prefill-ms 40 --tpot-ms 6 --tokens 32
"""
import argparse
import http.server
import json
import socketserver
import sys
import threading
import time
import urllib.parse

ANSWER_TOKENS = [
    'There', ' are', ' three', ' letter', ' r', "'s", ' in', ' the',
    ' word', ' strawberry', ':', ' one', ' after', ' the', ' t', ',',
    ' and', ' two', ' together', ' near', ' the', ' end', '.', ' So',
    ' the', ' count', ' is', ' three', ' r', "'s", ' total', '.',
]

PROMPT_TOKENS = 17


def token_at(index):
    """The output token at one position, repeating the fixed answer."""
    return ANSWER_TOKENS[index % len(ANSWER_TOKENS)]


# The longest span this endpoint waits, which every platform clock holds.
MAX_SLEEP_SECONDS = 3600.0
# The largest token count this endpoint answers, which every platform int
# holds.
MAX_TOKENS = 1 << 20


def sleep_ms(milliseconds):
    """Wait the stated number of milliseconds, never a negative or
    unbounded span. A span the platform clock cannot hold waits the longest
    span it can, so the request still answers."""
    if not milliseconds > 0 or milliseconds != milliseconds:
        return
    seconds = min(milliseconds / 1000.0, MAX_SLEEP_SECONDS)
    time.sleep(seconds)


class Settings:
    """The delay profile one request is answered under."""

    def __init__(self, prefill_ms, tpot_ms, tokens, model, header_flush):
        self.prefill_ms = prefill_ms
        self.tpot_ms = tpot_ms
        self.usage = True
        self.tokens = tokens
        self.model = model
        self.header_flush = header_flush

    def override(self, query, body):
        """A copy carrying the per-request overrides this request states."""
        prefill = read_float(query.get('prefill_ms'), self.prefill_ms)
        tpot = read_float(query.get('tpot_ms'), self.tpot_ms)
        counted = read_float(query.get('tokens'), float(self.tokens))
        tokens = int(counted) if -MAX_TOKENS <= counted <= MAX_TOKENS \
            else self.tokens
        requested = body.get('max_tokens') if isinstance(body, dict) else None
        if isinstance(requested, int) and requested > 0:
            tokens = min(tokens, requested)
        return Settings(max(prefill, 0.0), max(tpot, 0.0), max(tokens, 1),
                        self.model, self.header_flush)


def read_float(values, fallback):
    """The first query value as a number, or the stated fallback."""
    if not values:
        return fallback
    try:
        parsed = float(values[0])
    except (TypeError, ValueError):
        return fallback
    # An infinity or a NaN converts to no integer and names no sleep span, so
    # the stated fallback answers instead of the arithmetic failing later.
    if parsed != parsed or parsed in (float('inf'), float('-inf')):
        return fallback
    try:
        return parsed
    except (TypeError, ValueError):
        return fallback


class Handler(http.server.BaseHTTPRequestHandler):
    """One connection of the stand-in endpoint."""

    protocol_version = 'HTTP/1.1'
    settings = Settings(0.0, 0.0, 32, 'gpt-oss-120b', 'early')
    log_lock = threading.Lock()
    quiet = False

    def log_message(self, fmt, *args):
        """One line per request on stderr, or silence under --quiet."""
        if self.quiet:
            return
        with self.log_lock:
            sys.stderr.write('%s - %s\n' % (
                self.address_string(), fmt % args))
            sys.stderr.flush()

    def read_body(self):
        """The request body, as far as Content-Length states it."""
        raw = self.headers.get('Content-Length')
        try:
            length = int(raw) if raw is not None else 0
        except ValueError:
            return None, 'Content-Length is not an integer'
        if length < 0:
            return None, 'Content-Length is negative'
        if length == 0:
            return {}, None
        try:
            data = self.rfile.read(length)
        except OSError as error:
            return None, f'request body did not arrive: {error}'
        if len(data) != length:
            return None, 'request body is shorter than Content-Length'
        try:
            parsed = json.loads(data.decode('utf-8', errors='replace'))
        except json.JSONDecodeError as error:
            return None, f'request body is not JSON: {error}'
        if not isinstance(parsed, dict):
            return None, 'request body is not a JSON object'
        return parsed, None

    def answer_error(self, status, message):
        """Answer one failure as a value."""
        payload = json.dumps({
            'error': {'message': message, 'type': 'invalid_request_error'},
        }).encode('utf-8')
        self.answer_body(status, 'application/json', payload)

    def answer_body(self, status, content_type, payload):
        """One whole answer, or silence when the client already left."""
        try:
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()
        except OSError:
            return False
        return True

    def do_GET(self):
        """`/healthz` answers 200; every other GET answers 404."""
        path = urllib.parse.urlparse(self.path).path
        if path == '/healthz':
            self.answer_body(200, 'application/json', b'{"status":"ok"}')
            return
        self.answer_error(404, f'no route serves GET {path}')

    def do_POST(self):
        """The chat-completions route, streamed or whole."""
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        body, failure = self.read_body()
        if failure is not None:
            self.answer_error(400, failure)
            return
        if parsed.path != '/v1/chat/completions':
            self.answer_error(404, f'no route serves POST {parsed.path}')
            return
        settings = self.settings.override(query, body)
        settings.usage = 'no_usage' not in query
        if body.get('stream') is True:
            self.answer_stream(settings)
            return
        self.answer_whole(settings)

    def answer_whole(self, settings):
        """One whole-response answer after the full generation span."""
        sleep_ms(settings.prefill_ms)
        sleep_ms(settings.tpot_ms * (settings.tokens - 1))
        content = ''.join(token_at(i) for i in range(settings.tokens))
        payload = json.dumps({
            'id': 'chatcmpl-stand-in',
            'object': 'chat.completion',
            'created': int(time.time()),
            'model': settings.model,
            'choices': [{
                'index': 0,
                'message': {'role': 'assistant', 'content': content},
                'finish_reason': 'stop',
            }],
            'usage': {
                'prompt_tokens': PROMPT_TOKENS,
                'completion_tokens': settings.tokens,
                'total_tokens': PROMPT_TOKENS + settings.tokens,
            },
        }).encode('utf-8')
        self.answer_body(200, 'application/json', payload)

    def send_stream_head(self):
        """The response head of a chunked server-sent-event stream."""
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            self.wfile.flush()
        except OSError:
            return False
        return True

    def send_chunk(self, text):
        """One HTTP chunk, flushed to the socket.

        Answers whether the chunk reached the client, so a caller that
        hangs up mid-stream ends the answer rather than raising.
        """
        data = text.encode('utf-8')
        try:
            self.wfile.write(b'%X\r\n' % len(data))
            self.wfile.write(data)
            self.wfile.write(b'\r\n')
            self.wfile.flush()
        except OSError:
            return False
        return True

    def send_last_chunk(self):
        """The terminating zero-length chunk."""
        try:
            self.wfile.write(b'0\r\n\r\n')
            self.wfile.flush()
        except OSError:
            return False
        return True

    def event(self, settings, index, content):
        """One `chat.completion.chunk` server-sent event."""
        return 'data: ' + json.dumps({
            'id': 'chatcmpl-stand-in',
            'object': 'chat.completion.chunk',
            'created': int(time.time()),
            'model': settings.model,
            'choices': [{
                'index': 0,
                'delta': {'content': content},
                'finish_reason': None,
            }],
            'usage': None,
        }) + '\n\n'

    def answer_stream(self, settings):
        """One token per event, on the delay profile this request carries."""
        early = settings.header_flush == 'early'
        if early:
            self.send_stream_head()
        sleep_ms(settings.prefill_ms)
        if not early:
            self.send_stream_head()
        for index in range(settings.tokens):
            if index > 0:
                sleep_ms(settings.tpot_ms)
            if not self.send_chunk(
                    self.event(settings, index, token_at(index))):
                return
        delivered = self.send_chunk('data: ' + json.dumps({
            'id': 'chatcmpl-stand-in',
            'object': 'chat.completion.chunk',
            'created': int(time.time()),
            'model': settings.model,
            'choices': [{
                'index': 0,
                'delta': {},
                'finish_reason': 'stop',
            }],
            'usage': {
                'prompt_tokens': PROMPT_TOKENS,
                'completion_tokens': settings.tokens,
                'total_tokens': PROMPT_TOKENS + settings.tokens,
            } if settings.usage else None,
        }) + '\n\n')
        if not delivered:
            return
        if not self.send_chunk('data: [DONE]\n\n'):
            return
        self.send_last_chunk()


class Server(socketserver.ThreadingTCPServer):
    """A threading server that reuses its address on restart."""

    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        """One line naming the connection that ended, never a traceback."""
        reason = sys.exc_info()[1]
        sys.stderr.write('connection from %s ended: %s\n' % (
            client_address, reason))
        sys.stderr.flush()


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--addr', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=9101)
    parser.add_argument('--prefill-ms', type=float, default=0.0,
                        help='Delay from the request to the first token')
    parser.add_argument('--tpot-ms', type=float, default=0.0,
                        help='Delay between one token and the next')
    parser.add_argument('--tokens', type=int, default=32,
                        help='Output tokens one answer carries')
    parser.add_argument('--model', default='gpt-oss-120b',
                        help='Model name every answer reports')
    parser.add_argument('--header-flush', choices=['early', 'with-first-token'],
                        default='early',
                        help='When the response head reaches the socket')
    parser.add_argument('--quiet', action='store_true',
                        help='Log no request lines')
    args = parser.parse_args()

    if args.tokens < 1:
        raise SystemExit('--tokens counts at least one token')

    Handler.settings = Settings(max(args.prefill_ms, 0.0),
                                max(args.tpot_ms, 0.0), args.tokens,
                                args.model, args.header_flush)
    Handler.quiet = args.quiet

    try:
        server = Server((args.addr, args.port), Handler)
    except OSError as error:
        raise SystemExit(
            f'no socket listens on {args.addr}:{args.port}: {error}')

    with server:
        sys.stderr.write(
            'stand-in endpoint on http://%s:%d/v1/chat/completions '
            'prefill=%.3fms tpot=%.3fms tokens=%d header-flush=%s\n' % (
                args.addr, args.port, Handler.settings.prefill_ms,
                Handler.settings.tpot_ms, Handler.settings.tokens,
                Handler.settings.header_flush))
        sys.stderr.flush()
        try:
            server.serve_forever(poll_interval=0.05)
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()


if __name__ == '__main__':
    main()
