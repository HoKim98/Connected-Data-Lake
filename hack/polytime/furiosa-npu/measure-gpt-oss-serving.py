#!/usr/bin/env python3
"""Measure two gpt-oss-120b HTTP serving endpoints with one cURL loop.

One endpoint is the PolyASM guest that `wasm-direct gateway` serves; the other
is the published FuriosaAI path, `furiosa-llm serve furiosa-ai/gpt-oss-120b`.
Both receive the same request body apart from the API model name, the same
header set and the same number of sequential cURL invocations. The report
records each endpoint's card count separately: the 5.8 ms demonstration used
two cards, while the current Hugging Face Furiosa bundle lists four cards.
The report carries every request, both medians and the published target.

cURL writes the response body to this process over a pipe, one line at a
time, so the arrival of each server-sent event is timestamped as it lands.
Time per streamed content delta is the span from the first generated delta to
the last, divided by the number of intervals between them. The final
acceptance gate requires the server's independent usage token count to equal
either the explicit streamed token-ID count or the content-delta count before
it treats this measurement as token latency. The span contains no
prefill and no connection setup, which is what the published figure measures.
cURL's own `time_starttransfer` marks the response head, which a streaming
server flushes before it generates anything, so it locates the head rather
than the first token; the report carries it as `response_head_ms` and carries the
arithmetic built on it as `starttransfer_per_output_token_ms`, beside the
measured figure the comparison reads.

A request that fails to reach its endpoint produces an unreachable record
carrying the cURL exit code and the cURL error text. That record holds no
latency and no token count, and the medians pass over it: a number appears in
this report only when a server answered.

Usage:
  measure-gpt-oss-serving.py \
      --polytime-url http://127.0.0.1:9000/v1/chat/completions \
      --baseline-url http://127.0.0.1:8000/v1/chat/completions \
      --requests 32 --stream \
      --work-dir /mnt/build/polytime-npu-work/serving-harness/run \
      --output /mnt/build/reports/gpt-oss-serving.json
"""
import argparse
import datetime
import json
import shlex
import statistics
import subprocess
import sys
import time
from pathlib import Path

SCHEMA = 'polytime.furiosa.rngd.gpt-oss-serving-comparison/1'

# The published number this comparison is read against, and the publication
# that carries it.
PUBLISHED_TPOT_MS = 5.8
PUBLISHED_CARDS = 2
PUBLISHED_MODEL = 'gpt-oss-120b'
PUBLISHED_BATCH = 'small, as the publication states'
BASELINE_MODEL_CARD_URL = 'https://huggingface.co/furiosa-ai/gpt-oss-120b'
BASELINE_MODEL_CARD_CARDS = 4
PUBLISHED_SOURCE_URL = (
    'https://furiosa.ai/blog/'
    'serving-gpt-oss-120b-at-5-8-ms-tpot-with-two-rngd-cards-'
    'compiler-optimizations-in-practice'
)
PUBLISHED_SOURCE_TITLE = (
    'Serving gpt-oss-120b at 5.8 ms TPOT with two RNGD cards: '
    'compiler optimizations in practice'
)
PUBLISHED_SOURCE_DATE = '2025-10-15'
PUBLISHED_EXCERPT = 'we demonstrated running gpt-oss-120b on two RNGD chips'

DEFAULT_PROMPT = "How many r's are in 'strawberry'?"
DEFAULT_CONTENT_TYPE = 'Content-Type: application/json'

# The metric each basis names.
BASIS_STREAM = 'stream-tpot'
BASIS_WHOLE = 'whole-request-inverse-rate'

# The line cURL's `--write-out` block arrives on. The response body reaches
# this process over the same pipe, so the block announces itself: no
# server-sent event line and no JSON body line begins with this text.
WRITEOUT_MARK = 'CURL-WRITE-OUT '


def default_body(model, stream, max_tokens, prompt, return_token_ids=False):
    """The request body both endpoints receive when none is supplied."""
    body = {
        'model': model,
        'messages': [{'role': 'user', 'content': prompt}],
        'max_tokens': max_tokens,
        'temperature': 0.0,
        'stream': stream,
    }
    if stream:
        body['stream_options'] = {'include_usage': True}
    if return_token_ids:
        body['return_token_ids'] = True
    return body


def load_body(path, model, stream, max_tokens, prompt, return_token_ids=False):
    """Read the request body template, or build the default one."""
    if path is None:
        return default_body(model, stream, max_tokens, prompt,
                            return_token_ids)
    try:
        text = Path(path).read_text(encoding='utf-8')
    except OSError as error:
        raise SystemExit(f'request body template is unreadable: {error}')
    except ValueError as error:
        raise SystemExit(f'request body template is not UTF-8 text: {error}')
    try:
        body = json.loads(text)
    except json.JSONDecodeError as error:
        raise SystemExit(f'request body template is not JSON: {error}')
    if not isinstance(body, dict):
        raise SystemExit('request body template must be a JSON object')
    if model is not None:
        body['model'] = model
    body['stream'] = stream
    if stream:
        body.setdefault('stream_options', {'include_usage': True})
    if return_token_ids:
        body['return_token_ids'] = True
    return body


def header_set(supplied):
    """The header list both endpoints receive.

    A run that states no header receives the JSON content type alone. A run
    that states headers receives exactly those, with the JSON content type
    added when the run named no content type of its own.
    """
    if not supplied:
        return [DEFAULT_CONTENT_TYPE]
    named = [header.split(':', 1)[0].strip().lower() for header in supplied]
    if 'content-type' in named:
        return list(supplied)
    return [DEFAULT_CONTENT_TYPE] + list(supplied)


def curl_argv(url, body_path, timeout, headers):
    """The exact cURL invocation both endpoints receive.

    The body travels on stdout under `--no-buffer`, so each server-sent
    event reaches this process as the server flushes it. The `--write-out`
    block follows the body on the same stream, on its own marked line.
    """
    argv = ['curl', '--silent', '--show-error', '--no-buffer',
            '--request', 'POST']
    for header in headers:
        argv += ['--header', header]
    argv += [
        '--data-binary', f'@{body_path}',
        '--max-time', str(timeout),
        '--write-out', f'\\n{WRITEOUT_MARK}%{{json}}\\n',
        url,
    ]
    return argv


def milliseconds(stats, key):
    """One cURL timing field in milliseconds, or zero when it carries none."""
    value = stats.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value) * 1000.0


def scratch_text(path):
    """The text one scratch file carries, or nothing when it carries none."""
    try:
        return path.read_text(errors='replace')
    except OSError:
        return ''


def write_scratch(path, text, what):
    """Write one scratch file, or stop with the reason it stayed unwritten."""
    try:
        path.write_text(text)
    except OSError as error:
        raise SystemExit(f'{what} is unwritable: {error}')


def starttransfer_per_token(total_ms, head_ms, tokens):
    """`(request_ms - response_head_ms) / (output_tokens - 1)`, or nothing.

    The row stands under both metric bases. It states an interval only
    when the server reported at least two output tokens and the response
    head landed no later than the last response byte.
    """
    if isinstance(tokens, bool) or not isinstance(tokens, int):
        return None
    if tokens < 2 or total_ms < head_ms:
        return None
    return (total_ms - head_ms) / (tokens - 1)


def write_out(text):
    """Parse cURL's `%{json}` write-out block."""
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def stream_event(line):
    """One server-sent-event payload, or nothing when the line carries none."""
    text = line.strip()
    if not text.startswith('data:'):
        return None
    payload = text[len('data:'):].strip()
    if not payload or payload == '[DONE]':
        return None
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def event_deltas(event):
    """The text deltas, explicit delta token IDs and usage in one event."""
    deltas = 0
    token_ids = 0
    for choice in event.get('choices') or []:
        if not isinstance(choice, dict):
            continue
        ids = choice.get('token_ids')
        if isinstance(ids, list):
            token_ids += sum(isinstance(value, int) and not isinstance(value, bool)
                             for value in ids)
        delta = choice.get('delta')
        if not isinstance(delta, dict):
            continue
        if delta.get('content') or delta.get('reasoning'):
            deltas += 1
    usage_tokens = None
    usage = event.get('usage')
    if isinstance(usage, dict):
        completion = usage.get('completion_tokens')
        if isinstance(completion, int):
            usage_tokens = completion
    return deltas, token_ids, usage_tokens


def whole_tokens(text):
    """Count the output tokens one whole-response body reports."""
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None, 'unparsed-body'
    if not isinstance(parsed, dict):
        return None, 'unparsed-body'
    usage = parsed.get('usage')
    if isinstance(usage, dict):
        completion = usage.get('completion_tokens')
        if isinstance(completion, int):
            return completion, 'server-usage'
    return None, 'absent'


def drain(argv, stream, error_path, wait_s):
    """Run one cURL invocation and timestamp the stream it carries.

    Returns the cURL exit code, the parsed write-out block, the response
    text, and the arrival timeline of the generated tokens. The response
    text carries the Unicode replacement character wherever the endpoint
    sent bytes that are not UTF-8.
    """
    timeline = {
        'deltas': 0,
        'token_ids': 0,
        'usage_tokens': None,
        'first_delta_at': None,
        'last_delta_at': None,
        'first_token_id_at': None,
        'last_token_id_at': None,
        'writeout_at': None,
    }
    body = []
    stats = {}
    try:
        errors = error_path.open('w')
    except OSError as error:
        raise SystemExit(f'cURL error file is unwritable: {error}')
    with errors:
        try:
            # A response body is bytes an endpoint chose. Decoding it
            # tolerantly keeps a body that is not UTF-8 a measurement
            # rather than a raise.
            process = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                       stderr=errors, text=True, bufsize=1,
                                       encoding='utf-8', errors='replace')
        except OSError as error:
            raise SystemExit(f'cURL did not start: {error}')
        while True:
            line = process.stdout.readline()
            if not line:
                break
            now = time.monotonic()
            if line.startswith(WRITEOUT_MARK):
                stats = write_out(line[len(WRITEOUT_MARK):])
                timeline['writeout_at'] = now
                continue
            body.append(line)
            if not stream:
                continue
            event = stream_event(line)
            if event is None:
                continue
            deltas, token_ids, usage_tokens = event_deltas(event)
            if usage_tokens is not None:
                timeline['usage_tokens'] = usage_tokens
            if token_ids:
                timeline['token_ids'] += token_ids
                if timeline['first_token_id_at'] is None:
                    timeline['first_token_id_at'] = now
                timeline['last_token_id_at'] = now
            if deltas:
                timeline['deltas'] += deltas
                if timeline['first_delta_at'] is None:
                    timeline['first_delta_at'] = now
                timeline['last_delta_at'] = now
        process.stdout.close()
        try:
            exit_code = process.wait(timeout=wait_s)
        except subprocess.TimeoutExpired:
            process.kill()
            exit_code = process.wait()
            stats = stats or {}
            stats.setdefault(
                'errormsg', f'curl outlived its timeout of {wait_s} s')
    return exit_code, stats, ''.join(body), timeline


def blank_record(index):
    """A record before any measurement enters it."""
    return {
        'index': index,
        'curl_exit': None,
        'http_status': None,
        'reachable': False,
        'error': None,
        'request_ms': None,
        'ttft_ms': None,
        'response_head_ms': None,
        'connect_ms': None,
        'first_token_ms': None,
        'generation_span_ms': None,
        'content_deltas': None,
        'stream_token_ids': None,
        'output_tokens': None,
        'token_count_source': None,
        'token_interval_verified': False,
        'interval_count_source': None,
        'per_output_token_ms': None,
        'starttransfer_per_output_token_ms': None,
        'response_bytes': None,
    }


def measure_once(index, url, body_path, timeout, headers, stream, work,
                 label):
    """One cURL request, recorded whether or not the endpoint answers."""
    argv = curl_argv(url, body_path, timeout, headers)
    error_path = work / f'{label}-stderr-{index}'
    exit_code, stats, text, timeline = drain(argv, stream, error_path,
                                             timeout + 30.0)
    stderr_text = scratch_text(error_path)
    error_text = (stats.get('errormsg') or stderr_text or '').strip()
    status = stats.get('http_code')
    status = int(status) if isinstance(status, (int, float)) else None

    record = blank_record(index)
    record['curl_exit'] = exit_code
    record['http_status'] = status
    record['error'] = error_text or None
    if exit_code != 0:
        record['error'] = error_text or f'curl exited with {exit_code}'
        return record
    if status is None or not 200 <= status < 300:
        record['error'] = error_text or f'endpoint answered HTTP {status}'
        return record

    response_path = work / f'{label}-response-{index}'
    write_scratch(response_path, text, f'response file {response_path}')

    total_ms = milliseconds(stats, 'time_total')
    head_ms = milliseconds(stats, 'time_starttransfer')
    size = stats.get('size_download')
    record['reachable'] = True
    record['error'] = None
    record['request_ms'] = total_ms
    record['response_head_ms'] = head_ms
    record['connect_ms'] = milliseconds(stats, 'time_connect')
    record['response_bytes'] = int(size) if isinstance(size, (int, float)) \
        else len(text.encode('utf-8'))

    if not stream:
        tokens, source = whole_tokens(text)
        record['output_tokens'] = tokens
        record['token_count_source'] = source
        if tokens is not None and tokens > 0:
            record['per_output_token_ms'] = total_ms / tokens
    else:
        deltas = timeline['deltas']
        record['content_deltas'] = deltas
        record['stream_token_ids'] = timeline['token_ids']
        if timeline['usage_tokens'] is not None:
            record['output_tokens'] = timeline['usage_tokens']
            record['token_count_source'] = 'server-usage'
        elif deltas:
            record['output_tokens'] = deltas
            record['token_count_source'] = 'content-deltas'
        else:
            record['token_count_source'] = 'absent'

        usage_tokens = timeline['usage_tokens']
        if timeline['token_ids'] >= 2 and usage_tokens == timeline['token_ids']:
            interval_count = timeline['token_ids']
            record['interval_count_source'] = 'stream-token-ids'
            first_at = timeline['first_token_id_at']
            last_at = timeline['last_token_id_at']
        elif deltas >= 2 and usage_tokens == deltas:
            interval_count = deltas
            record['interval_count_source'] = 'content-deltas'
            first_at = timeline['first_delta_at']
            last_at = timeline['last_delta_at']
        else:
            interval_count = None
            first_at = timeline['first_token_id_at'] or timeline['first_delta_at']
            last_at = timeline['last_token_id_at'] or timeline['last_delta_at']
        end_at = timeline['writeout_at']
        if first_at is not None and end_at is not None and end_at >= first_at:
            # Anchor the first token on cURL's own timeline: the write-out
            # block lands at the end of the transfer, so the span back from
            # it to the first token subtracts off the whole request.
            record['first_token_ms'] = total_ms - (end_at - first_at) * 1000.0
            record['ttft_ms'] = record['first_token_ms']
        if first_at is not None and last_at is not None and last_at >= first_at:
            span_ms = (last_at - first_at) * 1000.0
            record['generation_span_ms'] = span_ms
            verified = interval_count is not None
            record['token_interval_verified'] = verified
            if verified:
                record['per_output_token_ms'] = span_ms / (interval_count - 1)

    # The row §7 defines carries no mode qualifier, so both bases state it.
    record['starttransfer_per_output_token_ms'] = starttransfer_per_token(
        total_ms, head_ms, record['output_tokens'])
    return record


def median(values):
    """The median of the supplied numbers, or nothing when none exist."""
    numbers = [value for value in values if isinstance(value, (int, float))]
    return statistics.median(numbers) if numbers else None


def summarize(records):
    """Medians over the requests that an endpoint answered."""
    answered = [record for record in records if record['reachable']]
    return {
        'requests': len(records),
        'reachable_requests': len(answered),
        'unreachable_requests': len(records) - len(answered),
        'median_request_ms': median(r['request_ms'] for r in answered),
        'median_ttft_ms': median(r['ttft_ms'] for r in answered),
        'median_response_head_ms': median(
            r['response_head_ms'] for r in answered),
        'median_first_token_ms': median(
            r['first_token_ms'] for r in answered),
        'median_generation_span_ms': median(
            r['generation_span_ms'] for r in answered),
        'median_content_deltas': median(
            r['content_deltas'] for r in answered),
        'median_stream_token_ids': median(
            r['stream_token_ids'] for r in answered),
        'median_output_tokens': median(r['output_tokens'] for r in answered),
        'median_per_output_token_ms': median(
            r['per_output_token_ms'] for r in answered),
        'median_starttransfer_per_output_token_ms': median(
            r['starttransfer_per_output_token_ms'] for r in answered),
    }


def ratio(left, right):
    """The quotient of two measured numbers, or nothing when one is absent."""
    if not isinstance(left, (int, float)):
        return None
    if not isinstance(right, (int, float)) or right == 0:
        return None
    return left / right


def measure_endpoint(label, role, url, command, body, args, work):
    """One whole series against one endpoint."""
    headers = header_set(args.header)
    body_path = work / f'{label}-body.json'
    write_scratch(body_path, json.dumps(body) + '\n',
                  f'request body file {body_path}')
    argv = curl_argv(url, body_path, args.timeout, headers)
    series = []
    for index in range(args.warmup):
        measure_once(f'warmup-{index}', url, body_path, args.timeout,
                     headers, args.stream, work, label)
    for index in range(args.requests):
        series.append(measure_once(index, url, body_path, args.timeout,
                                   headers, args.stream, work, label))
    summary = summarize(series)
    basis = BASIS_STREAM if args.stream else BASIS_WHOLE
    target = summary['median_per_output_token_ms']
    cards = args.cards if label == 'polytime' else args.baseline_cards
    published_conditions_match = (label == 'polytime' and args.stream
                                  and cards == PUBLISHED_CARDS)
    return {
        'label': label,
        'role': role,
        'cards': cards,
        'url': url,
        'serve_command': command,
        'curl_command': shlex.join(str(value) for value in argv),
        'request_body': body,
        'metric_basis': basis,
        'series': series,
        'summary': summary,
        'published_target_comparison': {
            'published_tpot_ms': PUBLISHED_TPOT_MS,
            'conditions_match': published_conditions_match,
            'measured_per_output_token_ms': target,
            'ratio_measured_over_published': ratio(target, PUBLISHED_TPOT_MS),
            'meets_published_target': (
                bool(published_conditions_match and target is not None
                     and target <= PUBLISHED_TPOT_MS)),
        },
    }


def compare(polytime, baseline):
    """The comparison rule, applied to the two summaries."""
    left = polytime['summary']['median_per_output_token_ms']
    right = baseline['summary']['median_per_output_token_ms']
    measured = left is not None and right is not None
    return {
        'rule': (
            'Both endpoints answer the same request body apart from model ID under the same cURL '
            'loop. The comparison reads the median per-output-token latency '
            'of each series. A verdict exists only when both series carry at '
            'least one answered request.'),
        'both_endpoints_measured': measured,
        'polytime_median_per_output_token_ms': left,
        'baseline_median_per_output_token_ms': right,
        'ratio_polytime_over_baseline': ratio(left, right),
        'verdict': (
            'unmeasured' if not measured
            else 'polytime-faster' if left < right
            else 'baseline-faster' if left > right
            else 'equal'),
    }


def run_context(args, body):
    """The run's own batch size, sequence lengths and both card counts.

    The two-card publication describes a small batch without a precise size
    or sequence lengths. The current official model bundle declares four
    cards. The report records the run's own conditions beside each result.
    """
    messages = body.get('messages') if isinstance(body, dict) else None
    prompt_chars = 0
    if isinstance(messages, list):
        for message in messages:
            content = message.get('content') if isinstance(message, dict) \
                else None
            if isinstance(content, str):
                prompt_chars += len(content)
    return {
        'batch_size': 1,
        'batch_note': 'The loop is sequential; one request is in flight at '
                      'a time.',
        'max_output_tokens': body.get('max_tokens')
        if isinstance(body, dict) else None,
        'prompt_characters': prompt_chars,
        'cards': args.cards,
        'card_note': args.card_note,
        'baseline_cards': args.baseline_cards,
        'baseline_card_note': args.baseline_card_note,
    }


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--polytime-url', required=True,
                        help='Endpoint `wasm-direct gateway` serves')
    parser.add_argument('--baseline-url', required=True,
                        help='Endpoint `furiosa-llm serve` serves')
    parser.add_argument('--polytime-model', default='gpt-oss-120b',
                        help='Model name the gateway request body carries')
    parser.add_argument('--baseline-model', default='furiosa-ai/gpt-oss-120b',
                        help='Model name the furiosa-llm request body carries')
    parser.add_argument('--body', type=Path,
                        help='Request body template; the default body is built '
                             'from --prompt and --max-tokens')
    parser.add_argument('--prompt', default=DEFAULT_PROMPT)
    parser.add_argument('--max-tokens', type=int, default=256)
    parser.add_argument('--requests', type=int, default=32,
                        help='Sequential cURL requests each endpoint receives')
    parser.add_argument('--warmup', type=int, default=0,
                        help='Requests issued before the recorded series')
    parser.add_argument('--timeout', type=float, default=120.0,
                        help='Seconds one request is given, as --max-time')
    parser.add_argument('--stream', action='store_true',
                        help='Stream the response, which separates the first '
                             'token from the rest and yields true TPOT')
    parser.add_argument('--return-token-ids', action='store_true',
                        help='Request server delta token IDs on both endpoints '
                             'and verify their count against completion_tokens')
    parser.add_argument('--header', action='append',
                        help='Header both endpoints receive, repeatable; the '
                             'JSON content type is added when none is named')
    parser.add_argument('--cards', type=int,
                        help='RNGD cards the measured run occupied')
    parser.add_argument('--card-note', default=None,
                        help='What the card count covers, recorded verbatim')
    parser.add_argument('--baseline-cards', type=int,
                        help='RNGD cards used by the official Furiosa-LLM model bundle')
    parser.add_argument('--baseline-card-note', default=None,
                        help='Source of the official-server card count')
    parser.add_argument('--work-dir', type=Path,
                        help='Directory the request bodies, the responses and '
                             'the cURL error text are written to')
    parser.add_argument('--polytime-serve-command',
                        default='wasm-direct gateway --watcher-dir '
                                '/mnt/build/polytime-gateway --addr 0.0.0.0:9000',
                        help='Command that brings the polytime endpoint up')
    parser.add_argument('--baseline-serve-command',
                        default='furiosa-llm serve furiosa-ai/gpt-oss-120b',
                        help='Command that brings the baseline endpoint up')
    parser.add_argument('--output', type=Path,
                        help='Path the report is written to; stdout always '
                             'carries it')
    args = parser.parse_args()

    if args.requests < 1:
        raise SystemExit('--requests counts at least one request')
    if args.warmup < 0:
        raise SystemExit('--warmup counts no negative request')
    if args.work_dir is None:
        raise SystemExit('--work-dir names the directory scratch files enter')
    if args.baseline_cards is None:
        args.baseline_cards = args.cards
    if (args.cards is not None and args.cards < 1) or (args.baseline_cards is not None and args.baseline_cards < 1):
        raise SystemExit('each stated accelerator card count must be positive')

    work = args.work_dir
    try:
        work.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise SystemExit(f'--work-dir is unusable: {error}')

    polytime_body = load_body(args.body, args.polytime_model, args.stream,
                              args.max_tokens, args.prompt,
                              args.return_token_ids)
    baseline_body = load_body(args.body, args.baseline_model, args.stream,
                              args.max_tokens, args.prompt,
                              args.return_token_ids)

    endpoints = [
        measure_endpoint('polytime', 'wasm-direct gateway',
                         args.polytime_url, args.polytime_serve_command,
                         polytime_body, args, work),
        measure_endpoint('baseline', 'furiosa-llm serve',
                         args.baseline_url, args.baseline_serve_command,
                         baseline_body, args, work),
    ]

    report = {
        'schema': SCHEMA,
        'generated_at': datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        'published_target': {
            'metric': 'time_per_output_token_ms',
            'value_ms': PUBLISHED_TPOT_MS,
            'model': PUBLISHED_MODEL,
            'cards': PUBLISHED_CARDS,
            'batch': PUBLISHED_BATCH,
            'source_url': PUBLISHED_SOURCE_URL,
            'source_title': PUBLISHED_SOURCE_TITLE,
            'source_date': PUBLISHED_SOURCE_DATE,
            'source_excerpt': PUBLISHED_EXCERPT,
        },
        'baseline_reference': {
            'model_card_url': BASELINE_MODEL_CARD_URL,
            'model': 'furiosa-ai/gpt-oss-120b',
            'tensor_parallel_pes': 32,
            'cards': BASELINE_MODEL_CARD_CARDS,
        },
        'run_context': run_context(args, polytime_body),
        'loop': {
            'requests': args.requests,
            'warmup': args.warmup,
            'sequential': True,
            'timeout_s': args.timeout,
            'stream': args.stream,
            'return_token_ids': args.return_token_ids,
            'headers': header_set(args.header),
            'work_dir': str(work),
            'metric_basis': BASIS_STREAM if args.stream else BASIS_WHOLE,
        },
        'metric_definitions': {
            'request_ms': "cURL's time_total for one request, in milliseconds",
            'ttft_ms': 'first streamed content or reasoning delta measured '
                       'from the start of the request; absent for a whole '
                       'response or one with no generated delta',
            'response_head_ms': "cURL's time_starttransfer, the first "
                                'response byte in milliseconds',
            'connect_ms': "cURL's time_connect, in milliseconds",
            'first_token_ms': 'the first generated token on cURL\'s own '
                              'timeline: request_ms minus the span from that '
                              'token to the end of the transfer',
            'generation_span_ms': 'the span from the first generated token to '
                                  'the last, timestamped as each server-sent '
                                  'event lands',
            'content_deltas': 'streamed deltas carrying content or reasoning',
            'stream_token_ids': 'number of explicit token IDs across all '
                                'streaming choice chunks, when requested',
            'output_tokens': 'completion_tokens the server reports, or the '
                             'count of streamed content deltas',
            'token_interval_verified': 'the server-reported completion_tokens '
                                       'equals the observed delta token-ID '
                                       'count or content-delta count, with '
                                       'at least two tokens',
            'interval_count_source': 'stream-token-ids if explicit delta IDs '
                                     'match server usage, otherwise content-deltas '
                                     'if those match server usage',
            BASIS_STREAM: 'generation_span_ms / (verified token count - 1), '
                          'only when token_interval_verified is true',
            BASIS_WHOLE: 'request_ms / output_tokens',
            'starttransfer_per_output_token_ms':
                '(request_ms - response_head_ms) / (output_tokens - 1); every basis '
                'states it, it folds the prefill into the divisor whenever '
                'the server flushes its response head before the first '
                'token, and the comparison does not read it',
            'response_bytes': "cURL's size_download, the bytes the response "
                              "body occupied",
            'unreachable': 'a request whose cURL exit code is nonzero or '
                           'whose HTTP status falls outside 2xx; it carries '
                           'no latency and no token count',
        },
        'endpoints': endpoints,
        'comparison': compare(endpoints[0], endpoints[1]),
    }

    text = json.dumps(report, indent=1) + '\n'
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except OSError as error:
        raise SystemExit(f'the report did not reach stdout: {error}')
    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text)
        except OSError as error:
            raise SystemExit(f'--output is unwritable: {error}')
    if any(endpoint['summary']['reachable_requests'] != args.requests
           for endpoint in endpoints):
        raise SystemExit('The serving comparison requires every cURL request to answer')
    if args.stream and any(
            endpoint['summary']['median_per_output_token_ms'] is None
            for endpoint in endpoints):
        raise SystemExit('The streaming comparison requires verified token intervals from both endpoints')


if __name__ == '__main__':
    main()
