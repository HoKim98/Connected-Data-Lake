#!/usr/bin/env python3
"""Preserve Qwen and GPT own-driver 105-trial captures in bench.csv."""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

CRATE = Path(__file__).resolve().parents[1]
WORKSPACE = CRATE.parents[1]
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def relative(path):
    return str(path.resolve().relative_to(WORKSPACE))


def capture_rows(csv_path, model_key, fields, args):
    csv_path = csv_path.resolve()
    capture = csv_path.parent
    serve_log = capture.parent / 'serve.log'
    request = capture / 'request.json'
    config = {
        'qwen': ('furiosa-ai/Qwen2.5-0.5B-Instruct', 'RNGD-e3', '1'),
        'gpt': ('furiosa-ai/gpt-oss-120b', 'RNGD-9d-9e-e3-e4', '4'),
    }
    model, device, channels = config[model_key]
    assert serve_log.is_file() and request.is_file()
    with csv_path.open(newline='') as stream:
        raw = list(csv.DictReader(stream))
    assert len(raw) == 105 and {int(row['trial']) for row in raw} == set(range(1, 106))
    assert {row['request_sha256'] for row in raw} == {sha(request)}
    assert all(row['model'] == model and row['route'] == 'own_driver' for row in raw)
    assert all(row['deployment_scope'] == 'guest_vm' and row['http_code'] == '200' for row in raw)
    assert all(row['native_semantic_match'] == 'True' and not row['error'] for row in raw)
    assert all((int(row['trial']) <= 5) == (row['discarded_warmup'] == 'True') for row in raw)
    assert all(row['phase'] == ('warmup' if int(row['trial']) <= 5 else 'sample') for row in raw)
    assert all(int(row['completion_tokens']) == 1 for row in raw)
    assert len({row['prompt_ids_sha256'] for row in raw}) == 1
    assert len({row['generated_ids_sha256'] for row in raw}) == 1
    assert len({row['content_sha256'] for row in raw}) == 1
    source_sha = sha(csv_path)
    server_sha = sha(serve_log)
    result = []
    for row in raw:
        response = capture / row['response_path']
        assert sha(response) == row['response_sha256']
        entry = {field: '' for field in fields}
        entry.update({
            'recorded_utc': row['timestamp_utc'],
            'device': device,
            'driver': 'own_driver_0.1.0',
            'environment': f'Linux-KVM-VFIO-{args.kernel}-{args.series_id}',
            'operation': f'official-furiosa-llm-serve-{model}-HTTP-one-token',
            'channels': channels,
            'rounds': '1',
            'completed_bytes': str(response.stat().st_size),
            'seconds': f"{float(row['elapsed_ms']) / 1000:.9f}",
            'exact': '1',
            'restored': '0',
            'source_log': relative(csv_path),
            'source_sha256': source_sha,
            'model': model,
            'request_index': row['trial'],
            'prompt_tokens': row['prompt_tokens'],
            'completion_tokens': row['completion_tokens'],
            'http_code': row['http_code'],
            'first_byte_s': f"{float(row['first_byte_ms']) / 1000:.9f}",
            'response_sha256': row['response_sha256'],
            'request_sha256': row['request_sha256'],
            'module_sha256': getattr(args, f'{model_key}_module_sha256'),
            'server_log': relative(serve_log),
            'server_log_sha256': server_sha,
            'measurement_phase': f"{args.series_id}_{model_key}_{row['phase']}",
            'source_file_sha256': getattr(args, f'{model_key}_source_manifest_sha256'),
            'initramfs_sha256': getattr(args, f'{model_key}_initramfs_sha256'),
            'preflight': 'HTTP200_semantic_exact_105_trials_5_loading_warmups',
        })
        result.append(entry)
    return result, source_sha, server_sha


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--qwen-csv', type=Path, required=True)
    parser.add_argument('--gpt-csv', type=Path, required=True)
    for model_key in ('qwen', 'gpt'):
        parser.add_argument(f'--{model_key}-module-sha256', required=True)
        parser.add_argument(f'--{model_key}-module-file', type=Path, required=True)
        parser.add_argument(f'--{model_key}-source-manifest-sha256', required=True)
    parser.add_argument('--qwen-initramfs-sha256', required=True)
    parser.add_argument('--gpt-initramfs-sha256', required=True)
    parser.add_argument('--series-id', required=True)
    parser.add_argument('--kernel', default='7.0.0-30-generic')
    parser.add_argument('--audit-output', type=Path, required=True)
    parser.add_argument('--bench', type=Path, default=CRATE / 'bench.csv')
    args = parser.parse_args()
    for digest in (args.qwen_module_sha256, args.gpt_module_sha256,
                   args.qwen_source_manifest_sha256, args.gpt_source_manifest_sha256,
                   args.qwen_initramfs_sha256, args.gpt_initramfs_sha256):
        assert re.fullmatch(r'[0-9a-f]{64}', digest)
    assert re.fullmatch(r'[a-z][a-z0-9_]*', args.series_id)
    for model_key in ('qwen', 'gpt'):
        assert sha(getattr(args, f'{model_key}_module_file')) == getattr(args, f'{model_key}_module_sha256')
    bench = args.bench
    before_sha = sha(bench)
    with bench.open(newline='') as stream:
        reader = csv.DictReader(stream)
        fields = reader.fieldnames
        existing = list(reader)
    assert fields is not None and len(fields) == 29
    added = []
    input_sha = {}
    log_sha = {}
    for key, path in (('qwen', args.qwen_csv), ('gpt', args.gpt_csv)):
        rows, input_sha[key], log_sha[key] = capture_rows(path, key, fields, args)
        added.extend(rows)
    assert len(added) == 210
    assert not any(row['source_sha256'] in input_sha.values() for row in existing)
    original_bytes = bench.read_bytes()
    assert original_bytes.endswith(b'\n')
    with tempfile.NamedTemporaryFile('w', newline='', dir=bench.parent,
                                     prefix='.bench-winner-', delete=False) as stream:
        temp = Path(stream.name)
        stream.write(original_bytes.decode('utf-8'))
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator='\r\n')
        writer.writerows(added)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, bench)
    audit = {
        'recorded_utc': datetime.now(timezone.utc).isoformat(),
        'module_sha256': {'qwen': args.qwen_module_sha256, 'gpt': args.gpt_module_sha256},
        'source_manifest_sha256': {'qwen': args.qwen_source_manifest_sha256,
                                   'gpt': args.gpt_source_manifest_sha256},
        'series_id': args.series_id,
        'bench_before_sha256': before_sha,
        'bench_after_sha256': sha(bench),
        'rows_before': len(existing),
        'rows_added': len(added),
        'rows_after': len(existing) + len(added),
        'qwen_csv_sha256': input_sha['qwen'],
        'gpt_csv_sha256': input_sha['gpt'],
        'qwen_server_log_sha256': log_sha['qwen'],
        'gpt_server_log_sha256': log_sha['gpt'],
        'warmups_per_model': 5,
        'measured_per_model': 100,
    }
    output = args.audit_output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(audit, indent=2) + '\n')
    print(json.dumps(audit, indent=2))


if __name__ == '__main__':
    main()
