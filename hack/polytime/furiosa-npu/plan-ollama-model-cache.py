#!/usr/bin/env python3
"""Measure the pinned Ollama catalog's minimum unique blob storage.

Only published manifest sizes enter the sum. Missing registry manifests and
BF16 Hugging Face checkpoints add requirements beyond this lower bound.
"""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REF = REPO / 'contrib/polytime-machine-npu/tests/reference'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, default=Path('/mnt/build/models'))
    parser.add_argument('--output', type=Path,
                        default=REF / 'rngd-model-cache-capacity-2026-09-24.json')
    args = parser.parse_args()
    catalog_path = REF / 'ollama-catalog.json'
    manifests_path = REF / 'ollama-model-manifests.json'
    catalog = json.loads(catalog_path.read_text())['models']
    manifests = json.loads(manifests_path.read_text())['models']
    if len(catalog) != len(set(catalog)):
        raise ValueError('catalog has duplicate model names')
    if {row['name'] for row in manifests} != set(catalog):
        raise ValueError('manifest inventory differs from catalog')
    blobs = {}
    unresolved = []
    for row in manifests:
        manifest = row.get('manifest')
        if manifest is None:
            unresolved.append(row['name'])
            continue
        for layer in manifest['layers']:
            key = layer['digest']
            size = int(layer['size'])
            if key in blobs:
                if blobs[key]['size'] != size:
                    raise ValueError(f'conflicting digest size: {key}')
                blobs[key]['media_types'].add(layer['mediaType'])
            else:
                blobs[key] = {'size': size,
                              'media_types': {layer['mediaType']}}
    available = os.statvfs(args.cache)
    free_bytes = available.f_bavail * available.f_frsize
    known_bytes = sum(item['size'] for item in blobs.values())
    model_bytes = sum(item['size'] for item in blobs.values()
                      if 'application/vnd.ollama.image.model' in item['media_types'])
    largest_digest, largest = max(blobs.items(), key=lambda row: row[1]['size'])
    result = {
        'schema': 'polytime.furiosa.rngd.model-cache-capacity/1',
        'measured_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'cache': str(args.cache),
        'catalog_sha256': digest(catalog_path),
        'manifests_sha256': digest(manifests_path),
        'catalog_models': len(catalog),
        'resolved_manifests': len(catalog) - len(unresolved),
        'unresolved_manifests': sorted(unresolved),
        'unique_known_blobs': len(blobs),
        'known_unique_blob_bytes_lower_bound': known_bytes,
        'known_model_weight_bytes_lower_bound': model_bytes,
        'largest_blob': {'digest': largest_digest, 'size': largest['size'],
                         'media_types': sorted(largest['media_types'])},
        'available_bytes_at_cache': free_bytes,
        'additional_bytes_for_known_blobs': max(0, known_bytes - free_bytes),
        'all_at_once_fits_current_free_space': known_bytes <= free_bytes,
        'scope': 'Ollama published layer sizes only; excludes missing manifests and BF16 checkpoints',
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'output': str(args.output),
                      'known_unique_blob_bytes_lower_bound': known_bytes,
                      'available_bytes_at_cache': free_bytes,
                      'all_at_once_fits_current_free_space':
                      result['all_at_once_fits_current_free_space']}))


if __name__ == '__main__':
    main()
