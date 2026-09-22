#!/usr/bin/env python3
"""Resolve catalog entries whose `latest` tag carries no registry manifest.

Reads the pinned manifest inventory, lists the real tags each unresolved entry
publishes, picks the smallest weight-carrying tag, and fetches that manifest and
its configuration layer. Entries published only for cloud execution record that
state, so every catalog name ends with either a manifest or a stated reason.
"""
import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
AGENT = {'User-Agent': 'Mozilla/5.0'}
REGISTRY = 'https://registry.ollama.ai/v2/library'
SIZE = re.compile(r'^(\d+(?:\.\d+)?)([bm])')


def fetch(url, headers=None):
    request = urllib.request.Request(url, headers={**AGENT, **(headers or {})})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def parameter_count(tag):
    """Sort key that prefers the smallest published weight size."""
    match = SIZE.match(tag)
    if match is None:
        return (1, 0.0, tag)
    scale = 1.0 if match.group(2) == 'b' else 0.001
    return (0, float(match.group(1)) * scale, tag)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'ollama-unmanifested.json')
    args = parser.parse_args()
    inventory = json.loads(
        (REFERENCES / 'ollama-model-manifests.json').read_text())
    pending = [entry['name'] for entry in inventory['models'] if 'error' in entry]
    rows = []
    for name in pending:
        page = fetch(f'https://ollama.com/library/{name}/tags').decode(
            'utf-8', 'replace')
        tags = sorted(set(re.findall(
            rf'/library/{re.escape(name)}:([A-Za-z0-9._-]+)', page)))
        weighted = [tag for tag in tags if 'cloud' not in tag]
        row = {'name': name, 'tags': tags, 'weight_tags': weighted,
               'cloud_only': not weighted}
        if weighted:
            tag = sorted(weighted, key=parameter_count)[0]
            raw = fetch(f'{REGISTRY}/{name}/manifests/{tag}',
                        {'Accept': 'application/vnd.docker.distribution.manifest.v2+json'})
            manifest = json.loads(raw)
            row['tag'] = tag
            row['manifest_sha256'] = hashlib.sha256(raw).hexdigest()
            row['manifest'] = manifest
            config_digest = manifest['config']['digest']
            config = json.loads(fetch(f'{REGISTRY}/{name}/blobs/{config_digest}'))
            row['config'] = config
            row['model_family'] = config.get('model_family')
        else:
            row['availability'] = 'Published for cloud execution'
        rows.append(row)
    document = {
        'scope': 'Catalog entries whose latest tag carries no registry manifest',
        'entries': len(rows),
        'cloud_only': sum(row['cloud_only'] for row in rows),
        'resolved': sum(not row['cloud_only'] for row in rows),
        'models': rows,
    }
    args.output.write_text(json.dumps(document, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'entries': len(rows),
                      'resolved': document['resolved'],
                      'cloud_only': document['cloud_only']}))


if __name__ == '__main__':
    main()
