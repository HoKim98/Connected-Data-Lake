#!/usr/bin/env python3
"""Stage every fixture and run the one whole-task acceptance entry point.

Packs the local catalog fixtures, places them on the accelerator host, merges
the synthetic manifests into one list, and hands the complete argument set to
`validate-rngd-end-to-end.py`. One command therefore carries the whole
acceptance contract: instruction semantics, hardware functions, every catalog
model and the published-performance comparison.
"""
import argparse
import datetime
import json
import shlex
import subprocess
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'


def run(argv, **kwargs):
    return subprocess.run([str(value) for value in argv], check=True,
                          cwd=REPO, text=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True)
    parser.add_argument('--chip', type=int, default=2)
    parser.add_argument('--bootloader', default='/tmp/furiosa-opt-bootloader.signed')
    parser.add_argument('--firmware', default='/tmp/furiosa-opt-firmware.bin')
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--numerical-python', type=Path, required=True)
    parser.add_argument('--fixtures', type=Path, required=True,
                        help='Local directory holding the generated catalog fixtures')
    parser.add_argument('--remote-fixtures', default='/tmp/polytime-catalog-fixtures')
    parser.add_argument('--remote-python', default='/home/ubuntu/polytime-ref/bin/python',
                        help='Interpreter on the accelerator host that carries the CPU reference packages')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--deadline', required=True)
    parser.add_argument('--hours', type=float,
                        help='Deadline expressed as hours from now instead of an instant')
    parser.add_argument('--skip-upload', action='store_true')
    args = parser.parse_args()

    deadline = args.deadline
    if args.hours:
        deadline = (datetime.datetime.now(datetime.timezone.utc)
                    + datetime.timedelta(hours=args.hours)).isoformat()

    # One merged synthetic list: the five architecture fixtures and every
    # catalog fixture whose decoder stands.
    synthetic = json.loads(
        (REFERENCES / 'rngd-synthetic-checkpoints.json').read_text())['specs']
    catalog_fixtures = json.loads(
        (REFERENCES / 'rngd-catalog-fixtures.json').read_text())
    merged = synthetic + catalog_fixtures
    names = [entry['name'] for entry in merged]
    if len(names) != len(set(names)):
        raise ValueError('Merged synthetic manifest repeats a model name')

    args.output.mkdir(parents=True, exist_ok=True)
    merged_path = args.output / 'synthetic-models.json'
    merged_path.write_text(json.dumps(merged, indent=1) + '\n')

    run(['cargo', 'build', '--offline', '-p', 'polytime-machine-npu',
         '--all-features', '--example', 'rngd-qwen',
         '--example', 'rngd-virtual-model'])

    if not args.skip_upload:
        with tempfile.TemporaryDirectory(prefix='polytime-fixtures-') as work:
            bundle = Path(work) / 'catalog-fixtures.tar.gz'
            with tarfile.open(bundle, 'w:gz') as archive:
                for path in sorted(args.fixtures.iterdir()):
                    archive.add(path, arcname=path.name)
            run(['ssh', '-o', 'BatchMode=yes', args.host,
                 shlex.join(['mkdir', '-p', args.remote_fixtures])])
            run(['scp', bundle, f'{args.host}:{args.remote_fixtures}/bundle.tar.gz'])
            run(['ssh', '-o', 'BatchMode=yes', args.host,
                 shlex.join(['tar', '-xzf', f'{args.remote_fixtures}/bundle.tar.gz',
                             '-C', args.remote_fixtures])])

    argv = ['python3',
            HERE / 'validate-rngd-end-to-end.py',
            '--host', args.host,
            '--chip', args.chip,
            '--bootloader', args.bootloader,
            '--firmware', args.firmware,
            '--driver', args.driver,
            '--kernel', args.kernel,
            '--numerical-python', args.numerical_python,
            '--remote-python', args.remote_python,
            '--catalog', REFERENCES / 'ollama-catalog.json',
            '--models', REFERENCES / 'rngd-model-fixtures.json',
            '--synthetic-models', merged_path,
            '--coverage', REFERENCES / 'rngd-acceptance-requirements.json',
            '--instruction-contract', REFERENCES / 'rngd-instruction-semantics.json',
            '--performance', REFERENCES / 'rngd-published-performance.json',
            '--output', args.output,
            '--deadline', deadline]
    print(json.dumps({'models_in_manifest': len(merged),
                      'command': ' '.join(str(value) for value in argv)}))
    subprocess.run([str(value) for value in argv], cwd=REPO, check=False)


if __name__ == '__main__':
    main()
