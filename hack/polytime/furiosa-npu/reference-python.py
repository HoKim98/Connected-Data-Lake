#!/usr/bin/env python3
"""Run the independent CPU model reference from the sandbox's cached wheels.

Usage: python3 reference-python.py UV_ARCHIVE_DIRECTORY SCRIPT [ARG ...]
The hardware driver remains the direct Rust implementation. This launcher
only supplies Python dependencies for the separate numerical reference.
"""
import os
from pathlib import Path
import runpy
import sys


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    cache = Path(sys.argv[1])
    script = sys.argv[2]
    excluded = ('furiosa', 'torchvision', 'torchaudio', 'accelerate',
                'librosa', 'sklearn', 'scikit_learn', 'vllm')
    paths = [path for path in sorted(cache.iterdir()) if path.is_dir()
             and not any(any(path.glob(name + '*.dist-info')) for name in excluded)]
    pinned_torch = 'torch-2.13.0+cu132.dist-info'
    pinned_transformers = 'transformers-5.17.0.dist-info'
    paths = [path for path in paths
             if not (any(path.glob('torch-*.dist-info')) and not (path / pinned_torch).exists())
             and not (any(path.glob('transformers-*.dist-info')) and not (path / pinned_transformers).exists())]
    paths.sort(key=lambda path: not (path / pinned_torch).exists())
    if not any((path / pinned_torch).exists() for path in paths):
        raise SystemExit('Pinned CPU-reference torch wheel is missing from cache')
    if not any((path / pinned_transformers).exists() for path in paths):
        raise SystemExit('Pinned CPU-reference transformers wheel is missing from cache')
    os.environ['TORCH_DEVICE_BACKEND_AUTOLOAD'] = '0'
    os.environ['CUDA_VISIBLE_DEVICES'] = ''
    sys.path[:0] = [str(path) for path in paths]
    sys.argv = [script, *sys.argv[3:]]
    runpy.run_path(script, run_name='__main__')


if __name__ == '__main__':
    main()
