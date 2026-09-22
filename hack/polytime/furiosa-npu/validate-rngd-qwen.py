#!/usr/bin/env python3
"""Independent CPU reference and full-logit comparison for rngd-qwen.

Requires torch, transformers and numpy only for the reference checker.
The native executable does not import or invoke any of these packages.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--native-prefix', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--checkpoint-manifest', type=Path, help='Pinned model ID, revision and SHA-256 for every checkpoint/config/tokenizer file')
    args = parser.parse_args()
    synthetic = False
    if args.checkpoint_manifest:
        checkpoint = json.loads(args.checkpoint_manifest.read_text())
        synthetic = checkpoint.get('synthetic') is True
        model_id = checkpoint['model']
        revision = checkpoint['revision']
        expected_hashes = checkpoint['files']
        if not isinstance(expected_hashes, dict) or not expected_hashes:
            raise ValueError('checkpoint manifest has no file hashes')
        if not model_id or not revision:
            raise ValueError('checkpoint model and revision must be pinned')
        for name, expected in expected_hashes.items():
            if Path(name).name != name or name in ('.', '..'):
                raise ValueError('checkpoint manifest filename must be local')
            if not isinstance(expected, str) or len(expected) != 64:
                raise ValueError('invalid checkpoint SHA-256')
        required = {'config.json', 'tokenizer.json', 'tokenizer_config.json'}
        index_path = args.model / 'model.safetensors.index.json'
        if index_path.exists():
            index = json.loads(index_path.read_text())
            required.add(index_path.name)
            required.update(index['weight_map'].values())
        else:
            required.add('model.safetensors')
        if not required.issubset(expected_hashes):
            raise ValueError('manifest does not pin every checkpoint shard and model metadata file')
        model_hashes = {name: digest(args.model / name) for name in expected_hashes}
        if model_hashes != expected_hashes:
            raise ValueError('checkpoint files differ from pinned manifest')
    else:
        model_id = 'Qwen/Qwen3-0.6B'
        revision = 'c1899de289a04d12100db370d81485cdf75e47ca'
        model_hashes = {name: digest(args.model / name) for name in
                        ['config.json', 'tokenizer.json', 'tokenizer_config.json', 'model.safetensors']}
        if model_hashes['model.safetensors'] != 'f47f71177f32bcd101b7573ec9171e6a57f4f4d31148d38e382306f42996874b':
            raise ValueError('model weights differ from the pinned Qwen3 revision')
    os.environ['TORCH_DEVICE_BACKEND_AUTOLOAD'] = '0'
    import numpy as np
    import torch
    import transformers
    from transformers import AutoModelForCausalLM, AutoTokenizer, PreTrainedTokenizerFast
    torch.set_num_threads(4)
    torch.manual_seed(0)
    native = json.loads(Path(str(args.native_prefix) + '.json').read_text())
    tokens = native['tokens']
    prompt_length = native.get('prompt_tokens', 1)
    if not isinstance(prompt_length, int) or not 1 <= prompt_length < len(tokens):
        raise ValueError('invalid native prompt length')
    if len(tokens) < 2:
        raise ValueError('native manifest contains no generated token')
    model = AutoModelForCausalLM.from_pretrained(
        args.model, dtype=torch.bfloat16,
        attn_implementation='eager', local_files_only=True,
        trust_remote_code=False).to('cpu').eval()
    tokenizer_class = PreTrainedTokenizerFast if synthetic else AutoTokenizer
    tokenizer = tokenizer_class.from_pretrained(
        args.model, local_files_only=True, trust_remote_code=False)
    results = []
    # Evaluate each exact native prefix, including when earlier selections differ.
    with torch.inference_mode():
        for position in range(len(tokens) - prompt_length):
            prefix_length = prompt_length + position
            ref = model(torch.tensor([tokens[:prefix_length]]), use_cache=False)
            r = ref.logits[0, -1].float().numpy().astype(np.float64)
            path = Path(f'{args.native_prefix}-{position}.f32')
            n = np.fromfile(path, dtype='<f4').astype(np.float64)
            if n.shape != r.shape or not np.isfinite(n).all():
                raise ValueError('native logit shape or finite check failed')
            cosine = float(n @ r / (np.linalg.norm(n) * np.linalg.norm(r)))
            rms = float(np.sqrt(np.mean((n - r) ** 2)))
            maximum = float(abs(n - r).max())
            reference_ties = np.flatnonzero(r == r.max()).tolist()
            selected = tokens[prefix_length]
            selected_is_native_max = bool(n[selected] == n.max())
            passed = (cosine >= .999 and rms <= .1 and maximum <= .5
                      and selected in reference_ties and selected_is_native_max)
            results.append(dict(position=position, prefix=tokens[:prefix_length],
                                count=len(n), cosine=cosine, rms=rms,
                                max_abs=maximum, token=selected,
                                reference_maximum_tokens=reference_ties,
                                native_sha256=digest(path), passed=passed))
    report = dict(model=model_id,
                  revision=revision,
                  model_sha256=model_hashes,
                  reference=dict(torch=torch.__version__,
                                 transformers=transformers.__version__,
                                 dtype='BF16', attention='eager', device='CPU'),
                  acceptance=dict(cosine_min=.999, rms_max=.1, max_abs_max=.5,
                                  token='member of reference maximum tie set'),
                  native=native, decoded=tokenizer.decode(tokens),
                  cases=results, passed=all(r['passed'] for r in results))
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    if not report['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
