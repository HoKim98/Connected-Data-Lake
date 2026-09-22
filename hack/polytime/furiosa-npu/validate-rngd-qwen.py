#!/usr/bin/env python3
"""Independent CPU reference and full-logit comparison for every RNGD model.

Requires torch, transformers and numpy only for the reference checker.
The native executable does not import or invoke any of these packages.

The checker resolves whatever configuration class the checkpoint declares
through `AutoConfig`, and the checkpoint's own declared architecture then
selects the head. A name ending in `ForMaskedLM` that `transformers` maps
through `MODEL_FOR_MASKED_LM_MAPPING` takes a masked language modeling head
under a bidirectional mask. A class `MODEL_FOR_CAUSAL_LM_MAPPING` carries
takes a causal language modeling head under a causal mask, and a class
`MODEL_FOR_IMAGE_TEXT_TO_TEXT_MAPPING` carries takes the same causal head
from the text-vocabulary logits its class answers from input identifiers
alone. A bidirectional checkpoint reads the whole prefix at every position,
with an all-ones attention mask and an all-zero segment vector pinned on the
reference side.

Both heads share one tolerance discipline, and every receipt names the head,
the mask and the auto mapping its numbers come from. The reference builds on
CPU in binary32, which holds every stored brain float exactly and resolves
the ordering of the top two logits far below the finest separation the
catalog reaches, and the receipt keeps the storage dtype the checkpoint
declares. Full CPU logits then meet the native `.f32` logit dumps under that
one discipline. Dense, sparse-mixture, hybrid, encoder, image-text-to-text
and text-decoder checkpoints share that single path. A configuration class
transformers maps no head onto, and a reference forward that class rejects,
both answer as a refusal record inside the comparison JSON that names the
class.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

# Report names for the dtypes a checkpoint declares for its stored weights.
DTYPE_NAMES = {'bfloat16': 'BF16', 'float16': 'F16', 'float32': 'F32',
               'float64': 'F64', 'float8_e4m3fn': 'F8E4M3',
               'float8_e5m2': 'F8E5M2'}

ACCEPTANCE = dict(cosine_min=.999, rms_max=.1, max_abs_max=.5,
                  token='member of reference maximum tie set')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def declared_class(model_dir):
    """Name the configuration class the checkpoint declares for itself."""
    try:
        raw = json.loads((model_dir / 'config.json').read_text())
    except (OSError, ValueError):
        return 'unreadable config.json'
    architectures = raw.get('architectures')
    name = architectures[0] if isinstance(architectures, list) and architectures else None
    kind = raw.get('model_type')
    if name and kind:
        return f'{name} (model_type {kind})'
    if name:
        return name
    return f'model_type {kind}' if kind else 'unnamed configuration'


def publish(output, report):
    output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


def refuse(output, identity, config_class, reason, reference=None):
    """Answer a checkpoint the reference cannot evaluate as a value and stop."""
    report = dict(identity,
                  reference=reference or dict(device='CPU'),
                  acceptance=ACCEPTANCE,
                  refused=dict(config_class=config_class, reason=reason),
                  cases=[], passed=False)
    publish(output, report)
    raise SystemExit(1)


def checkpoint_dtype(torch, config):
    """The dtype the reference builds in, beside the name the checkpoint
    declares for its own stored weights.

    Stored brain floats upcast to binary32 exactly, so the reference holds
    every stored value and resolves the top two logits to a few parts in ten
    million. A brain float lattice near one quarter steps by 9.765625e-04,
    which stands above the finest separation the catalog reaches, so the
    binary32 reference makes the token rule determinate and tightens every
    threshold.
    """
    declared = getattr(config, 'dtype', None)
    if declared is None:
        declared = getattr(config, 'torch_dtype', None)
    text = getattr(config, 'text_config', None)
    if declared is None and text is not None:
        declared = getattr(text, 'dtype', None) or getattr(text, 'torch_dtype', None)
    if isinstance(declared, str):
        declared = getattr(torch, declared, None)
    if not isinstance(declared, torch.dtype):
        return torch.float32, DTYPE_NAMES['float32']
    name = str(declared).removeprefix('torch.')
    return torch.float32, DTYPE_NAMES.get(name, name.upper())


def build_model(model_class, model_dir, dtype):
    """Build the checkpoint's own model class, preferring eager attention."""
    attempts = []
    for attention in ('eager', None):
        options = dict(dtype=dtype, local_files_only=True, trust_remote_code=False)
        if attention is not None:
            options['attn_implementation'] = attention
        choice = attention or 'configuration default'
        try:
            return model_class.from_pretrained(model_dir, **options), choice, attempts
        except Exception as error:
            report = str(error)
            attempts.append(f'{choice}: {report}')
            # Retry once when the class declines eager attention; any other
            # failure belongs to the checkpoint and is answered as a value.
            if attention is None or not ('attn_implementation' in report
                                         or 'eager' in report.lower()):
                break
    return None, None, attempts


def reference_head(transformers, config, architectures):
    """The reference class, head name, mask and auto mapping the checkpoint
    declares.

    The checkpoint's own declared architecture answers first and the auto
    mappings answer second, so a masked encoder reaches a masked language
    modeling head, a decoder reaches a causal one, and an image-text-to-text
    class reaches the text-vocabulary logits it answers from input
    identifiers alone.
    """
    from transformers import (AutoModelForCausalLM,
                              AutoModelForImageTextToText,
                              AutoModelForMaskedLM)
    declared = architectures[0] if architectures else ''
    if (declared.endswith('ForMaskedLM')
            and type(config) in transformers.MODEL_FOR_MASKED_LM_MAPPING):
        return (AutoModelForMaskedLM, 'masked language modeling',
                'bidirectional', 'MODEL_FOR_MASKED_LM_MAPPING')
    if type(config) in transformers.MODEL_FOR_CAUSAL_LM_MAPPING:
        return (AutoModelForCausalLM, 'causal language modeling', 'causal',
                'MODEL_FOR_CAUSAL_LM_MAPPING')
    vision = getattr(transformers, 'MODEL_FOR_IMAGE_TEXT_TO_TEXT_MAPPING',
                     None)
    if vision is not None and type(config) in vision:
        return (AutoModelForImageTextToText, 'causal language modeling',
                'causal', 'MODEL_FOR_IMAGE_TEXT_TO_TEXT_MAPPING')
    return (None, None, None, None)


def load_tokenizer(classes, model_dir):
    """Load the first tokenizer class the checkpoint's own files support."""
    errors = []
    for tokenizer_class in classes:
        try:
            return tokenizer_class.from_pretrained(
                model_dir, local_files_only=True, trust_remote_code=False), errors
        except Exception as error:
            errors.append(f'{tokenizer_class.__name__}: {error}')
    return None, errors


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
    from transformers import (AutoConfig, AutoModelForCausalLM,
                              AutoModelForMaskedLM, AutoTokenizer,
                              PreTrainedTokenizerFast)
    torch.set_num_threads(4)
    torch.manual_seed(0)
    identity = dict(model=model_id, revision=revision, model_sha256=model_hashes)
    native = json.loads(Path(str(args.native_prefix) + '.json').read_text())
    tokens = native['tokens']
    prompt_length = native.get('prompt_tokens', 1)
    if not isinstance(prompt_length, int) or not 1 <= prompt_length < len(tokens):
        raise ValueError('invalid native prompt length')
    if len(tokens) < 2:
        raise ValueError('native manifest contains no generated token')
    # The checkpoint's own configuration class selects the reference model.
    try:
        config = AutoConfig.from_pretrained(
            args.model, local_files_only=True, trust_remote_code=False)
    except Exception as error:
        refuse(args.output, identity, declared_class(args.model),
               f'AutoConfig builds no configuration for this checkpoint: {error}')
    config_class = type(config).__name__
    architectures = list(getattr(config, 'architectures', None) or [])
    model_class, head, mask, mapping = reference_head(
        transformers, config, architectures)
    if model_class is None:
        refuse(args.output, identity, config_class,
               'transformers maps no causal, masked or image-text-to-text '
               'language model onto this configuration class')
    dtype, dtype_name = checkpoint_dtype(torch, config)
    model, attention, attempts = build_model(model_class, args.model, dtype)
    if model is None:
        refuse(args.output, identity, config_class,
               f'transformers builds no {head} model from this checkpoint: '
               + '; '.join(attempts))
    model = model.to('cpu').eval()
    tokenizer_classes = [PreTrainedTokenizerFast] if synthetic else [AutoTokenizer, PreTrainedTokenizerFast]
    tokenizer, tokenizer_errors = load_tokenizer(tokenizer_classes, args.model)
    reference = dict(torch=torch.__version__,
                     transformers=transformers.__version__,
                     config_class=config_class, architectures=architectures,
                     model_class=type(model).__name__, dtype=dtype_name,
                     head=head, mask=mask, mapping=mapping,
                     attention=attention, device='CPU',
                     tokenizer=type(tokenizer).__name__ if tokenizer else None,
                     tokenizer_errors=tokenizer_errors)
    results = []
    # Evaluate each exact native prefix, including when earlier selections differ.
    with torch.inference_mode():
        for position in range(len(tokens) - prompt_length):
            prefix_length = prompt_length + position
            ids = torch.tensor([tokens[:prefix_length]])
            if mask == 'bidirectional':
                # A bidirectional head reads every input the encoder carries:
                # the whole prefix, and one segment identifier per token.
                inputs = dict(attention_mask=torch.ones_like(ids))
                if getattr(config, 'type_vocab_size', 0) > 0:
                    inputs['token_type_ids'] = torch.zeros_like(ids)
            else:
                inputs = dict(use_cache=False)
            try:
                ref = model(ids, **inputs)
            except Exception as error:
                refuse(args.output, identity, config_class,
                       f'the reference model fails on the {prefix_length}-token '
                       f'prefix: {error}', reference)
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
    report = dict(identity,
                  reference=reference,
                  acceptance=ACCEPTANCE,
                  native=native,
                  decoded=tokenizer.decode(tokens) if tokenizer else None,
                  cases=results, passed=all(r['passed'] for r in results))
    publish(args.output, report)
    if not report['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
