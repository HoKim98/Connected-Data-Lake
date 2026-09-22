#!/usr/bin/env python3
"""Create one deterministic checkpoint fixture per catalog model.

Reads `rngd-model-coverage.json` and builds a reduced BF16 safetensors
checkpoint for every model whose architecture the native decoder executes.
Each fixture keeps its architecture's attention, normalization, rotary and MLP
paths and reduces hidden size, layer count and vocabulary, so the whole-task
acceptance run exercises the same decoder path the full checkpoint uses. Each
fixture represents its architecture and its catalog entry, and the manifest
marks it synthetic so the published-performance gate excludes it.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

# Family-specific keywords that keep each architecture's own paths alive at the
# reduced size. Keys are the Ollama family labels the coverage map records.
FAMILY_EXTRA = {
    'llama': dict(rope_scaling={'rope_type': 'llama3', 'factor': 8.0,
                                'low_freq_factor': 1.0, 'high_freq_factor': 4.0,
                                'original_max_position_embeddings': 32}),
    'qwen2': dict(use_sliding_window=False),
    'qwen3': dict(head_dim=16),
    'mistral3': dict(sliding_window=4),
    'granite': dict(embedding_multiplier=1.5, residual_multiplier=0.75,
                    attention_multiplier=0.2, logits_scaling=1.25),
    # Sparse families keep their routing path and a small expert count, so a
    # fixture stays a few hundred kilobytes while every expert matrix exists.
    'qwen3moe': dict(num_experts=4, num_experts_per_tok=2,
                     moe_intermediate_size=32, decoder_sparse_step=1),
    'qwen35moe': dict(num_experts=4, num_experts_per_tok=2,
                      moe_intermediate_size=32, decoder_sparse_step=1),
    'qwen4exp': dict(num_experts=4, num_experts_per_tok=2,
                     moe_intermediate_size=32, decoder_sparse_step=1),
    'granitemoe': dict(num_local_experts=4, num_experts_per_tok=2),
    'glm4moelite': dict(n_routed_experts=4, num_experts_per_tok=2,
                        n_shared_experts=1, moe_intermediate_size=32,
                        first_k_dense_replace=1),
    'deepseek2': dict(n_routed_experts=4, num_experts_per_tok=2,
                      n_shared_experts=1, moe_intermediate_size=32,
                      first_k_dense_replace=1, kv_lora_rank=16,
                      q_lora_rank=16, qk_rope_head_dim=8, qk_nope_head_dim=8,
                      v_head_dim=16),
    'deepseekocr': dict(n_routed_experts=4, num_experts_per_tok=2,
                        n_shared_experts=1, moe_intermediate_size=32,
                        first_k_dense_replace=1, kv_lora_rank=16,
                        q_lora_rank=16, qk_rope_head_dim=8, qk_nope_head_dim=8,
                        v_head_dim=16),
    'gptoss': dict(num_local_experts=4, num_experts_per_tok=2),
    'dbrx': dict(ffn_config={'moe_num_experts': 4, 'moe_top_k': 2,
                             'ffn_hidden_size': 32}),
    'lfm2moe': dict(num_experts=4, num_experts_per_tok=2,
                    moe_intermediate_size=32),
    'llama4': dict(num_local_experts=4, num_experts_per_tok=2,
                   intermediate_size_mlp=64),
    'nemotron_h_moe': dict(n_routed_experts=4, num_experts_per_tok=2,
                           moe_intermediate_size=32),
    'nemotron_h_omni': dict(n_routed_experts=4, num_experts_per_tok=2,
                            moe_intermediate_size=32),
}

SAFE = re.compile(r'[^a-z0-9.-]+')


def slug(name):
    """A filesystem name that keeps the catalog entry readable and unique."""
    return SAFE.sub('-', name.lower()).strip('-')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True,
                        help='Local directory that receives every fixture')
    parser.add_argument('--remote-root', required=True,
                        help='Directory the accelerator host reads fixtures from')
    parser.add_argument('--manifest', type=Path,
                        default=REFERENCES / 'rngd-catalog-fixtures.json')
    parser.add_argument('--input-token', default='1,4,5,6,7',
                        help='Comma-separated prompt token identifiers')
    parser.add_argument('--generated-tokens', type=int, default=3)
    parser.add_argument('--only', nargs='+',
                        help='Restrict generation to these catalog model names')
    args = parser.parse_args()
    os.environ['TORCH_DEVICE_BACKEND_AUTOLOAD'] = '0'
    import torch
    import transformers
    from tokenizers import Tokenizer
    from tokenizers.models import WordLevel
    from tokenizers.pre_tokenizers import Whitespace
    from transformers import AutoModelForCausalLM, PreTrainedTokenizerFast

    coverage = json.loads(
        (REFERENCES / 'rngd-model-coverage.json').read_text())
    ready = [row for row in coverage['models'] if row['native_decoder_ready']]
    if args.only:
        wanted = set(args.only)
        ready = [row for row in ready if row['name'] in wanted]
        if len(ready) != len(wanted):
            missing = wanted - {row['name'] for row in ready}
            raise ValueError(f'No ready row for: {sorted(missing)}')
    args.output.mkdir(parents=True, exist_ok=True)
    specs = []
    for index, row in enumerate(ready):
        family = row['family']
        config_type = getattr(transformers, row['config_class'])
        seed = 20260922 + index
        torch.manual_seed(seed)
        config = config_type(
            vocab_size=64, hidden_size=32, intermediate_size=64,
            num_hidden_layers=2, num_attention_heads=2,
            num_key_value_heads=1, max_position_embeddings=256,
            hidden_act='silu', rms_norm_eps=1e-6, rope_theta=10000.0,
            tie_word_embeddings=(row['native_architecture'] == 'qwen3'),
            bos_token_id=1, eos_token_id=2, pad_token_id=0,
            attention_dropout=0.0, **FAMILY_EXTRA.get(family, {}))
        model = AutoModelForCausalLM.from_config(config).to(torch.bfloat16).eval()
        directory = args.output / slug(row['name'])
        if directory.exists():
            raise ValueError(f'Fixture directory already exists: {directory}')
        # Several small shards exercise the indexed safetensors loader.
        model.save_pretrained(directory, safe_serialization=True,
                              max_shard_size='10KB')
        vocab = {'[PAD]': 0, '[BOS]': 1, '[EOS]': 2, '[UNK]': 3}
        vocab.update({f't{value}': value for value in range(4, 64)})
        tokenizer = Tokenizer(WordLevel(vocab=vocab, unk_token='[UNK]'))
        tokenizer.pre_tokenizer = Whitespace()
        fast = PreTrainedTokenizerFast(
            tokenizer_object=tokenizer, bos_token='[BOS]', eos_token='[EOS]',
            pad_token='[PAD]', unk_token='[UNK]')
        fast.save_pretrained(directory)
        files = {path.name: digest(path)
                 for path in sorted(directory.iterdir()) if path.is_file()}
        manifest_path = directory / 'checkpoint-manifest.json'
        manifest = {'model': f'polytime-synthetic/{slug(row["name"])}',
                    'revision': f'seed-{seed}', 'synthetic': True,
                    'catalog_model': row['name'],
                    'family': family,
                    'architecture': row['native_architecture'],
                    'structure_preserved': row['structure'],
                    'files': files}
        manifest_path.write_text(json.dumps(manifest, indent=1) + '\n')
        remote = f'{args.remote_root.rstrip("/")}/{slug(row["name"])}'
        specs.append({'name': row['name'],
                      'architecture': row['native_architecture'],
                      'checkpoint_format': 'BF16 safetensors',
                      'remote_directory': remote,
                      'remote_checkpoint_manifest': remote + '/checkpoint-manifest.json',
                      'input_token': args.input_token,
                      'generated_tokens': args.generated_tokens,
                      'synthetic': True,
                      'reference': 'pinned-synthetic-checkpoint',
                      'family': family,
                      'seed': seed,
                      'files': files})
    args.manifest.write_text(json.dumps(specs, indent=1) + '\n')
    print(json.dumps({'manifest': str(args.manifest), 'fixtures': len(specs),
                      'output': str(args.output)}))


if __name__ == '__main__':
    main()
