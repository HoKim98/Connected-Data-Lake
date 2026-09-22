#!/usr/bin/env python3
"""Create deterministic dense-decoder checkpoints for whole-model acceptance.

This prepares inputs only. It performs no inference or component testing.
Each fixture preserves its architecture's attention, normalization, rotary and
MLP paths while reducing dimensions. It represents that architecture and size,
not every checkpoint distributed under the same family name.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--remote-root', required=True)
    args = parser.parse_args()
    os.environ['TORCH_DEVICE_BACKEND_AUTOLOAD'] = '0'
    import torch
    import transformers
    from tokenizers import Tokenizer
    from tokenizers.models import WordLevel
    from tokenizers.pre_tokenizers import Whitespace
    from transformers import AutoModelForCausalLM, PreTrainedTokenizerFast

    configurations = [
        ('qwen3', transformers.Qwen3Config, dict(head_dim=16)),
        ('qwen2', transformers.Qwen2Config, dict(use_sliding_window=False)),
        ('llama', transformers.LlamaConfig, dict(rope_scaling={
            'rope_type': 'llama3', 'factor': 8.0,
            'low_freq_factor': 1.0, 'high_freq_factor': 4.0,
            'original_max_position_embeddings': 32})),
        ('mistral', transformers.MistralConfig, dict(sliding_window=4)),
        ('granite', transformers.GraniteConfig, dict(embedding_multiplier=1.5,
            residual_multiplier=0.75, attention_multiplier=0.2, logits_scaling=1.25)),
    ]
    args.output.mkdir(parents=True, exist_ok=True)
    specs = []
    for index, (family, config_type, extra) in enumerate(configurations):
        seed = 20260922 + index
        torch.manual_seed(seed)
        config = config_type(
            vocab_size=64, hidden_size=32, intermediate_size=64,
            num_hidden_layers=2, num_attention_heads=2,
            num_key_value_heads=1, max_position_embeddings=256,
            hidden_act='silu', rms_norm_eps=1e-6, rope_theta=10000.0,
            tie_word_embeddings=(family == 'qwen3'),
            bos_token_id=1, eos_token_id=2, pad_token_id=0,
            attention_dropout=0.0, **extra)
        model = AutoModelForCausalLM.from_config(config).to(torch.bfloat16).eval()
        directory = args.output / family
        if directory.exists():
            raise ValueError(f'Fixture directory already exists: {directory}')
        # Exercise the indexed loader with several small safetensors shards.
        model.save_pretrained(directory, safe_serialization=True,
                              max_shard_size='10KB')
        vocab = {'[PAD]': 0, '[BOS]': 1, '[EOS]': 2, '[UNK]': 3}
        vocab.update({f'token_{i}': i for i in range(4, 64)})
        tokenizer = Tokenizer(WordLevel(vocab=vocab, unk_token='[UNK]'))
        tokenizer.pre_tokenizer = Whitespace()
        PreTrainedTokenizerFast(
            tokenizer_object=tokenizer, unk_token='[UNK]', pad_token='[PAD]',
            bos_token='[BOS]', eos_token='[EOS]').save_pretrained(directory)
        hashes = {}
        for path in sorted(directory.iterdir()):
            if path.is_file():
                with path.open('rb') as stream:
                    hashes[path.name] = hashlib.file_digest(stream, 'sha256').hexdigest()
        identity = f'polytime-synthetic/{family}-h32-l2'
        manifest = dict(model=identity, revision=f'seed-{seed}', files=hashes,
                        synthetic=True, architecture=family,
                        generator=dict(torch=torch.__version__,
                                       transformers=transformers.__version__, seed=seed))
        (directory / 'checkpoint-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        remote = args.remote_root.rstrip('/') + '/' + family
        specs.append(dict(name=identity, architecture=family, synthetic=True,
                          checkpoint_format='BF16 safetensors',
                          remote_directory=remote,
                          remote_checkpoint_manifest=remote + '/checkpoint-manifest.json',
                          input_token='1,4,5,6,7', generated_tokens=3,
                          reference='pinned-synthetic-checkpoint'))
    (args.output / 'models.json').write_text(json.dumps(specs, indent=2) + '\n')


if __name__ == '__main__':
    main()
