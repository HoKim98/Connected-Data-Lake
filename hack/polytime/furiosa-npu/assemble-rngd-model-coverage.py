#!/usr/bin/env python3
"""Map every catalog model onto the native decoder architecture it needs.

Reads the pinned Ollama catalog and its registry manifests, groups the 240
required models by the architecture family each manifest declares, and names
the transformers configuration class and the native decoder that executes it.
The result drives both the synthetic fixture generator and the decoder work,
so the model universe and the architecture universe stay one list.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

# Architectures the native dense decoder executes end to end.
NATIVE = ('qwen3', 'qwen2', 'llama', 'mistral', 'granite')

# Ollama family label -> (native architecture, transformers config class,
# transformers model_type, structural notes the fixture must preserve).
FAMILIES = {
    'llama': ('llama', 'LlamaConfig', 'llama',
              'RMSNorm, rotary embeddings, SwiGLU MLP, grouped-query attention'),
    'qwen2': ('qwen2', 'Qwen2Config', 'qwen2',
              'RMSNorm, rotary embeddings, SwiGLU MLP, attention QKV bias'),
    'qwen3': ('qwen3', 'Qwen3Config', 'qwen3',
              'RMSNorm, rotary embeddings, SwiGLU MLP, per-head query and key norm'),
    'granite': ('granite', 'GraniteConfig', 'granite',
                'RMSNorm, rotary embeddings, SwiGLU MLP, embedding/residual/attention multipliers'),
    'mistral3': ('mistral', 'MistralConfig', 'mistral',
                 'RMSNorm, rotary embeddings, SwiGLU MLP, sliding-window attention'),
    'qwen35': ('qwen3', 'Qwen3Config', 'qwen3',
               'Qwen3 successor: RMSNorm, rotary embeddings, SwiGLU MLP, query and key norm'),
    'qwen3moe': (None, 'Qwen3MoeConfig', 'qwen3_moe',
                 'Qwen3 with sparse expert routing and a shared expert path'),
    'qwen35moe': (None, 'Qwen3MoeConfig', 'qwen3_moe',
                  'Qwen3 successor with sparse expert routing'),
    'qwen3next': (None, 'Qwen3NextConfig', 'qwen3_next',
                  'Qwen3 successor with gated delta linear attention layers'),
    'qwen3vl': (None, 'Qwen3VLConfig', 'qwen3_vl',
                'Qwen3 decoder with a vision tower and multimodal rotary embeddings'),
    'qwen25vl': (None, 'Qwen2_5_VLConfig', 'qwen2_5_vl',
                 'Qwen2.5 decoder with a vision tower and windowed visual attention'),
    'gemma': (None, 'GemmaConfig', 'gemma',
              'GeGLU MLP, normalized embeddings, RMSNorm with a unit offset'),
    'gemma2': (None, 'Gemma2Config', 'gemma2',
               'Gemma with alternating sliding-window attention and logit softcapping'),
    'gemma3': (None, 'Gemma3TextConfig', 'gemma3_text',
               'Gemma with query/key norm, alternating local and global rotary bases'),
    'gemma3n': (None, 'Gemma3nTextConfig', 'gemma3n_text',
                'Gemma 3n with per-layer embeddings and alternating attention'),
    'gemma4': (None, 'Gemma3TextConfig', 'gemma3_text',
               'Gemma successor: query/key norm with alternating rotary bases'),
    'phi2': (None, 'PhiConfig', 'phi',
             'LayerNorm, partial rotary embeddings, parallel attention and MLP'),
    'phi3': (None, 'Phi3Config', 'phi3',
             'RMSNorm, fused QKV and gate/up projections, long-rope scaling'),
    'deepseek2': (None, 'DeepseekV3Config', 'deepseek_v3',
                  'Multi-head latent attention with compressed KV and MoE routing'),
    'deepseekocr': (None, 'DeepseekV3Config', 'deepseek_v3',
                    'DeepSeek decoder with an optical encoder front end'),
    'command-r': (None, 'CohereConfig', 'cohere',
                  'LayerNorm without bias, tied embeddings, logit scaling'),
    'cohere2': (None, 'Cohere2Config', 'cohere2',
                'Cohere with alternating sliding-window and full attention'),
    'cohere2moe': (None, 'Cohere2Config', 'cohere2',
                   'Cohere 2 with sparse expert routing'),
    'stablelm': (None, 'StableLmConfig', 'stablelm',
                 'LayerNorm, partial rotary embeddings, optional QK layernorm'),
    'falcon': (None, 'FalconConfig', 'falcon',
               'Parallel attention and MLP with multi-query attention'),
    'starcoder': (None, 'GPTBigCodeConfig', 'gpt_bigcode',
                  'Learned position embeddings with multi-query attention'),
    'starcoder2': (None, 'Starcoder2Config', 'starcoder2',
                   'LayerNorm, rotary embeddings, GELU MLP with biases'),
    'internlm2': ('llama', 'LlamaConfig', 'llama',
                  'Llama-shaped decoder with interleaved QKV packing'),
    'chatglm': (None, 'GlmConfig', 'glm',
                'GLM decoder with partial rotary embeddings and merged QKV'),
    'glm4moelite': (None, 'Glm4MoeConfig', 'glm4_moe',
                    'GLM-4 decoder with sparse expert routing'),
    'glmocr': (None, 'Glm4vConfig', 'glm4v',
               'GLM-4 decoder with a vision encoder'),
    'exaone': (None, 'Exaone4Config', 'exaone4',
               'RMSNorm with post-attention normalization and hybrid attention'),
    'olmo2': (None, 'Olmo2Config', 'olmo2',
              'RMSNorm applied after attention and MLP, QK normalization'),
    'olmo3': (None, 'Olmo3Config', 'olmo3',
              'OLMo 2 with sliding-window attention layers'),
    'granitemoe': (None, 'GraniteMoeConfig', 'granitemoe',
                   'Granite with sparse expert routing'),
    'nemotron': (None, 'NemotronConfig', 'nemotron',
                 'LayerNorm with squared-ReLU MLP and partial rotary embeddings'),
    'nemotron_h_moe': (None, 'NemotronHConfig', 'nemotron_h',
                       'Hybrid Mamba, attention and MoE layer stack'),
    'gptoss': (None, 'GptOssConfig', 'gpt_oss',
               'Sparse expert routing with attention sinks and sliding windows'),
    'dbrx': (None, 'DbrxConfig', 'dbrx',
             'Fine-grained expert routing with clipped QKV'),
    'solar': ('llama', 'LlamaConfig', 'llama',
              'Depth-upscaled Llama stack'),
    'mllama': (None, 'MllamaConfig', 'mllama',
               'Llama decoder with cross-attention layers over a vision tower'),
    'llama4': (None, 'Llama4Config', 'llama4',
               'Llama with interleaved MoE layers and chunked attention'),
    'lfm2': (None, 'Lfm2Config', 'lfm2',
             'Short convolution layers interleaved with grouped-query attention'),
    'lfm2moe': (None, 'Lfm2MoeConfig', 'lfm2_moe',
                'LFM2 with sparse expert routing'),
    'bert': (None, 'BertConfig', 'bert',
             'Bidirectional encoder producing pooled embeddings'),
    'nomic-bert': (None, 'BertConfig', 'bert',
                   'Bidirectional encoder with rotary embeddings'),
    'nomic-bert-moe': (None, 'BertConfig', 'bert',
                       'Bidirectional encoder with sparse expert routing'),
    'laguna': ('llama', 'LlamaConfig', 'llama',
               'Llama-shaped decoder published under a new family label'),
    'muse-glimmer': ('llama', 'LlamaConfig', 'llama',
                     'Llama-shaped decoder published under a new family label'),
    'qwen4exp': (None, 'Qwen3MoeConfig', 'qwen3_moe',
                 'Qwen successor with sparse expert routing at a 125B total and 6B active size'),
    'nemotron_h_omni': (None, 'NemotronHConfig', 'nemotron_h',
                        'Hybrid Mamba and attention stack with multimodal inputs'),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-model-coverage.json')
    args = parser.parse_args()
    catalog = json.loads((REFERENCES / 'ollama-catalog.json').read_text())
    manifests = json.loads((REFERENCES / 'ollama-model-manifests.json').read_text())
    declared = {}
    for entry in manifests['models']:
        config = entry.get('config') or {}
        declared[entry['name']] = config.get('model_family')
    # Entries whose latest tag carries no manifest resolve through their real
    # weight tags; cloud-only entries record that availability instead.
    unmanifested_path = REFERENCES / 'ollama-unmanifested.json'
    cloud_only = set()
    tags = {}
    if unmanifested_path.exists():
        unmanifested = json.loads(unmanifested_path.read_text())
        for entry in unmanifested['models']:
            if entry['cloud_only']:
                cloud_only.add(entry['name'])
                continue
            declared[entry['name']] = entry.get('model_family')
            tags[entry['name']] = entry['tag']
    rows = []
    for name in dict.fromkeys(catalog['models']):
        family = declared.get(name)
        if family is None:
            availability = ('Published for cloud execution' if name in cloud_only
                            else 'Registry manifest absent under every tag')
            rows.append({'name': name, 'family': None,
                         'registry_manifest': False,
                         'cloud_only': name in cloud_only,
                         'native_architecture': None,
                         'config_class': None,
                         'transformers_model_type': None,
                         'structure': availability,
                         'native_decoder_ready': False})
            continue
        native, config_class, model_type, structure = FAMILIES.get(
            family, (None, None, None, 'Family label outside the pinned table'))
        rows.append({'name': name, 'family': family,
                     'registry_manifest': True,
                     'cloud_only': False,
                     'resolved_tag': tags.get(name, 'latest'),
                     'native_architecture': native,
                     'config_class': config_class,
                     'transformers_model_type': model_type,
                     'structure': structure,
                     'native_decoder_ready': native in NATIVE})
    ready = [row['name'] for row in rows if row['native_decoder_ready']]
    families = collections.Counter(
        row['family'] for row in rows if row['family'])
    pending = sorted({row['family'] for row in rows
                      if row['family'] and not row['native_decoder_ready']})
    document = {
        'scope': 'Every model the pinned catalog requires, mapped onto the '
                 'native decoder architecture that executes it',
        'catalog_sha256': sha(REFERENCES / 'ollama-catalog.json'),
        'manifests_sha256': sha(REFERENCES / 'ollama-model-manifests.json'),
        'unmanifested_sha256': (sha(unmanifested_path)
                                if unmanifested_path.exists() else None),
        'cloud_only_models': sorted(cloud_only),
        'required_models': len(rows),
        'native_architectures': list(NATIVE),
        'models_with_a_ready_decoder': len(ready),
        'models_awaiting_a_decoder': len(rows) - len(ready),
        'ready_fraction': round(len(ready) / len(rows), 4),
        'family_counts': dict(families.most_common()),
        'families_awaiting_a_decoder': pending,
        'models': rows,
    }
    args.output.write_text(json.dumps(document, indent=1) + '\n')
    print(json.dumps({'output': str(args.output),
                      'required_models': len(rows),
                      'models_with_a_ready_decoder': len(ready),
                      'families_awaiting_a_decoder': len(pending)}))


if __name__ == '__main__':
    main()
