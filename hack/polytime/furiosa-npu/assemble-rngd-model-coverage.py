#!/usr/bin/env python3
"""Map every catalog model onto the native decoder architecture it needs.

Reads the pinned Ollama catalog and its registry manifests, groups the 240
required models by the architecture family each manifest declares, and names
the transformers configuration class and the native decoder that executes it.

The architecture universe lives in
`contrib/polytime-machine-npu/src/arch/furiosa/rngd/model.rs`: `ARCHITECTURES`
names each decoder and lists the Ollama family labels it claims, and
`CATALOG_NAME_PREFIXES` resolves the catalog entries whose manifest fetch
returns a status page. This script parses both tables, so the Rust decoder set
and this map are one list and stay one list.
"""
import argparse
import collections
import hashlib
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
MODEL_RS = (REPO / 'contrib/polytime-machine-npu/src/arch/furiosa/rngd'
            / 'model.rs')

# Ollama family label -> (native architecture, transformers config class,
# transformers model_type, structural notes the fixture must preserve).
# The architecture column names the `ARCHITECTURES` entry in model.rs that
# claims the family; `check_families` proves the two agree on every label.
FAMILIES = {
    'llama': ('llama-grouped-query', 'LlamaConfig', 'llama',
              'RMSNorm, rotary embeddings, SwiGLU MLP, grouped-query attention'),
    'qwen2': ('qwen2-projection-bias', 'Qwen2Config', 'qwen2',
              'RMSNorm, rotary embeddings, SwiGLU MLP, attention QKV bias'),
    'qwen3': ('qwen3-query-key-norm', 'Qwen3Config', 'qwen3',
              'RMSNorm, rotary embeddings, SwiGLU MLP, per-head query and key norm'),
    'granite': ('granite-scaled-residual', 'GraniteConfig', 'granite',
                'RMSNorm, rotary embeddings, SwiGLU MLP, embedding/residual/attention multipliers'),
    'mistral3': ('mistral-sliding-window', 'MistralConfig', 'mistral',
                 'RMSNorm, rotary embeddings, SwiGLU MLP, sliding-window attention'),
    'qwen35': ('qwen3-query-key-norm', 'Qwen3Config', 'qwen3',
               'Qwen3 successor: RMSNorm, rotary embeddings, SwiGLU MLP, query and key norm'),
    'qwen3moe': ('mixtral-softmax-routing', 'Qwen3MoeConfig', 'qwen3_moe',
                 'Qwen3 with sparse expert routing and a shared expert path'),
    'qwen35moe': ('mixtral-softmax-routing', 'Qwen3MoeConfig', 'qwen3_moe',
                  'Qwen3 successor with sparse expert routing'),
    'qwen3next': ('qwen3-next-gated-recurrent', 'Qwen3NextConfig', 'qwen3_next',
                  'Qwen3 successor with gated delta linear attention layers'),
    'qwen3vl': ('qwen3-query-key-norm', 'Qwen3VLConfig', 'qwen3_vl',
                'Qwen3 decoder with a vision tower and multimodal rotary embeddings'),
    'qwen25vl': ('qwen2-projection-bias', 'Qwen2_5_VLConfig', 'qwen2_5_vl',
                 'Qwen2.5 decoder with a vision tower and windowed visual attention'),
    'gemma': ('gemma-unit-offset-norm', 'GemmaConfig', 'gemma',
              'GeGLU MLP, normalized embeddings, RMSNorm with a unit offset'),
    'gemma2': ('gemma2-soft-capped-logits', 'Gemma2Config', 'gemma2',
               'Gemma with alternating sliding-window attention and logit softcapping'),
    'gemma3': ('gemma3-local-global-rope', 'Gemma3TextConfig', 'gemma3_text',
               'Gemma with query/key norm, alternating local and global rotary bases'),
    'gemma3n': ('gemma3-local-global-rope', 'Gemma3nTextConfig', 'gemma3n_text',
                'Gemma 3n with per-layer embeddings and alternating attention'),
    'gemma4': ('gemma3-local-global-rope', 'Gemma3TextConfig', 'gemma3_text',
               'Gemma successor: query/key norm with alternating rotary bases'),
    'phi2': ('phi2-parallel-layernorm', 'PhiConfig', 'phi',
             'LayerNorm, partial rotary embeddings, parallel attention and MLP'),
    'phi3': ('mistral-sliding-window', 'Phi3Config', 'phi3',
             'RMSNorm, fused QKV and gate/up projections, long-rope scaling'),
    'deepseek2': ('deepseek-latent-attention', 'DeepseekV3Config', 'deepseek_v3',
                  'Multi-head latent attention with compressed KV and MoE routing'),
    'deepseekocr': ('deepseek-latent-attention', 'DeepseekV3Config', 'deepseek_v3',
                    'DeepSeek decoder with an optical encoder front end'),
    'command-r': ('cohere-parallel-block', 'CohereConfig', 'cohere',
                  'LayerNorm without bias, tied embeddings, logit scaling'),
    'cohere2': ('cohere2-sliding-interleave', 'Cohere2Config', 'cohere2',
                'Cohere with alternating sliding-window and full attention'),
    'cohere2moe': ('cohere2-sliding-interleave', 'Cohere2Config', 'cohere2',
                   'Cohere 2 with sparse expert routing'),
    'stablelm': ('partial-rotary', 'StableLmConfig', 'stablelm',
                 'LayerNorm, partial rotary embeddings, optional QK layernorm'),
    'falcon': ('phi2-parallel-layernorm', 'FalconConfig', 'falcon',
               'Parallel attention and MLP with multi-query attention'),
    'starcoder': ('learned-absolute-positions', 'GPTBigCodeConfig', 'gpt_bigcode',
                  'Learned position embeddings with multi-query attention'),
    'starcoder2': ('starcoder2-layernorm-rope', 'Starcoder2Config', 'starcoder2',
                   'LayerNorm, rotary embeddings, GELU MLP with biases'),
    'internlm2': ('dynamic-ntk-rope', 'LlamaConfig', 'llama',
                  'Llama-shaped decoder with interleaved QKV packing'),
    'chatglm': ('partial-rotary', 'GlmConfig', 'glm',
                'GLM decoder with partial rotary embeddings and merged QKV'),
    'glm4moelite': ('mixtral-softmax-routing', 'Glm4MoeConfig', 'glm4_moe',
                    'GLM-4 decoder with sparse expert routing'),
    'glmocr': ('partial-rotary', 'Glm4vConfig', 'glm4v',
               'GLM-4 decoder with a vision encoder'),
    'exaone': ('llama-grouped-query', 'Exaone4Config', 'exaone4',
               'RMSNorm with post-attention normalization and hybrid attention'),
    'olmo2': ('olmo2-post-norm', 'Olmo2Config', 'olmo2',
              'RMSNorm applied after attention and MLP, QK normalization'),
    'olmo3': ('olmo2-post-norm', 'Olmo3Config', 'olmo3',
              'OLMo 2 with sliding-window attention layers'),
    'granitemoe': ('granitemoe-shared-expert', 'GraniteMoeConfig', 'granitemoe',
                   'Granite with sparse expert routing'),
    'nemotron': ('nemotron-squared-relu', 'NemotronConfig', 'nemotron',
                 'LayerNorm with squared-ReLU MLP and partial rotary embeddings'),
    'nemotron_h_moe': ('qwen3-next-gated-recurrent', 'NemotronHConfig', 'nemotron_h',
                       'Hybrid Mamba, attention and MoE layer stack'),
    'gptoss': ('gpt-oss-attention-sink', 'GptOssConfig', 'gpt_oss',
               'Sparse expert routing with attention sinks and sliding windows'),
    'dbrx': ('mixtral-softmax-routing', 'DbrxConfig', 'dbrx',
             'Fine-grained expert routing with clipped QKV'),
    'solar': ('llama-grouped-query', 'LlamaConfig', 'llama',
              'Depth-upscaled Llama stack'),
    'mllama': ('llama-grouped-query', 'MllamaConfig', 'mllama',
               'Llama decoder with cross-attention layers over a vision tower'),
    'llama4': ('llama4-no-positional-mixture', 'Llama4Config', 'llama4',
               'Llama with interleaved MoE layers and chunked attention'),
    'lfm2': ('qwen3-next-gated-recurrent', 'Lfm2Config', 'lfm2',
             'Short convolution layers interleaved with grouped-query attention'),
    'lfm2moe': ('qwen3-next-gated-recurrent', 'Lfm2MoeConfig', 'lfm2_moe',
                'LFM2 with sparse expert routing'),
    'bert': ('bert-bidirectional-encoder', 'BertConfig', 'bert',
             'Bidirectional encoder producing pooled embeddings'),
    'nomic-bert': ('bert-bidirectional-encoder', 'BertConfig', 'bert',
                   'Bidirectional encoder with rotary embeddings'),
    'nomic-bert-moe': ('nomic-bert-mixture', 'BertConfig', 'bert',
                       'Bidirectional encoder with sparse expert routing'),
    'laguna': ('llama-grouped-query', 'LlamaConfig', 'llama',
               'Llama-shaped decoder published under a new family label'),
    'muse-glimmer': ('llama-grouped-query', 'LlamaConfig', 'llama',
                     'Llama-shaped decoder published under a new family label'),
    # The two labels below reach their decoder through the published-name
    # prefix table rather than through a family claim, so model.rs leaves them
    # out of `catalog_families` and `CATALOG_NAME_PREFIXES` answers for them.
    'qwen4exp': ('qwen3-next-gated-recurrent', 'Qwen3MoeConfig', 'qwen3_moe',
                 'Qwen successor with sparse expert routing at a 125B total and 6B active size'),
    'nemotron_h_omni': ('qwen3-next-gated-recurrent', 'NemotronHConfig', 'nemotron_h',
                        'Hybrid Mamba and attention stack with multimodal inputs'),
}

# Published-name prefix -> the family label whose transformers configuration
# the lineage publishes. `CATALOG_NAME_PREFIXES` in model.rs names the decoder
# for each prefix; this table names the configuration class that goes with it,
# and `check_prefixes` proves both sides select the same architecture.
PREFIX_LINEAGES = {
    'glm-': 'chatglm',
    'deepseek-v4': 'deepseek2',
    'qwen3.8-flash-next': 'qwen3next',
    'ornith': 'llama',
    'minimax-': 'qwen3next',
    'nemotron3': 'nemotron_h_moe',
    'nemotron-3-': 'nemotron_h_moe',
    'granite4.1': 'granitemoe',
    'kimi-k': 'deepseek2',
    'mistral-large-3': 'mistral3',
    'wizardlm': 'llama',
}

ENTRY = re.compile(
    r'name:\s*"(?P<name>[^"]+)",'
    r'(?P<axes>.*?)'
    r'catalog_families:\s*&\[(?P<families>.*?)\],\s*\n',
    re.S)
PREFIX = re.compile(r'\(\s*"(?P<prefix>[^"]+)",\s*"(?P<architecture>[^"]+)"\s*\)')


def block(source, header):
    """The body of a `pub const <header>` table in model.rs."""
    head = source.split(f'pub const {header}', 1)
    if len(head) != 2:
        raise ValueError(f'{MODEL_RS} carries no {header} table')
    body = head[1].split('= [', 1)
    if len(body) != 2:
        raise ValueError(f'{header} in {MODEL_RS} opens no list')
    return body[1].split('\n];', 1)[0]


def read_architectures(source):
    """(architecture name -> claimed families) exactly as model.rs lists it."""
    table = collections.OrderedDict()
    for match in ENTRY.finditer(block(source, 'ARCHITECTURES')):
        families = re.findall(r'"([^"]+)"', match.group('families'))
        table[match.group('name')] = families
    if not table:
        raise ValueError(f'{MODEL_RS} lists no architectures')
    return table


def read_prefixes(source):
    """(catalog name prefix -> architecture) exactly as model.rs lists it."""
    table = collections.OrderedDict(
        (match.group('prefix'), match.group('architecture'))
        for match in PREFIX.finditer(block(source, 'CATALOG_NAME_PREFIXES')))
    if not table:
        raise ValueError(f'{MODEL_RS} lists no catalog name prefixes')
    return table


def check_families(architectures, claimed):
    """Prove FAMILIES and model.rs name the same architecture per family."""
    disagreements = sorted(
        f'{family}: model.rs says {architecture}, FAMILIES says '
        f'{FAMILIES[family][0] if family in FAMILIES else "nothing"}'
        for family, architecture in claimed.items()
        if family not in FAMILIES or FAMILIES[family][0] != architecture)
    if disagreements:
        raise ValueError('FAMILIES disagrees with model.rs: '
                         + '; '.join(disagreements))
    unknown = sorted(family for family, entry in FAMILIES.items()
                     if entry[0] not in architectures)
    if unknown:
        raise ValueError(f'FAMILIES names architectures model.rs omits: {unknown}')


def check_prefixes(prefixes):
    """Prove each prefix lineage carries the architecture model.rs assigns."""
    missing = sorted(set(prefixes) - set(PREFIX_LINEAGES))
    if missing:
        raise ValueError(f'PREFIX_LINEAGES omits the prefixes: {missing}')
    disagreements = sorted(
        f'{prefix}: model.rs says {architecture}, lineage {PREFIX_LINEAGES[prefix]} '
        f'says {FAMILIES[PREFIX_LINEAGES[prefix]][0]}'
        for prefix, architecture in prefixes.items()
        if FAMILIES[PREFIX_LINEAGES[prefix]][0] != architecture)
    if disagreements:
        raise ValueError('PREFIX_LINEAGES disagrees with model.rs: '
                         + '; '.join(disagreements))


def lineage(name, prefixes):
    """The (prefix, family) a published catalog name resolves through."""
    for prefix in prefixes:
        if name.startswith(prefix):
            return prefix, PREFIX_LINEAGES[prefix]
    return None, None


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-model-coverage.json')
    args = parser.parse_args()
    source = MODEL_RS.read_text()
    architectures = read_architectures(source)
    prefixes = read_prefixes(source)
    claimed = {family: name
               for name, families in architectures.items()
               for family in families}
    check_families(architectures, claimed)
    check_prefixes(prefixes)
    # Every architecture model.rs decodes, in the order model.rs lists them.
    native = tuple(architectures)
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
        prefix, lineage_family = lineage(name, prefixes)
        if family is None:
            # The manifest fetch returns a status page, so the published-name
            # prefix names the lineage and the architecture it decodes through.
            availability = ('Published for cloud execution' if name in cloud_only
                            else 'Registry manifest absent under every tag')
            if lineage_family is None:
                raise ValueError(
                    f'{name} declares no family and matches no prefix in '
                    f'CATALOG_NAME_PREFIXES')
            architecture, config_class, model_type, structure = FAMILIES[
                lineage_family]
            rows.append({'name': name, 'family': None,
                         'registry_manifest': False,
                         'cloud_only': name in cloud_only,
                         'availability': availability,
                         'name_prefix': prefix,
                         'lineage_family': lineage_family,
                         'native_architecture': architecture,
                         'config_class': config_class,
                         'transformers_model_type': model_type,
                         'structure': structure,
                         'native_decoder_ready': architecture in native})
            continue
        architecture, config_class, model_type, structure = FAMILIES[family]
        row = {'name': name, 'family': family,
               'registry_manifest': True,
               'cloud_only': False,
               'resolved_tag': tags.get(name, 'latest'),
               'native_architecture': architecture,
               'config_class': config_class,
               'transformers_model_type': model_type,
               'structure': structure,
               'native_decoder_ready': architecture in native}
        if family not in claimed:
            # model.rs leaves the label out of `catalog_families`, so the
            # published-name prefix carries this entry to its decoder.
            if prefixes.get(prefix) != architecture:
                raise ValueError(
                    f'{name} declares the unclaimed family {family}, and its '
                    f'published name reaches no prefix naming {architecture}')
            row['name_prefix'] = prefix
        rows.append(row)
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
        'native_architectures': list(native),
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
                      'native_architectures': len(native),
                      'models_with_a_ready_decoder': len(ready),
                      'families_awaiting_a_decoder': len(pending)}))


if __name__ == '__main__':
    main()
