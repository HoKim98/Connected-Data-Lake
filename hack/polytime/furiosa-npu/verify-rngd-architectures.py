#!/usr/bin/env python3
"""Pin one native decoder architecture sweep as evidence.

Reads the JSON lines that `rngd-architectures-probe` prints on the accelerator
host. The run decodes a tiny synthetic checkpoint for every architecture in
`model::ARCHITECTURES` and compares the accelerator logits against a software
model the example carries. Every architecture must appear, publish its identity
record to caller-owned DRAM, and match its model. The eleven architecture axes
must reach every enumerated value across the run, and every published catalog
model must group into an architecture the run covers. A run missing any of
those establishes no architecture coverage.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

# The eleven architecture axes and their enumerated values, mirroring
# src/arch/furiosa/rngd/model.rs.
AXES = {
    "attention_shape": [
        "multi-head",
        "grouped-query",
        "multi-query",
        "multi-head-latent",
        "gated-recurrent"
    ],
    "head_norm": [
        "absent",
        "rms-norm",
        "layer-norm"
    ],
    "normalization": [
        "rms-norm",
        "rms-norm-unit-offset",
        "layer-norm",
        "layer-norm-without-bias"
    ],
    "residual_form": [
        "pre-norm",
        "pre-norm-scaled",
        "sandwich-norm",
        "parallel-block",
        "post-norm"
    ],
    "feed_forward": [
        "gated-silu",
        "gated-gelu",
        "mlp-gelu",
        "mlp-squared-relu",
        "mixture-softmax-top-k",
        "mixture-softmax-shared",
        "mixture-sigmoid-shared"
    ],
    "rotary": [
        "default",
        "linear",
        "llama3",
        "yarn",
        "dynamic-ntk",
        "partial",
        "local-global",
        "no-positional",
        "learned-absolute"
    ],
    "mask": [
        "causal",
        "sliding-window",
        "alternating-sliding-window",
        "bidirectional"
    ],
    "attention_logits": [
        "plain",
        "soft-cap",
        "sink"
    ],
    "attention_scale": [
        "inverse-sqrt-head",
        "explicit",
        "inverse-sqrt-query-scalar"
    ],
    "logit_policy": [
        "plain",
        "scaled",
        "tanh-soft-cap"
    ],
    "projection_bias": [
        "absent",
        "query-key-value",
        "all"
    ]
}

# Every architecture the probe runs, in table order, with its axis values and
# the Ollama manifest families it decodes.
CASES = [
    [
        "llama-grouped-query",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "llama",
            "exaone",
            "solar",
            "mllama",
            "laguna",
            "muse-glimmer"
        ]
    ],
    [
        "llama-multi-head",
        {
            "attention_shape": "multi-head",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        []
    ],
    [
        "llama-multi-query",
        {
            "attention_shape": "multi-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        []
    ],
    [
        "llama3-rope-scaling",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "llama3",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        []
    ],
    [
        "linear-rope-scaling",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "linear",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        []
    ],
    [
        "yarn-rope-scaling",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "yarn",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        []
    ],
    [
        "dynamic-ntk-rope",
        {
            "attention_shape": "multi-head",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "dynamic-ntk",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "internlm2"
        ]
    ],
    [
        "partial-rotary",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "stablelm",
            "chatglm",
            "glmocr"
        ]
    ],
    [
        "llama4-no-positional-mixture",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-softmax-shared",
            "rotary": "no-positional",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "llama4"
        ]
    ],
    [
        "learned-absolute-positions",
        {
            "attention_shape": "multi-query",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mlp-gelu",
            "rotary": "learned-absolute",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all"
        },
        [
            "starcoder"
        ]
    ],
    [
        "qwen2-projection-bias",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "query-key-value"
        },
        [
            "qwen2",
            "qwen25vl"
        ]
    ],
    [
        "qwen3-query-key-norm",
        {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "qwen3",
            "qwen35",
            "qwen3vl"
        ]
    ],
    [
        "cohere-parallel-block",
        {
            "attention_shape": "multi-head",
            "head_norm": "absent",
            "normalization": "layer-norm-without-bias",
            "residual_form": "parallel-block",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "scaled",
            "projection_bias": "absent"
        },
        [
            "command-r"
        ]
    ],
    [
        "cohere2-sliding-interleave",
        {
            "attention_shape": "grouped-query",
            "head_norm": "layer-norm",
            "normalization": "layer-norm-without-bias",
            "residual_form": "parallel-block",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "alternating-sliding-window",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "scaled",
            "projection_bias": "absent"
        },
        [
            "cohere2",
            "cohere2moe"
        ]
    ],
    [
        "mistral-sliding-window",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "sliding-window",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "mistral3",
            "phi3"
        ]
    ],
    [
        "gemma-unit-offset-norm",
        {
            "attention_shape": "multi-query",
            "head_norm": "absent",
            "normalization": "rms-norm-unit-offset",
            "residual_form": "pre-norm",
            "feed_forward": "gated-gelu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-query-scalar",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "gemma"
        ]
    ],
    [
        "gemma2-soft-capped-logits",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm-unit-offset",
            "residual_form": "sandwich-norm",
            "feed_forward": "gated-gelu",
            "rotary": "default",
            "mask": "alternating-sliding-window",
            "attention_logits": "soft-cap",
            "attention_scale": "inverse-sqrt-query-scalar",
            "logit_policy": "tanh-soft-cap",
            "projection_bias": "absent"
        },
        [
            "gemma2"
        ]
    ],
    [
        "gemma3-local-global-rope",
        {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm",
            "normalization": "rms-norm-unit-offset",
            "residual_form": "sandwich-norm",
            "feed_forward": "gated-gelu",
            "rotary": "local-global",
            "mask": "alternating-sliding-window",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-query-scalar",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "gemma3",
            "gemma3n",
            "gemma4"
        ]
    ],
    [
        "granite-scaled-residual",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm-scaled",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "explicit",
            "logit_policy": "scaled",
            "projection_bias": "absent"
        },
        [
            "granite"
        ]
    ],
    [
        "olmo2-post-norm",
        {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm",
            "normalization": "rms-norm",
            "residual_form": "post-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "olmo2",
            "olmo3"
        ]
    ],
    [
        "phi2-parallel-layernorm",
        {
            "attention_shape": "multi-head",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "parallel-block",
            "feed_forward": "mlp-gelu",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all"
        },
        [
            "phi2",
            "falcon"
        ]
    ],
    [
        "nemotron-squared-relu",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mlp-squared-relu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "nemotron"
        ]
    ],
    [
        "mixtral-softmax-routing",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-softmax-top-k",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "qwen3moe",
            "qwen35moe",
            "glm4moelite",
            "dbrx"
        ]
    ],
    [
        "granitemoe-shared-expert",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm-scaled",
            "feed_forward": "mixture-softmax-shared",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "explicit",
            "logit_policy": "scaled",
            "projection_bias": "absent"
        },
        [
            "granitemoe"
        ]
    ],
    [
        "deepseek-latent-attention",
        {
            "attention_shape": "multi-head-latent",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-sigmoid-shared",
            "rotary": "yarn",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "deepseek2",
            "deepseekocr"
        ]
    ],
    [
        "gpt-oss-attention-sink",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-softmax-top-k",
            "rotary": "yarn",
            "mask": "alternating-sliding-window",
            "attention_logits": "sink",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "query-key-value"
        },
        [
            "gptoss"
        ]
    ],
    [
        "qwen3-next-gated-recurrent",
        {
            "attention_shape": "gated-recurrent",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-softmax-shared",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent"
        },
        [
            "qwen3next",
            "nemotron_h_moe",
            "lfm2",
            "lfm2moe"
        ]
    ],
    [
        "bert-bidirectional-encoder",
        {
            "attention_shape": "multi-head",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "post-norm",
            "feed_forward": "mlp-gelu",
            "rotary": "learned-absolute",
            "mask": "bidirectional",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all"
        },
        [
            "bert",
            "nomic-bert"
        ]
    ],
    [
        "starcoder2-layernorm-rope",
        {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mlp-gelu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all"
        },
        [
            "starcoder2"
        ]
    ],
    [
        "nomic-bert-mixture",
        {
            "attention_shape": "multi-head",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "post-norm",
            "feed_forward": "mixture-softmax-top-k",
            "rotary": "default",
            "mask": "bidirectional",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all"
        },
        [
            "nomic-bert-moe"
        ]
    ]
]

# Catalog names whose manifest fetch returns a status page, paired with the
# architecture their published lineage decodes through.
NAME_PREFIXES = [
    [
        "glm-",
        "partial-rotary"
    ],
    [
        "deepseek-v4",
        "deepseek-latent-attention"
    ],
    [
        "qwen3.8-flash-next",
        "qwen3-next-gated-recurrent"
    ],
    [
        "ornith",
        "llama-grouped-query"
    ],
    [
        "minimax-",
        "qwen3-next-gated-recurrent"
    ],
    [
        "nemotron3",
        "qwen3-next-gated-recurrent"
    ],
    [
        "nemotron-3-",
        "qwen3-next-gated-recurrent"
    ],
    [
        "granite4.1",
        "granitemoe-shared-expert"
    ],
    [
        "kimi-k",
        "deepseek-latent-attention"
    ],
    [
        "mistral-large-3",
        "mistral-sliding-window"
    ],
    [
        "wizardlm",
        "llama-grouped-query"
    ]
]


def grouping():
    """Group every catalog model into the architecture that decodes it."""
    catalog = json.loads((REFERENCES / 'ollama-catalog.json').read_text())
    manifests = json.loads(
        (REFERENCES / 'ollama-model-manifests.json').read_text())
    family = {}
    for entry in manifests['models']:
        config = entry.get('config') or {}
        if config.get('model_family'):
            family[entry['name']] = config['model_family']
    by_family = {}
    for name, _axes, families in CASES:
        for value in families:
            by_family[value] = name
    groups = {}
    unresolved = []
    for model in catalog['models']:
        case = by_family.get(family.get(model))
        if case is None:
            case = next((target for prefix, target in NAME_PREFIXES
                         if model.startswith(prefix)), None)
        if case is None:
            unresolved.append(model)
            continue
        entry = groups.setdefault(case, {'models': [], 'families': set()})
        entry['models'].append(model)
        if model in family:
            entry['families'].add(family[model])
    if unresolved:
        raise ValueError(f'catalog models reach no architecture: {unresolved}')
    return {case: {'model_count': len(entry['models']),
                   'families': sorted(entry['families']),
                   'models': entry['models']}
            for case, entry in sorted(groups.items())}


def coverage(rows):
    """Axis values the run reaches, and the values it leaves untouched."""
    reached = {axis: set() for axis in AXES}
    for row in rows:
        for axis, value in row.get('axes', {}).items():
            if axis in reached:
                reached[axis].add(value)
    missing = {axis: sorted(set(values) - reached[axis])
               for axis, values in AXES.items()
               if set(values) - reached[axis]}
    return reached, missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-architectures.json')
    parser.add_argument('--binary', type=Path,
                        help='The probe executable, hashed into the evidence')
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    seen = {}
    for row in rows:
        if row['case'] in seen:
            raise ValueError(f'duplicate case {row["case"]}')
        seen[row['case']] = row
    ordered = []
    for index, (name, axes, _families) in enumerate(CASES):
        row = seen.get(name)
        if row is None:
            raise ValueError(f'{name} is missing from the run')
        if row.get('index') != index:
            raise ValueError(f'{name} carries index {row.get("index")}')
        if row.get('axes') != axes:
            raise ValueError(f'{name} carries unexpected axes: {row.get("axes")}')
        if row.get('identity_published') is not True:
            raise ValueError(f'{name} leaves no identity record: {row}')
        if row.get('matches_model') is not True:
            raise ValueError(f'{name} misses its software model: {row}')
        ordered.append(row)
    reached, missing = coverage(ordered)
    if missing:
        raise ValueError(f'the run leaves axis values untouched: {missing}')
    groups = grouping()
    uncovered = sorted(set(groups) - set(name for name, _a, _f in CASES))
    if uncovered:
        raise ValueError(f'grouped architectures absent from the run: {uncovered}')
    evidence = {
        'scope': 'Every decoder architecture the crate covers, each decoded '
                 'end to end on RNGD from a tiny synthetic checkpoint and '
                 'compared against an independent software model',
        'architectures_verified': True,
        'architectures': len(CASES),
        'axis_values': sum(len(values) for values in AXES.values()),
        'architecture_axes': AXES,
        'catalog_models': sum(entry['model_count'] for entry in groups.values()),
        'catalog_grouping': groups,
        'method': 'One session decodes a three-token prompt through two '
                  'decoder blocks for each architecture. Linear projections '
                  'run on the DPE through matvec_large; normalization, '
                  'activation, softmax, routing and residual arithmetic run '
                  'on the floating-point cluster through direct vector tasks. '
                  'Each case publishes a 32-byte identity record to '
                  'caller-owned DRAM through a native Tensor DMA task and '
                  'reads it back before decoding.',
        'agreement': 'Each case matches when its identity record returns '
                     'unchanged, its logits stay finite, its peak absolute '
                     'difference from the software model stays within the '
                     'BF16 pipeline bound the row records, and both logit '
                     'vectors select the same token.',
        'implementation': 'src/arch/furiosa/rngd/model.rs',
        'checkpoints': 'src/arch/furiosa/rngd/tensor.rs',
        'driver_example': 'examples/rngd-architectures-probe.rs',
        'probe_window': '0xc0109a0000..0xc0109b0000',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'run_rows': len(rows),
        'cases': ordered,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(ordered),
                      'catalog_models': evidence['catalog_models']}))


if __name__ == '__main__':
    main()
