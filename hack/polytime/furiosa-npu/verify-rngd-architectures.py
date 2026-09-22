#!/usr/bin/env python3
"""Pin one native decoder sweep across every architecture and every encoding.

Reads the JSON lines that `rngd-architectures-probe` prints on the accelerator
host. The run decodes a tiny synthetic checkpoint for every case in
`model::cases()` and compares the accelerator logits against a software model
the example carries. A case pairs one decoder architecture from
`model::ARCHITECTURES` with one of the six checkpoint encodings the catalog
ships: each architecture takes a rotating encoding, and six dedicated cases
hold the architecture fixed so the encoding alone separates them. Every case
must appear, publish its 256-byte receipt to caller-owned DRAM, and match its
model. The twelve axes must reach every enumerated value across the run, and
every published catalog model must group into an architecture the run covers.
A run missing any of those establishes no architecture coverage.

The tables below carry what `src/arch/furiosa/rngd/model.rs` declares, and
`confirm_source` reparses that file on every run, so the contract the verifier
holds the run to is the contract the crate ships. A change to the architecture
table therefore refuses every run until the tables below carry the new
declaration: `python3 -c` over `derive()` prints the three tables the file
pins, and the refusal names the table that moved.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
MODEL = REPO / 'contrib/polytime-machine-npu/src/arch/furiosa/rngd/model.rs'

# The axis that names the checkpoint encoding, and the byte layout of the
# receipt each case publishes: a 32-byte identity record, the 32-byte digest
# of the packed checkpoint stream, and 192 witness bytes taken from the head
# of that stream.
ENCODING_AXIS = 'checkpoint_encoding'
IDENTITY_BYTES = 32
DIGEST_BYTES = 32
WITNESS_BYTES = 192
RECEIPT_BYTES = IDENTITY_BYTES + DIGEST_BYTES + WITNESS_BYTES

# The eleven architecture axes and the checkpoint encoding axis, with their
# enumerated values, mirroring src/arch/furiosa/rngd/model.rs.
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
        "layer-norm",
        "rms-norm-unit-offset",
        "rms-norm-with-value",
        "rms-norm-projection"
    ],
    "normalization": [
        "rms-norm",
        "rms-norm-unit-offset",
        "layer-norm",
        "layer-norm-without-bias",
        "layer-norm-unit-offset"
    ],
    "residual_form": [
        "pre-norm",
        "pre-norm-scaled",
        "sandwich-norm",
        "parallel-block",
        "post-norm",
        "alt-up-per-layer",
        "parallel-block-split-norm"
    ],
    "feed_forward": [
        "gated-silu",
        "gated-gelu",
        "mlp-gelu",
        "mlp-squared-relu",
        "mlp-gelu-tanh",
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
        "learned-absolute",
        "long-rope",
        "interleaved",
        "interleaved-local-only",
        "yarn-interleaved"
    ],
    "mask": [
        "causal",
        "sliding-window",
        "alternating-sliding-window",
        "bidirectional",
        "sliding-window-pattern"
    ],
    "attention_logits": [
        "plain",
        "soft-cap",
        "sink"
    ],
    "attention_scale": [
        "inverse-sqrt-head",
        "explicit",
        "inverse-sqrt-query-scalar",
        "unit"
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
    ],
    "checkpoint_encoding": [
        "f16",
        "bf16",
        "q8-0",
        "q4-0",
        "q4-k-m",
        "mxfp4"
    ]
}

# Every case the probe runs, in run order, with its architecture, its twelve
# axis values, the Ollama manifest families it decodes, and the identity record
# it publishes to device memory.
CASES = [
    {
        "case": "llama-grouped-query",
        "architecture": "llama-grouped-query",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [
            "llama",
            "exaone",
            "solar",
            "mllama",
            "laguna",
            "muse-glimmer"
        ],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "0006010000000000000000000000000000000000000000004152434850524f42"
    },
    {
        "case": "llama-multi-head",
        "architecture": "llama-multi-head",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "0100000000000000000000000001000000000000000000004152434850524f42"
    },
    {
        "case": "llama-multi-query",
        "architecture": "llama-multi-query",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "0200020000000000000000000002000000000000000000004152434850524f42"
    },
    {
        "case": "llama3-rope-scaling",
        "architecture": "llama3-rope-scaling",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "0300010000000002000000000003000000000000000000004152434850524f42"
    },
    {
        "case": "linear-rope-scaling",
        "architecture": "linear-rope-scaling",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "0400010000000001000000000004000000000000000000004152434850524f42"
    },
    {
        "case": "yarn-rope-scaling",
        "architecture": "yarn-rope-scaling",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "0500010000000003000000000005000000000000000000004152434850524f42"
    },
    {
        "case": "dynamic-ntk-rope",
        "architecture": "dynamic-ntk-rope",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [
            "internlm2"
        ],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "0601000000000004000000000000000000000000000000004152434850524f42"
    },
    {
        "case": "partial-rotary",
        "architecture": "partial-rotary",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [
            "chatglm"
        ],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "0701010000000005000000000001000000000000000000004152434850524f42"
    },
    {
        "case": "llama4-no-positional-mixture",
        "architecture": "llama4-no-positional-mixture",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [
            "llama4"
        ],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "0801010000000507000000000002000000000000000000004152434850524f42"
    },
    {
        "case": "learned-absolute-positions",
        "architecture": "learned-absolute-positions",
        "axes": {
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
            "projection_bias": "all",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [
            "starcoder"
        ],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "0901020002000208000000000203000000000000000000004152434850524f42"
    },
    {
        "case": "qwen2-projection-bias",
        "architecture": "qwen2-projection-bias",
        "axes": {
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
            "projection_bias": "query-key-value",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [
            "qwen2",
            "qwen25vl"
        ],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "0a02010000000000000000000104000000000000000000004152434850524f42"
    },
    {
        "case": "qwen3-query-key-norm",
        "architecture": "qwen3-query-key-norm",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [
            "qwen3",
            "qwen35",
            "qwen3vl"
        ],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "0b03010100000000000000000005000000000000000000004152434850524f42"
    },
    {
        "case": "cohere-parallel-block",
        "architecture": "cohere-parallel-block",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "layer-norm",
            "normalization": "layer-norm-without-bias",
            "residual_form": "parallel-block",
            "feed_forward": "gated-silu",
            "rotary": "interleaved",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "scaled",
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [
            "command-r"
        ],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "0c0101020303000a000000010000000000000000000000004152434850524f42"
    },
    {
        "case": "cohere2-sliding-interleave",
        "architecture": "cohere2-sliding-interleave",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm-without-bias",
            "residual_form": "parallel-block",
            "feed_forward": "gated-silu",
            "rotary": "interleaved-local-only",
            "mask": "alternating-sliding-window",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "scaled",
            "projection_bias": "absent",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [
            "cohere2",
            "cohere2moe"
        ],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "0d0201000303000b020000010001000000000000000000004152434850524f42"
    },
    {
        "case": "mistral-sliding-window",
        "architecture": "mistral-sliding-window",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [
            "mistral3",
            "phi3"
        ],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "0e02010000000000010000000002000000000000000000004152434850524f42"
    },
    {
        "case": "gemma-unit-offset-norm",
        "architecture": "gemma-unit-offset-norm",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [
            "gemma"
        ],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "0f01020001000100000002000003000000000000000000004152434850524f42"
    },
    {
        "case": "gemma2-soft-capped-logits",
        "architecture": "gemma2-soft-capped-logits",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [
            "gemma2"
        ],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "1001010001020100020102020004000000000000000000004152434850524f42"
    },
    {
        "case": "gemma3-local-global-rope",
        "architecture": "gemma3-local-global-rope",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm-unit-offset",
            "normalization": "rms-norm-unit-offset",
            "residual_form": "sandwich-norm",
            "feed_forward": "gated-gelu",
            "rotary": "local-global",
            "mask": "sliding-window-pattern",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-query-scalar",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [
            "gemma3",
            "gemma4"
        ],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "1102010301020106040002000005000000000000000000004152434850524f42"
    },
    {
        "case": "granite-scaled-residual",
        "architecture": "granite-scaled-residual",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [
            "granite"
        ],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "1201010000010000000001010000000000000000000000004152434850524f42"
    },
    {
        "case": "olmo2-post-norm",
        "architecture": "olmo2-post-norm",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm-projection",
            "normalization": "rms-norm",
            "residual_form": "post-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [
            "olmo2",
            "olmo3"
        ],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "1302010500040000000000000001000000000000000000004152434850524f42"
    },
    {
        "case": "phi2-parallel-layernorm",
        "architecture": "phi2-parallel-layernorm",
        "axes": {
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
            "projection_bias": "all",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [
            "phi2"
        ],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "1401000002030205000000000202000000000000000000004152434850524f42"
    },
    {
        "case": "nemotron-squared-relu",
        "architecture": "nemotron-squared-relu",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "1500010002000300000000000003000000000000000000004152434850524f42"
    },
    {
        "case": "mixtral-softmax-routing",
        "architecture": "mixtral-softmax-routing",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [
            "mixtral"
        ],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "1601010000000400000000000004000000000000000000004152434850524f42"
    },
    {
        "case": "granitemoe-shared-expert",
        "architecture": "granitemoe-shared-expert",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [
            "granitemoe"
        ],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "1701010000010500000001010005000000000000000000004152434850524f42"
    },
    {
        "case": "deepseek-latent-attention",
        "architecture": "deepseek-latent-attention",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [
            "deepseek2",
            "deepseekocr"
        ],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "1802030000000603000000000000000000000000000000004152434850524f42"
    },
    {
        "case": "gpt-oss-attention-sink",
        "architecture": "gpt-oss-attention-sink",
        "axes": {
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
            "projection_bias": "all",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [
            "gptoss"
        ],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "1901010000000403020200000201000000000000000000004152434850524f42"
    },
    {
        "case": "qwen3-next-gated-recurrent",
        "architecture": "qwen3-next-gated-recurrent",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [
            "qwen3next",
            "nemotron_h_moe",
            "lfm2",
            "lfm2moe"
        ],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "1a04040000000500000000000002000000000000000000004152434850524f42"
    },
    {
        "case": "bert-bidirectional-encoder",
        "architecture": "bert-bidirectional-encoder",
        "axes": {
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
            "projection_bias": "all",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [
            "bert",
            "nomic-bert"
        ],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "1b02000002040208030000000203000000000000000000004152434850524f42"
    },
    {
        "case": "starcoder2-layernorm-rope",
        "architecture": "starcoder2-layernorm-rope",
        "axes": {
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
            "projection_bias": "all",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [
            "starcoder2"
        ],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "1c01010002000200000000000204000000000000000000004152434850524f42"
    },
    {
        "case": "nomic-bert-mixture",
        "architecture": "nomic-bert-mixture",
        "axes": {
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
            "projection_bias": "all",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [
            "nomic-bert-moe"
        ],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "1d01000002040400030000000205000000000000000000004152434850524f42"
    },
    {
        "case": "gemma-multi-head-unit-offset",
        "architecture": "gemma-multi-head-unit-offset",
        "axes": {
            "attention_shape": "multi-head",
            "head_norm": "absent",
            "normalization": "rms-norm-unit-offset",
            "residual_form": "pre-norm",
            "feed_forward": "gated-gelu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-query-scalar",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "1e00000001000100000002000000000000000000000000004152434850524f42"
    },
    {
        "case": "gemma3-bidirectional-embedding",
        "architecture": "gemma3-bidirectional-embedding",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm-unit-offset",
            "normalization": "rms-norm-unit-offset",
            "residual_form": "sandwich-norm",
            "feed_forward": "gated-gelu",
            "rotary": "local-global",
            "mask": "bidirectional",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-query-scalar",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "1f00010301020106030002000001000000000000000000004152434850524f42"
    },
    {
        "case": "gemma3n-altup-per-layer",
        "architecture": "gemma3n-altup-per-layer",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm-with-value",
            "normalization": "rms-norm",
            "residual_form": "alt-up-per-layer",
            "feed_forward": "gated-gelu",
            "rotary": "local-global",
            "mask": "sliding-window-pattern",
            "attention_logits": "plain",
            "attention_scale": "unit",
            "logit_policy": "tanh-soft-cap",
            "projection_bias": "absent",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [
            "gemma3n"
        ],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "2001010400050106040003020002000000000000000000004152434850524f42"
    },
    {
        "case": "phi2-qk-layernorm",
        "architecture": "phi2-qk-layernorm",
        "axes": {
            "attention_shape": "multi-head",
            "head_norm": "layer-norm",
            "normalization": "layer-norm",
            "residual_form": "parallel-block",
            "feed_forward": "mlp-gelu",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "2100000202030205000000000203000000000000000000004152434850524f42"
    },
    {
        "case": "phi2-gelu-tanh",
        "architecture": "phi2-gelu-tanh",
        "axes": {
            "attention_shape": "multi-head",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "parallel-block",
            "feed_forward": "mlp-gelu-tanh",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "2200000002030705000000000204000000000000000000004152434850524f42"
    },
    {
        "case": "phi2-qk-layernorm-gelu-tanh",
        "architecture": "phi2-qk-layernorm-gelu-tanh",
        "axes": {
            "attention_shape": "multi-head",
            "head_norm": "layer-norm",
            "normalization": "layer-norm",
            "residual_form": "parallel-block",
            "feed_forward": "mlp-gelu-tanh",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "2300000202030705000000000205000000000000000000004152434850524f42"
    },
    {
        "case": "phi3-long-rope",
        "architecture": "phi3-long-rope",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "long-rope",
            "mask": "sliding-window",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "2400010000000009010000000000000000000000000000004152434850524f42"
    },
    {
        "case": "phi3-long-rope-causal",
        "architecture": "phi3-long-rope-causal",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "long-rope",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "2500010000000009000000000001000000000000000000004152434850524f42"
    },
    {
        "case": "stablelm-parallel-qk-norm",
        "architecture": "stablelm-parallel-qk-norm",
        "axes": {
            "attention_shape": "multi-head",
            "head_norm": "layer-norm",
            "normalization": "layer-norm",
            "residual_form": "parallel-block",
            "feed_forward": "gated-silu",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "query-key-value",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [
            "stablelm"
        ],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "2601000202030005000000000102000000000000000000004152434850524f42"
    },
    {
        "case": "stablelm-pre-norm-qk-norm",
        "architecture": "stablelm-pre-norm-qk-norm",
        "axes": {
            "attention_shape": "multi-head",
            "head_norm": "layer-norm",
            "normalization": "layer-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "query-key-value",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "2700000202000005000000000103000000000000000000004152434850524f42"
    },
    {
        "case": "nemotron-partial-rotary",
        "architecture": "nemotron-partial-rotary",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mlp-squared-relu",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "2800010002000305000000000004000000000000000000004152434850524f42"
    },
    {
        "case": "dynamic-ntk-grouped-query",
        "architecture": "dynamic-ntk-grouped-query",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "gated-silu",
            "rotary": "dynamic-ntk",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "2900010000000004000000000005000000000000000000004152434850524f42"
    },
    {
        "case": "granitemoe-routing",
        "architecture": "granitemoe-routing",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm-scaled",
            "feed_forward": "mixture-softmax-top-k",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "explicit",
            "logit_policy": "scaled",
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "2a00010000010400000001010000000000000000000000004152434850524f42"
    },
    {
        "case": "qwen3moe-query-key-norm-routing",
        "architecture": "qwen3moe-query-key-norm-routing",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-softmax-top-k",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [
            "qwen3moe",
            "qwen35moe",
            "qwen4exp"
        ],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "2b03010100000400000000000001000000000000000000004152434850524f42"
    },
    {
        "case": "glm4-moe-shared-routing",
        "architecture": "glm4-moe-shared-routing",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-sigmoid-shared",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [
            "glm4moelite"
        ],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "2c01010100000605000000000002000000000000000000004152434850524f42"
    },
    {
        "case": "olmo3-sliding-pattern",
        "architecture": "olmo3-sliding-pattern",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm-projection",
            "normalization": "rms-norm",
            "residual_form": "post-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "sliding-window-pattern",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "2d00010500040000040000000003000000000000000000004152434850524f42"
    },
    {
        "case": "exaone4-post-norm",
        "architecture": "exaone4-post-norm",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [
            "exaone4"
        ],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "2e01010100040000000000000004000000000000000000004152434850524f42"
    },
    {
        "case": "exaone4-sliding-pattern",
        "architecture": "exaone4-sliding-pattern",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "rms-norm",
            "normalization": "rms-norm",
            "residual_form": "post-norm",
            "feed_forward": "gated-silu",
            "rotary": "default",
            "mask": "sliding-window-pattern",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "2f00010100040000040000000005000000000000000000004152434850524f42"
    },
    {
        "case": "starcoder2-gelu-tanh",
        "architecture": "starcoder2-gelu-tanh",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mlp-gelu-tanh",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "3000010002000700000000000200000000000000000000004152434850524f42"
    },
    {
        "case": "starcoder2-sliding-window",
        "architecture": "starcoder2-sliding-window",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mlp-gelu-tanh",
            "rotary": "default",
            "mask": "sliding-window",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "3100010002000700010000000201000000000000000000004152434850524f42"
    },
    {
        "case": "gpt-bigcode-gelu-tanh",
        "architecture": "gpt-bigcode-gelu-tanh",
        "axes": {
            "attention_shape": "multi-query",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mlp-gelu-tanh",
            "rotary": "learned-absolute",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "3200020002000708000000000202000000000000000000004152434850524f42"
    },
    {
        "case": "cohere2-sliding-pattern",
        "architecture": "cohere2-sliding-pattern",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm-without-bias",
            "residual_form": "parallel-block",
            "feed_forward": "gated-silu",
            "rotary": "interleaved-local-only",
            "mask": "sliding-window-pattern",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "scaled",
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "330001000303000b040000010003000000000000000000004152434850524f42"
    },
    {
        "case": "gemma2-sliding-pattern",
        "architecture": "gemma2-sliding-pattern",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm-unit-offset",
            "residual_form": "sandwich-norm",
            "feed_forward": "gated-gelu",
            "rotary": "default",
            "mask": "sliding-window-pattern",
            "attention_logits": "soft-cap",
            "attention_scale": "inverse-sqrt-query-scalar",
            "logit_policy": "tanh-soft-cap",
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "3400010001020100040102020004000000000000000000004152434850524f42"
    },
    {
        "case": "gpt-oss-sliding-pattern",
        "architecture": "gpt-oss-sliding-pattern",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-softmax-top-k",
            "rotary": "yarn",
            "mask": "sliding-window-pattern",
            "attention_logits": "sink",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "3500010000000403040200000205000000000000000000004152434850524f42"
    },
    {
        "case": "dbrx-layernorm-routing",
        "architecture": "dbrx-layernorm-routing",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm-without-bias",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-softmax-top-k",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [
            "dbrx"
        ],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "3601010003000400000000000000000000000000000000004152434850524f42"
    },
    {
        "case": "nemotron-unit-offset-norm",
        "architecture": "nemotron-unit-offset-norm",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm-unit-offset",
            "residual_form": "pre-norm",
            "feed_forward": "mlp-squared-relu",
            "rotary": "default",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [
            "nemotron"
        ],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "3701010004000300000000000001000000000000000000004152434850524f42"
    },
    {
        "case": "nemotron-unit-offset-partial-rotary",
        "architecture": "nemotron-unit-offset-partial-rotary",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm-unit-offset",
            "residual_form": "pre-norm",
            "feed_forward": "mlp-squared-relu",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "3800010004000305000000000002000000000000000000004152434850524f42"
    },
    {
        "case": "partial-rotary-projection-bias",
        "architecture": "partial-rotary-projection-bias",
        "axes": {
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
            "projection_bias": "query-key-value",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "3900010000000005000000000103000000000000000000004152434850524f42"
    },
    {
        "case": "falcon-parallel-split-norm",
        "architecture": "falcon-parallel-split-norm",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "layer-norm",
            "residual_form": "parallel-block-split-norm",
            "feed_forward": "mlp-gelu",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "all",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [
            "falcon"
        ],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "3a01010002060205000000000204000000000000000000004152434850524f42"
    },
    {
        "case": "glm4v-sandwich-norm",
        "architecture": "glm4v-sandwich-norm",
        "axes": {
            "attention_shape": "grouped-query",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "sandwich-norm",
            "feed_forward": "gated-silu",
            "rotary": "partial",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "query-key-value",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [
            "glmocr"
        ],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "3b01010000020005000000000105000000000000000000004152434850524f42"
    },
    {
        "case": "deepseek-latent-attention-interleaved",
        "architecture": "deepseek-latent-attention-interleaved",
        "axes": {
            "attention_shape": "multi-head-latent",
            "head_norm": "absent",
            "normalization": "rms-norm",
            "residual_form": "pre-norm",
            "feed_forward": "mixture-sigmoid-shared",
            "rotary": "yarn-interleaved",
            "mask": "causal",
            "attention_logits": "plain",
            "attention_scale": "inverse-sqrt-head",
            "logit_policy": "plain",
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "3c0003000000060c000000000000000000000000000000004152434850524f42"
    },
    {
        "case": "encoding-f16",
        "architecture": "llama-grouped-query",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "f16"
        },
        "catalog_families": [
            "llama",
            "exaone",
            "solar",
            "mllama",
            "laguna",
            "muse-glimmer"
        ],
        "checkpoint_encoding": "f16",
        "checkpoint_file_type": "F16",
        "identity": "3d06010000000000000000000000000000000000000000004152434850524f42"
    },
    {
        "case": "encoding-bf16",
        "architecture": "llama-grouped-query",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "bf16"
        },
        "catalog_families": [
            "llama",
            "exaone",
            "solar",
            "mllama",
            "laguna",
            "muse-glimmer"
        ],
        "checkpoint_encoding": "bf16",
        "checkpoint_file_type": "BF16",
        "identity": "3e06010000000000000000000001000000000000000000004152434850524f42"
    },
    {
        "case": "encoding-q8-0",
        "architecture": "llama-grouped-query",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q8-0"
        },
        "catalog_families": [
            "llama",
            "exaone",
            "solar",
            "mllama",
            "laguna",
            "muse-glimmer"
        ],
        "checkpoint_encoding": "q8-0",
        "checkpoint_file_type": "Q8_0",
        "identity": "3f06010000000000000000000002000000000000000000004152434850524f42"
    },
    {
        "case": "encoding-q4-0",
        "architecture": "llama-grouped-query",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-0"
        },
        "catalog_families": [
            "llama",
            "exaone",
            "solar",
            "mllama",
            "laguna",
            "muse-glimmer"
        ],
        "checkpoint_encoding": "q4-0",
        "checkpoint_file_type": "Q4_0",
        "identity": "4006010000000000000000000003000000000000000000004152434850524f42"
    },
    {
        "case": "encoding-q4-k-m",
        "architecture": "llama-grouped-query",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "q4-k-m"
        },
        "catalog_families": [
            "llama",
            "exaone",
            "solar",
            "mllama",
            "laguna",
            "muse-glimmer"
        ],
        "checkpoint_encoding": "q4-k-m",
        "checkpoint_file_type": "Q4_K_M",
        "identity": "4106010000000000000000000004000000000000000000004152434850524f42"
    },
    {
        "case": "encoding-mxfp4",
        "architecture": "llama-grouped-query",
        "axes": {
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
            "projection_bias": "absent",
            "checkpoint_encoding": "mxfp4"
        },
        "catalog_families": [
            "llama",
            "exaone",
            "solar",
            "mllama",
            "laguna",
            "muse-glimmer"
        ],
        "checkpoint_encoding": "mxfp4",
        "checkpoint_file_type": "MXFP4",
        "identity": "4206010000000000000000000005000000000000000000004152434850524f42"
    }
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
        "qwen3moe-query-key-norm-routing"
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


def _impl(source, name):
    """The body of `impl <name>` in the model source."""
    marker = f'\nimpl {name} {{\n'
    start = source.index(marker) + len(marker)
    return source[start:source.index('\n}\n', start)]


def _enum(source, name):
    """The variants of one axis enum in `ALL` order, each with its label."""
    block = _impl(source, name)
    listing = re.search(r'pub const ALL: \[Self; (\d+)\] =\s*\[(.*?)\];',
                        block, re.S)
    variants = re.findall(r'Self::(\w+)', listing.group(2))
    if len(variants) != int(listing.group(1)):
        raise ValueError(f'{name} declares another count of values')
    body = re.search(
        r"pub const fn label\(self\) -> &'static str \{(.*?)\n    \}",
        block, re.S)
    labels = dict(re.findall(r'Self::(\w+) => "([^"]*)"', body.group(1)))
    return [(variant, labels[variant]) for variant in variants]


def _arms(block, method):
    """The string each variant maps to in one `const fn` of an axis enum."""
    body = re.search(
        rf"pub const fn {method}\(self\) -> &'static str \{{(.*?)\n    \}}",
        block, re.S)
    return dict(re.findall(r'Self::(\w+) => "([^"]*)"', body.group(1)))


def _codes(block):
    """The number each variant maps to in the `code` method of an axis enum.

    The identity record carries these numbers, and an axis enum holds the
    number of a value fixed as the enum gains values, so the number a variant
    carries stands apart from the place it holds in `ALL`.
    """
    body = re.search(
        r'pub const fn code\(self\) -> u8 \{(.*?)\n    \}', block, re.S)
    return {variant: int(value) for variant, value
            in re.findall(r'Self::(\w+) => (\d+),', body.group(1))}


def identity(index, families, codes, encoding_code):
    """The identity record a case publishes, spelled in hexadecimal.

    Byte 0 holds the case index, byte 1 the catalog family count, bytes 2..13
    the eleven axis codes, byte 13 the checkpoint encoding code, and the
    trailing eight bytes a fixed architecture marker.
    """
    record = bytearray(IDENTITY_BYTES)
    record[0] = index
    record[1] = min(families, 0xff)
    record[2:2 + len(codes)] = bytes(codes)
    record[2 + len(codes)] = encoding_code
    record[24:] = b'ARCHPROB'
    return record.hex()


def derive():
    """Read the axis tables, the case list and the name prefixes from the
    model source, in the run order `model::cases()` produces."""
    source = MODEL.read_text()
    struct = re.search(r'pub struct Architecture \{(.*?)\n\}', source, re.S)
    fields = re.findall(r'pub (\w+): ([A-Za-z0-9_]+),', struct.group(1))
    names = re.findall(r'"([^"]+)"', re.search(
        r'pub const AXIS_NAMES: \[&str; \d+\] = \[(.*?)\];',
        source, re.S).group(1))
    encoding_axis = re.search(
        r'pub const ENCODING_AXIS_NAME: &str = "([^"]+)";', source).group(1)
    if len(fields) != len(names):
        raise ValueError('the axis names and the struct fields disagree')
    enums = {field: _enum(source, kind) for field, kind in fields}
    axis_codes = {field: _codes(_impl(source, kind)) for field, kind in fields}
    encodings = _enum(source, 'CheckpointEncoding')
    encoding_codes = _codes(_impl(source, 'CheckpointEncoding'))
    axes = {axis: [label for _variant, label in enums[field]]
            for axis, (field, _kind) in zip(names, fields)}
    axes[encoding_axis] = [label for _variant, label in encodings]
    block = _impl(source, 'CheckpointEncoding')
    file_types = _arms(block, 'file_type')
    case_names = _arms(block, 'case_name')
    table = re.search(
        r'pub const ARCHITECTURES: \[Architecture; (\d+)\] = \[(.*?)\n\];',
        source, re.S)
    entries = re.findall(r'    Architecture \{(.*?)\n    \},',
                         table.group(2), re.S)
    if len(entries) != int(table.group(1)):
        raise ValueError('the architecture table declares another length')
    architectures = []
    for entry in entries:
        values = {}
        codes = []
        for axis, (field, _kind) in zip(names, fields):
            variant = re.search(rf'\n        {field}: \w+::(\w+),',
                                entry).group(1)
            values[axis] = dict(enums[field])[variant]
            codes.append(axis_codes[field][variant])
        architectures.append({
            'name': re.search(r'\n        name: "([^"]+)",', entry).group(1),
            'axes': values,
            'codes': codes,
            'catalog_families': re.findall(r'"([^"]+)"', re.search(
                r'catalog_families: &\[(.*?)\]', entry, re.S).group(1)),
        })
    pairs = [(architecture, encodings[index % len(encodings)])
             for index, architecture in enumerate(architectures)]
    pairs += [(architectures[0], encoding) for encoding in encodings]
    cases = []
    for index, (architecture, (variant, label)) in enumerate(pairs):
        values = dict(architecture['axes'])
        values[encoding_axis] = label
        code = encoding_codes[variant]
        cases.append({
            'case': (architecture['name'] if index < len(architectures)
                     else case_names[variant]),
            'architecture': architecture['name'],
            'axes': values,
            'catalog_families': architecture['catalog_families'],
            'checkpoint_encoding': label,
            'checkpoint_file_type': file_types[variant],
            'identity': identity(index, len(architecture['catalog_families']),
                                 architecture['codes'], code),
        })
    prefixes = [list(pair) for pair in re.findall(
        r'\("([^"]+)", "([^"]+)"\)', re.search(
            r'pub const CATALOG_NAME_PREFIXES: \[\(&str, &str\); \d+\] = '
            r'\[(.*?)\n\];', source, re.S).group(1))]
    return axes, cases, prefixes


def confirm_source():
    """Hold the tables above to what the model source declares today."""
    axes, cases, prefixes = derive()
    if axes != AXES:
        raise ValueError(f'model.rs declares other axes: {axes}')
    if cases != CASES:
        raise ValueError(f'model.rs declares other cases: {cases}')
    if prefixes != NAME_PREFIXES:
        raise ValueError(f'model.rs declares other prefixes: {prefixes}')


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
    for case in CASES:
        for value in case['catalog_families']:
            by_family.setdefault(value, case['architecture'])
    groups = {}
    unresolved = []
    for model in catalog['models']:
        name = by_family.get(family.get(model))
        if name is None:
            name = next((target for prefix, target in NAME_PREFIXES
                         if model.startswith(prefix)), None)
        if name is None:
            unresolved.append(model)
            continue
        entry = groups.setdefault(name, {'models': [], 'families': set()})
        entry['models'].append(model)
        if model in family:
            entry['families'].add(family[model])
    if unresolved:
        raise ValueError(f'catalog models reach no architecture: {unresolved}')
    return {name: {'model_count': len(entry['models']),
                   'families': sorted(entry['families']),
                   'models': entry['models']}
            for name, entry in sorted(groups.items())}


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


def hexadecimal(row, field, length):
    """One hexadecimal byte record a row carries, at its pinned length."""
    value = row.get(field)
    if not isinstance(value, str) or len(value) != length * 2:
        raise ValueError(
            f'{row.get("case")} carries a {field} of another length: {value}')
    try:
        return bytes.fromhex(value)
    except ValueError as error:
        raise ValueError(
            f'{row.get("case")} carries a {field} outside hexadecimal'
        ) from error


def confirm_receipt(row, case):
    """The case publishes its receipt, and the receipt carries the identity,
    the checkpoint digest and the leading bytes of the packed stream."""
    for field in ('identity_published', 'receipt_published'):
        if row.get(field) is not True:
            raise ValueError(f'{case["case"]} leaves no receipt: {row}')
    if row.get('identity') != case['identity']:
        raise ValueError(
            f'{case["case"]} carries identity {row.get("identity")} against '
            f'{case["identity"]}')
    receipt = hexadecimal(row, 'receipt', RECEIPT_BYTES)
    digest = hexadecimal(row, 'checkpoint_digest', DIGEST_BYTES)
    if receipt[:IDENTITY_BYTES].hex() != case['identity']:
        raise ValueError(f'{case["case"]} publishes another identity')
    start = IDENTITY_BYTES + DIGEST_BYTES
    if receipt[IDENTITY_BYTES:start] != digest:
        raise ValueError(f'{case["case"]} publishes another digest')
    encoded = row.get('encoded_bytes')
    if not isinstance(encoded, int) or encoded < WITNESS_BYTES:
        raise ValueError(
            f'{case["case"]} encodes {encoded} bytes, under one witness')
    if not any(receipt[start:]):
        raise ValueError(f'{case["case"]} publishes an empty witness')


def confirm_logits(row, case):
    """The recorded logits stay finite, land inside the recorded bound, and
    select the token the software model selects."""
    observed = row.get('logits')
    expected = row.get('model_logits')
    tolerance = row.get('tolerance')
    if not isinstance(observed, list) or not isinstance(expected, list):
        raise ValueError(f'{case["case"]} records no logit pair')
    if len(observed) != len(expected) or not observed:
        raise ValueError(f'{case["case"]} records logit vectors of two widths')
    if not isinstance(tolerance, (int, float)) or tolerance <= 0:
        raise ValueError(f'{case["case"]} records no agreement bound')
    for value in observed + expected:
        if not isinstance(value, (int, float)) or value != value or abs(
                value) == float('inf'):
            raise ValueError(f'{case["case"]} records a nonfinite logit')
    peak = max(abs(value) for value in expected)
    difference = max(abs(left - right)
                     for left, right in zip(observed, expected))
    bound = tolerance * (1.0 + peak)
    if difference > bound:
        raise ValueError(
            f'{case["case"]} reads {difference} against a bound of {bound}')
    recorded = row.get('max_absolute_difference')
    if not isinstance(recorded, (int, float)) or abs(
            recorded - difference) > 1e-5 * (1.0 + peak):
        raise ValueError(
            f'{case["case"]} records {recorded} against {difference}')
    if observed.index(max(observed)) != expected.index(max(expected)):
        raise ValueError(f'{case["case"]} selects another token')
    if row.get('matches_model') is not True:
        raise ValueError(f'{case["case"]} misses its software model: {row}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-architectures.json')
    parser.add_argument('--binary', type=Path,
                        help='The probe executable, hashed into the evidence')
    args = parser.parse_args()
    confirm_source()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    seen = {}
    for row in rows:
        if row['case'] in seen:
            raise ValueError(f'duplicate case {row["case"]}')
        seen[row['case']] = row
    extra = sorted(set(seen) - {case['case'] for case in CASES})
    if extra:
        raise ValueError(f'the run carries cases the table omits: {extra}')
    ordered = []
    for index, case in enumerate(CASES):
        row = seen.get(case['case'])
        if row is None:
            raise ValueError(f'{case["case"]} is missing from the run')
        if row.get('index') != index:
            raise ValueError(
                f'{case["case"]} carries index {row.get("index")}')
        if row.get('architecture') != case['architecture']:
            raise ValueError(
                f'{case["case"]} runs {row.get("architecture")} against '
                f'{case["architecture"]}')
        if row.get('axes') != case['axes']:
            raise ValueError(
                f'{case["case"]} carries unexpected axes: {row.get("axes")}')
        for field in ('checkpoint_encoding', 'checkpoint_file_type',
                      'catalog_families'):
            if row.get(field) != case[field]:
                raise ValueError(
                    f'{case["case"]} carries {field} {row.get(field)} against '
                    f'{case[field]}')
        if row['axes'][ENCODING_AXIS] != row['checkpoint_encoding']:
            raise ValueError(f'{case["case"]} names two encodings')
        confirm_receipt(row, case)
        confirm_logits(row, case)
        ordered.append(row)
    _reached, missing = coverage(ordered)
    if missing:
        raise ValueError(f'the run leaves axis values untouched: {missing}')
    groups = grouping()
    uncovered = sorted(
        set(groups) - {case['architecture'] for case in CASES})
    if uncovered:
        raise ValueError(
            f'grouped architectures absent from the run: {uncovered}')
    architectures = sorted({case['architecture'] for case in CASES})
    evidence = {
        'scope': 'Every decoder architecture and every checkpoint encoding '
                 'the crate covers, each decoded end to end on RNGD from a '
                 'tiny synthetic checkpoint and compared against an '
                 'independent software model',
        'architectures_verified': True,
        'architectures': len(architectures),
        'cases_run': len(CASES),
        'checkpoint_encodings': AXES[ENCODING_AXIS],
        'axis_values': sum(len(values) for axis, values in AXES.items()
                           if axis != ENCODING_AXIS),
        'encoding_axis_values': len(AXES[ENCODING_AXIS]),
        'total_axis_values': sum(len(values) for values in AXES.values()),
        'architecture_axes': {axis: values for axis, values in AXES.items()
                              if axis != ENCODING_AXIS},
        'axes': AXES,
        'catalog_models': sum(entry['model_count']
                              for entry in groups.values()),
        'catalog_grouping': groups,
        'method': 'One session decodes a three-token prompt through two '
                  'decoder blocks for each case. Linear projections run on '
                  'the DPE through matvec_large; normalization, activation, '
                  'softmax, routing and residual arithmetic run on the '
                  'floating-point cluster through direct vector tasks. Each '
                  'case publishes a 256-byte receipt to caller-owned DRAM '
                  'through a native Tensor DMA task and reads it back before '
                  'decoding. The receipt carries the 32-byte architecture '
                  'identity, the 32-byte digest of the packed checkpoint '
                  'stream, and 192 witness bytes from the head of that '
                  'stream, so the chip holds the encoded checkpoint that ran.',
        'agreement': 'Each case matches when its receipt returns unchanged '
                     'and carries the identity and the checkpoint digest the '
                     'row records, its logits stay finite, its peak absolute '
                     'difference from the software model stays within the '
                     'BF16 pipeline bound the row records, and both logit '
                     'vectors select the same token.',
        'implementation': 'src/arch/furiosa/rngd/model.rs',
        'checkpoints': 'src/arch/furiosa/rngd/tensor.rs',
        'decoder': 'src/arch/furiosa/rngd/decoder.rs',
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
                      'architectures': len(architectures),
                      'catalog_models': evidence['catalog_models']}))


if __name__ == '__main__':
    main()
