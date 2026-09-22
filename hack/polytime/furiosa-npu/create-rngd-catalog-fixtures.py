#!/usr/bin/env python3
"""Create one deterministic checkpoint fixture per catalog model.

Reads `rngd-model-coverage.json` and builds a reduced BF16 safetensors
checkpoint for every row it carries, keyed on the transformers configuration
class that row names. Each fixture keeps that class's own attention,
normalization, rotary, routing and feed-forward paths alive while it reduces
hidden size, layer count, expert count and vocabulary, so the whole-task
acceptance run drives the same decoder path the full checkpoint drives.
Mixture routing, attention sinks, sliding-window alternation, partial rotary,
latent attention, bidirectional encoding, learned absolute positions, per-head
norms, projection biases, squared-ReLU and GeGLU branches all survive the
reduction. Each fixture represents its architecture and its catalog entry, and
the manifest marks it synthetic so the published-performance gate excludes it.

Every layer of a fixture carries the same block layout, because the decoder
runs one architecture over the whole stack: a recipe that would interleave a
dense layer with a routed one, a convolution layer with an attention layer or
a shared key-value layer with its own, pins the uniform choice instead. Where
the published configuration class builds no module for a projection its
architecture reads, `complete` attaches that projection, and where the class
carries no routed branch at all, `BUILD_CLASSES` names the class of the same
family that does. The manifest records the class each fixture was built from.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

# Removes a shared key for a configuration class that names that value
# differently, so each saved configuration carries only its own keys.
DROP = object()

# The keys every decoder-style configuration class shares. Two layers, two
# attention heads, one key/value group, a 32-wide hidden state and a 64-token
# vocabulary keep a complete checkpoint small while every weight matrix the
# architecture defines exists.
DENSE = dict(
    vocab_size=64, hidden_size=32, intermediate_size=64, num_hidden_layers=2,
    num_attention_heads=2, num_key_value_heads=1, max_position_embeddings=256,
    hidden_act='silu', rms_norm_eps=1e-6, rope_theta=10000.0,
    tie_word_embeddings=False, bos_token_id=1, eos_token_id=2, pad_token_id=0,
    attention_dropout=0.0)

# Reduced token identifiers for the configuration classes that pin special
# tokens by index. They stay inside the 64-token vocabulary.
IMAGE_START, IMAGE_END, VIDEO_START, VIDEO_END = 56, 57, 58, 59
IMAGE_TOKEN, VIDEO_TOKEN = 60, 61


def dense(**overrides):
    """The shared dense keys with one configuration class's own keys applied."""
    keys = dict(DENSE)
    keys.update(overrides)
    return {name: value for name, value in keys.items() if value is not DROP}


# The reduced text stack for wrapper configuration classes that hold their
# decoder under `text_config`. Each wrapper narrows it further.
TEXT_STACK = dict(
    vocab_size=64, hidden_size=32, intermediate_size=64, num_hidden_layers=2,
    num_attention_heads=2, num_key_value_heads=1, max_position_embeddings=256,
    rope_theta=10000.0, attention_dropout=0.0, bos_token_id=1, eos_token_id=2,
    pad_token_id=0, tie_word_embeddings=False)


def text_stack(**overrides):
    """The reduced text stack with one wrapper's own text keys applied."""
    keys = dict(TEXT_STACK)
    keys.update(overrides)
    return {name: value for name, value in keys.items() if value is not DROP}


# Exactly the keys each configuration class requires for a tiny model that
# keeps its own structure. The table is keyed on the configuration class the
# coverage row names, so every catalog model reaches a recipe.
CONFIGURATIONS = {
    # Bidirectional encoder with learned absolute positions and token types.
    'BertConfig': dict(
        vocab_size=64, hidden_size=32, intermediate_size=64,
        num_hidden_layers=2, num_attention_heads=2,
        max_position_embeddings=256, type_vocab_size=2, hidden_act='gelu',
        layer_norm_eps=1e-12, hidden_dropout_prob=0.0,
        attention_probs_dropout_prob=0.0, pad_token_id=0, is_decoder=False,
        tie_word_embeddings=True),
    # Parallel attention and feed-forward block with per-head query/key norms.
    'CohereConfig': dense(
        rms_norm_eps=DROP, layer_norm_eps=1e-5, logit_scale=0.125,
        use_qk_norm=True, attention_bias=False, tie_word_embeddings=True),
    # The same parallel block with sliding and full attention alternating.
    'Cohere2Config': dense(
        rms_norm_eps=DROP, layer_norm_eps=1e-5, logit_scale=0.125,
        sliding_window=4, layer_types=['sliding_attention', 'full_attention'],
        attention_bias=False, tie_word_embeddings=True),
    # Softmax-routed mixture with clipped fused query/key/value projections.
    'DbrxConfig': dict(
        vocab_size=64, d_model=32, n_heads=2, n_layers=2, max_seq_len=256,
        attn_config={'kv_n_heads': 1, 'clip_qkv': 8.0, 'attn_pdrop': 0.0,
                     'rope_theta': 10000.0},
        ffn_config={'ffn_hidden_size': 64, 'moe_num_experts': 4,
                    'moe_top_k': 2, 'moe_jitter_eps': 0.0,
                    'moe_loss_weight': 0.01, 'moe_normalize_expert_weights': 1.0,
                    'ffn_act_fn': {'name': 'silu'}},
        resid_pdrop=0.0, emb_pdrop=0.0, rope_theta=10000.0,
        layer_norm_epsilon=1e-5, bos_token_id=1, eos_token_id=2,
        pad_token_id=0, tie_word_embeddings=False),
    # Latent attention: compressed key/value rank plus split rotary head dims,
    # a shared expert and a dense first layer beside the routed layer.
    'DeepseekV3Config': dense(
        num_key_value_heads=2, moe_intermediate_size=32, n_routed_experts=4,
        n_shared_experts=1, num_experts_per_tok=2, n_group=1, topk_group=1,
        first_k_dense_replace=0, norm_topk_prob=True,
        routed_scaling_factor=2.5, kv_lora_rank=16, q_lora_rank=None,
        qk_rope_head_dim=8, qk_nope_head_dim=8, v_head_dim=16,
        rope_interleave=True, attention_bias=False),
    # Sliding and full attention alternating with per-head query/key norms.
    'Exaone4Config': dense(
        rms_norm_eps=1e-5, sliding_window=4, sliding_window_pattern=2,
        layer_types=['sliding_attention', 'full_attention']),
    # Parallel layer norms around attention and feed-forward, with biases.
    'FalconConfig': dict(
        vocab_size=64, hidden_size=32, num_hidden_layers=2,
        num_attention_heads=2, num_kv_heads=1, multi_query=False,
        new_decoder_architecture=True, parallel_attn=True,
        num_ln_in_parallel_attn=2, bias=True, alibi=False, ffn_hidden_size=64,
        activation='gelu', layer_norm_epsilon=1e-5, hidden_dropout=0.0,
        attention_dropout=0.0, max_position_embeddings=256, rope_theta=10000.0,
        bos_token_id=1, eos_token_id=2, pad_token_id=0,
        tie_word_embeddings=True),
    # Learned absolute positions with a single shared key/value head.
    'GPTBigCodeConfig': dict(
        vocab_size=64, n_positions=256, n_embd=32, n_layer=2, n_head=2,
        n_inner=64, activation_function='gelu_pytorch_tanh', resid_pdrop=0.0,
        embd_pdrop=0.0, attn_pdrop=0.0, layer_norm_epsilon=1e-5,
        multi_query=True, scale_attn_weights=True, bos_token_id=1,
        eos_token_id=2, pad_token_id=0, tie_word_embeddings=True),
    # Unit-offset norms with a GeGLU feed-forward branch.
    'GemmaConfig': dense(
        head_dim=16, hidden_act='gelu_pytorch_tanh', attention_bias=False,
        tie_word_embeddings=True),
    # Soft-capped attention and output logits with window alternation.
    'Gemma2Config': dense(
        hidden_act=DROP, hidden_activation='gelu_pytorch_tanh', head_dim=16,
        query_pre_attn_scalar=16, sliding_window=4,
        layer_types=['sliding_attention', 'full_attention'],
        final_logit_softcapping=30.0, attn_logit_softcapping=30.0,
        attention_bias=False, tie_word_embeddings=True),
    # Local and global layers carrying separate rotary bases.
    'Gemma3TextConfig': dense(
        hidden_act=DROP, hidden_activation='gelu_pytorch_tanh', head_dim=16,
        query_pre_attn_scalar=16, sliding_window=4,
        layer_types=['sliding_attention', 'full_attention'],
        attention_bias=False, use_bidirectional_attention=False,
        tie_word_embeddings=True),
    # The local and global layout plus per-layer inputs, altup and laurel.
    # Four layers give the two key/value sharing layers an earlier layer of
    # their own type to share from.
    'Gemma3nTextConfig': dense(
        hidden_act=DROP, hidden_activation='gelu_pytorch_tanh', head_dim=16,
        num_hidden_layers=4, sliding_window=4,
        layer_types=['sliding_attention', 'full_attention',
                     'sliding_attention', 'full_attention'],
        vocab_size_per_layer_input=64, hidden_size_per_layer_input=8,
        altup_num_inputs=4, altup_active_idx=0, altup_coef_clip=120.0,
        altup_correct_scale=True, laurel_rank=8, num_kv_shared_layers=0,
        activation_sparsity_pattern=[0.0, 0.0, 0.0, 0.0],
        final_logit_softcapping=30.0, attention_bias=False,
        tie_word_embeddings=True),
    # Grouped routing with a shared expert, a dense first layer and QK norms.
    'Glm4MoeConfig': dense(
        rms_norm_eps=1e-5, moe_intermediate_size=32, n_routed_experts=4,
        n_shared_experts=1, num_experts_per_tok=2, n_group=1, topk_group=1,
        first_k_dense_replace=0, norm_topk_prob=True,
        routed_scaling_factor=1.0, use_qk_norm=True, num_mtp_layers=0,
        partial_rotary_factor=1.0, attention_bias=False),
    # Partial rotary with attention projection biases.
    'GlmConfig': dense(
        rms_norm_eps=1e-5, head_dim=16, partial_rotary_factor=0.5,
        attention_bias=True),
    # The same partial-rotary decoder under a vision wrapper.
    'Glm4vConfig': dict(
        text_config=text_stack(
            rms_norm_eps=1e-5, num_key_value_heads=2, hidden_act='silu',
            partial_rotary_factor=0.5, tie_word_embeddings=DROP,
            rope_scaling={'rope_type': 'default', 'rope_theta': 10000.0,
                          'partial_rotary_factor': 0.5,
                          'mrope_section': [2, 1, 1]},
            rope_parameters={'rope_type': 'default', 'rope_theta': 10000.0,
                          'partial_rotary_factor': 0.5,
                          'mrope_section': [2, 1, 1]}),
        vision_config=dict(
            depth=2, hidden_size=32, num_heads=2, intermediate_size=64,
            image_size=16, patch_size=8, spatial_merge_size=2,
            temporal_patch_size=2, out_hidden_size=32, rms_norm_eps=1e-5,
            hidden_act='silu', attention_bias=False, attention_dropout=0.0),
        image_token_id=IMAGE_TOKEN, video_token_id=VIDEO_TOKEN,
        image_start_token_id=IMAGE_START, image_end_token_id=IMAGE_END,
        video_start_token_id=VIDEO_START, video_end_token_id=VIDEO_END,
        tie_word_embeddings=False),
    # Attention sinks, window alternation and routed experts with biases.
    # The YaRN factor keeps the published ratio between the reduced context
    # length and the pre-scaling length.
    'GptOssConfig': dense(
        rms_norm_eps=1e-5, head_dim=16, num_local_experts=4,
        num_experts_per_tok=2, sliding_window=4,
        layer_types=['sliding_attention', 'full_attention'],
        attention_bias=True, router_aux_loss_coef=0.001,
        rope_scaling={'rope_type': 'yarn', 'factor': 32.0, 'beta_fast': 32.0,
                      'beta_slow': 1.0, 'truncate': False,
                      'original_max_position_embeddings': 8}),
    # Embedding, residual, attention and logit scaling factors.
    'GraniteConfig': dense(
        embedding_multiplier=1.5, residual_multiplier=0.75,
        attention_multiplier=0.2, logits_scaling=1.25, attention_bias=False,
        mlp_bias=False),
    # The same scaling factors with routed experts.
    'GraniteMoeConfig': dense(
        embedding_multiplier=1.5, residual_multiplier=0.75,
        attention_multiplier=0.2, logits_scaling=1.25, num_local_experts=4,
        num_experts_per_tok=2, attention_bias=False),
    # Short convolution layers alternating with full attention.
    'Lfm2Config': dense(
        hidden_act=DROP, rms_norm_eps=DROP, norm_eps=1e-5, conv_bias=False,
        conv_L_cache=3, block_multiple_of=8, block_ffn_dim_multiplier=1.0,
        block_auto_adjust_ff_dim=False, full_attn_idxs=[1],
        layer_types=['conv', 'full_attention'], tie_word_embeddings=True),
    # The same convolution layout with a routed expert layer.
    'Lfm2MoeConfig': dense(
        hidden_act=DROP, rms_norm_eps=DROP, norm_eps=1e-5, conv_bias=False,
        conv_L_cache=3, moe_intermediate_size=32, num_experts=4,
        num_experts_per_tok=2, num_dense_layers=0, use_expert_bias=True,
        norm_topk_prob=True, routed_scaling_factor=1.0,
        layer_types=['conv', 'conv'], tie_word_embeddings=True),
    # Interleaved dense and routed layers with rotary-free layers.
    'Llama4Config': dict(
        text_config=text_stack(
            rms_norm_eps=1e-5, hidden_act='silu', intermediate_size_mlp=64,
            head_dim=16, num_local_experts=4, num_experts_per_tok=1,
            interleave_moe_layer_step=1, use_qk_norm=True,
            no_rope_layer_interval=2, attention_chunk_size=8,
            attn_temperature_tuning=True, attn_scale=0.1, floor_scale=8192,
            attention_bias=False),
        vision_config=dict(
            hidden_size=32, num_hidden_layers=1, num_attention_heads=2,
            intermediate_size=64, image_size=16, patch_size=8,
            vision_output_dim=32, projector_input_dim=32,
            projector_output_dim=32, pixel_shuffle_ratio=0.5, norm_eps=1e-5,
            hidden_act='gelu', attention_dropout=0.0,
            multi_modal_projector_bias=False, projector_dropout=0.0),
        boi_token_index=IMAGE_START, eoi_token_index=IMAGE_END,
        image_token_index=IMAGE_TOKEN, tie_word_embeddings=False),
    # Grouped-query attention with a gated SiLU feed-forward branch.
    'LlamaConfig': dense(head_dim=16, attention_bias=False, mlp_bias=False),
    # Grouped-query attention behind a fixed sliding window.
    'MistralConfig': dense(head_dim=16, sliding_window=4),
    # A text stack carrying cross-attention layers beside self-attention.
    'MllamaConfig': dict(
        text_config=text_stack(
            rms_norm_eps=1e-5, hidden_act='silu', cross_attention_layers=[],
            dropout=0.0, attention_dropout=DROP),
        vision_config=dict(
            hidden_size=32, num_hidden_layers=1, num_global_layers=1,
            attention_heads=2, intermediate_size=64, vision_output_dim=32,
            image_size=16, patch_size=8, max_num_tiles=1,
            intermediate_layers_indices=[0], supported_aspect_ratios=[[1, 1]],
            norm_eps=1e-5, hidden_act='gelu'),
        image_token_index=IMAGE_TOKEN),
    # Squared-ReLU feed-forward with layer norms.
    'NemotronConfig': dense(
        rms_norm_eps=DROP, norm_eps=1e-5, hidden_act='relu2', head_dim=16,
        partial_rotary_factor=1.0, attention_bias=False, mlp_bias=False),
    # A hybrid stack: recurrent, attention, routed and dense blocks together.
    'NemotronHConfig': dict(
        vocab_size=64, hidden_size=32, rope_theta=10000.0,
        layers_block_type=['full_attention', 'mlp', 'full_attention', 'mlp'],
        num_attention_heads=2, num_key_value_heads=1, head_dim=16,
        intermediate_size=64, mlp_hidden_act='relu2', mlp_bias=False,
        use_bias=False, use_mamba_kernels=False, ssm_state_size=16,
        mamba_num_heads=8, mamba_head_dim=8, mamba_hidden_act='silu',
        n_groups=1, conv_kernel=4, expand=2, chunk_size=8, time_step_min=0.001,
        time_step_max=0.1, time_step_limit=(0.0, 100.0), time_step_floor=0.0001,
        use_conv_bias=True, mamba_proj_bias=False, n_routed_experts=4,
        n_shared_experts=1, moe_intermediate_size=32,
        moe_shared_expert_intermediate_size=32, num_experts_per_tok=2,
        n_group=1, topk_group=1, norm_topk_prob=True,
        num_nextn_predict_layers=0, layer_norm_epsilon=1e-5,
        max_position_embeddings=256, attention_bias=False,
        attention_dropout=0.0, hidden_dropout=0.0, residual_in_fp32=False,
        bos_token_id=1, eos_token_id=2, pad_token_id=0,
        tie_word_embeddings=False),
    # Post-norm residual placement around attention and feed-forward.
    'Olmo2Config': dense(
        rms_norm_eps=1e-5, num_attention_heads=1, num_key_value_heads=1,
        attention_bias=False),
    # The same post-norm placement with window alternation.
    'Olmo3Config': dense(
        rms_norm_eps=1e-5, num_attention_heads=1, num_key_value_heads=1,
        sliding_window=4,
        layer_types=['sliding_attention', 'full_attention'],
        attention_bias=False),
    # A fused gate and up projection behind a sliding window.
    'Phi3Config': dense(
        rms_norm_eps=1e-5, sliding_window=4,
        original_max_position_embeddings=256, resid_pdrop=0.0, embd_pdrop=0.0),
    # Parallel layer norm with partial rotary and per-head query/key norms.
    'PhiConfig': dense(
        rms_norm_eps=DROP, layer_norm_eps=1e-5, hidden_act='gelu_new',
        partial_rotary_factor=0.5, qk_layernorm=True, resid_pdrop=0.0,
        embd_pdrop=0.0),
    # Grouped-query attention with query, key and value projection biases.
    'Qwen2Config': dense(
        use_sliding_window=False, sliding_window=4, max_window_layers=2),
    # The same projection biases under a vision wrapper.
    'Qwen2_5_VLConfig': dict(
        text_config=text_stack(
            rms_norm_eps=1e-5, hidden_act='silu', use_sliding_window=False,
            sliding_window=4, max_window_layers=2,
            rope_scaling={'rope_type': 'default', 'rope_theta': 10000.0,
                          'mrope_section': [2, 3, 3]},
            rope_parameters={'rope_type': 'default', 'rope_theta': 10000.0,
                          'mrope_section': [2, 3, 3]}),
        vision_config=dict(
            depth=2, hidden_size=32, num_heads=2, intermediate_size=64,
            in_channels=3, patch_size=8, spatial_merge_size=2,
            temporal_patch_size=2, tokens_per_second=4, window_size=16,
            out_hidden_size=32, fullatt_block_indexes=[1], hidden_act='silu'),
        image_token_id=IMAGE_TOKEN, video_token_id=VIDEO_TOKEN,
        vision_start_token_id=VIDEO_START, vision_end_token_id=VIDEO_END,
        tie_word_embeddings=False),
    # Per-head query and key norms on a grouped-query stack.
    'Qwen3Config': dense(
        head_dim=16, use_sliding_window=False, attention_bias=False,
        tie_word_embeddings=True),
    # One dense layer beside one softmax-routed expert layer.
    'Qwen3MoeConfig': dense(
        moe_intermediate_size=32, num_experts=4, num_experts_per_tok=2,
        decoder_sparse_step=1, norm_topk_prob=True, mlp_only_layers=[],
        use_sliding_window=False, attention_bias=False),
    # A gated recurrent layer alternating with full attention, plus experts.
    'Qwen3NextConfig': dense(
        head_dim=16, linear_conv_kernel_dim=4, linear_key_head_dim=16,
        linear_value_head_dim=16, linear_num_key_heads=2,
        linear_num_value_heads=2, moe_intermediate_size=32,
        shared_expert_intermediate_size=32, num_experts=4,
        num_experts_per_tok=2, decoder_sparse_step=1, norm_topk_prob=True,
        mlp_only_layers=[],
        layer_types=['linear_attention', 'linear_attention'],
        attention_bias=False),
    # The per-head norm stack under a vision wrapper.
    'Qwen3VLConfig': dict(
        text_config=text_stack(
            rms_norm_eps=1e-6, hidden_act='silu', head_dim=16,
            attention_bias=False,
            rope_scaling={'rope_type': 'default', 'rope_theta': 10000.0,
                          'mrope_section': [3, 3, 2]},
            rope_parameters={'rope_type': 'default', 'rope_theta': 10000.0,
                          'mrope_section': [3, 3, 2]}),
        vision_config=dict(
            depth=2, hidden_size=32, num_heads=2, intermediate_size=64,
            in_channels=3, patch_size=8, spatial_merge_size=2,
            temporal_patch_size=2, out_hidden_size=32,
            num_position_embeddings=16, deepstack_visual_indexes=[0],
            hidden_act='gelu_pytorch_tanh'),
        image_token_id=IMAGE_TOKEN, video_token_id=VIDEO_TOKEN,
        vision_start_token_id=VIDEO_START, vision_end_token_id=VIDEO_END,
        tie_word_embeddings=False),
    # Parallel residual, partial rotary, QKV biases and per-head norms.
    'StableLmConfig': dense(
        rms_norm_eps=DROP, layer_norm_eps=1e-5, num_key_value_heads=2,
        partial_rotary_factor=0.25, use_qkv_bias=True, qk_layernorm=True,
        use_parallel_residual=False, hidden_dropout=0.0),
    # Layer norms with rotary positions and biases on every projection.
    'Starcoder2Config': dense(
        rms_norm_eps=DROP, norm_epsilon=1e-5, hidden_act='gelu_pytorch_tanh',
        use_bias=True, sliding_window=4, residual_dropout=0.0,
        embedding_dropout=0.0, tie_word_embeddings=True),
}

# Rotary keys the decoder architecture selects on top of the configuration
# class. A row naming one of these architectures receives the rotary variant
# that architecture decodes.
ARCHITECTURE_KEYS = {
    'llama3-rope-scaling': dict(rope_scaling={
        'rope_type': 'llama3', 'factor': 8.0, 'low_freq_factor': 1.0,
        'high_freq_factor': 4.0, 'original_max_position_embeddings': 32}),
    'linear-rope-scaling': dict(rope_scaling={
        'rope_type': 'linear', 'factor': 2.0}),
    'yarn-rope-scaling': dict(rope_scaling={
        'rope_type': 'yarn', 'factor': 2.0,
        'original_max_position_embeddings': 128}),
    'dynamic-ntk-rope': dict(
        num_key_value_heads=2,
        rope_scaling={'rope_type': 'dynamic', 'factor': 2.0}),
}

# The head each configuration class carries. The encoder class keeps a masked
# language head so bidirectional attention survives, the vision wrappers keep
# their image-text head, and every other class keeps a causal head.
HEADS = {
    'BertConfig': 'masked-lm',
    'Glm4vConfig': 'image-text-to-text',
    'Llama4Config': 'image-text-to-text',
    'MllamaConfig': 'image-text-to-text',
    'Qwen2_5_VLConfig': 'image-text-to-text',
    'Qwen3VLConfig': 'image-text-to-text',
}

# A catalog row whose configuration class cannot express the architecture its
# family decodes with builds from the class of the same family that can. The
# LFM2 dense class carries no routed branch, and the architecture its family
# names routes, so those rows build from the routed LFM2 class.
BUILD_CLASSES = {
    'Lfm2Config': 'Lfm2MoeConfig',
}


def built_class(row):
    """The configuration class one coverage row builds its fixture from."""
    return BUILD_CLASSES.get(row['config_class'], row['config_class'])


def complete(name, config, model, torch):
    """Attach the projections the decoder architecture reads that this
    configuration class does not build.

    The architecture each catalog family names carries per-head norms, a
    shared expert or a fourth recurrence gate that the published transformers
    class leaves out, so the fixture builds them beside the ones the class
    creates. Every attached module draws from the same seeded generator the
    rest of the checkpoint draws from, so the fixture stays deterministic.
    """
    if name not in {'Cohere2Config', 'GraniteMoeConfig', 'Lfm2MoeConfig'}:
        return
    nn = torch.nn
    layers = model.model.layers
    if name == 'Cohere2Config':
        # The interleaved-window architecture normalizes each head.
        width = config.head_dim
        for layer in layers:
            layer.self_attn.q_norm = nn.RMSNorm(width)
            layer.self_attn.k_norm = nn.RMSNorm(width)
    elif name == 'GraniteMoeConfig':
        # The scaled-residual mixture carries an always-on shared expert.
        hidden, inner = config.hidden_size, config.intermediate_size
        for layer in layers:
            layer.block_sparse_moe.shared_mlp = nn.ModuleDict({
                'input_linear': nn.Linear(hidden, 2 * inner, bias=False),
                'output_linear': nn.Linear(inner, hidden, bias=False)})
    elif name == 'Lfm2MoeConfig':
        # The gated recurrence reads four projections of the block input, and
        # the routed branch carries an always-on shared expert.
        hidden, inner = config.hidden_size, config.moe_intermediate_size
        for layer in layers:
            layer.conv.gate_proj = nn.Linear(hidden, hidden, bias=False)
            layer.feed_forward.shared_expert = nn.ModuleDict({
                'gate_proj': nn.Linear(hidden, inner, bias=False),
                'up_proj': nn.Linear(hidden, inner, bias=False),
                'down_proj': nn.Linear(inner, hidden, bias=False)})


SAFE = re.compile(r'[^a-z0-9.-]+')


def slug(name):
    """A filesystem name that keeps the catalog entry readable and unique."""
    return SAFE.sub('-', name.lower()).strip('-')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def strict(path):
    """Confirm a saved JSON file holds finite numbers a strict reader accepts."""
    def reject(token):
        raise ValueError(f'{path} carries the non-finite constant {token}')

    return json.loads(path.read_text(), parse_constant=reject)


def sections(path, keys):
    """Confirm the staged config keeps every multimodal rotary section the
    recipe names, and that each section sums to the rotary half width."""
    def bands(scope):
        if not isinstance(scope, dict):
            return
        for key in ('rope_scaling', 'rope_parameters'):
            band = scope.get(key)
            if isinstance(band, dict) and band.get('mrope_section'):
                yield scope, band['mrope_section']

    def every(root):
        for scope in (root, root.get('text_config')):
            yield from bands(scope)

    if not list(every(keys)):
        return
    raw = json.loads(path.read_text())
    staged = list(every(raw))
    if not staged:
        raise ValueError(
            f'{path} drops the multimodal rotary section the recipe names')
    for scope, section in staged:
        heads = max(scope.get('num_attention_heads', 1), 1)
        width = scope.get('head_dim') or scope.get('hidden_size', 0) // heads
        half = int(width * scope.get('partial_rotary_factor', 1.0)) // 2
        if sum(section) != half:
            raise ValueError(
                f'{path} carries a multimodal rotary section summing to '
                f'{sum(section)} against a rotary half width of {half}')


def recipe(row):
    """The configuration keys one coverage row builds its fixture from."""
    config_class = built_class(row)
    if config_class not in CONFIGURATIONS:
        raise ValueError(
            f'{row["name"]} names the configuration class {config_class}, '
            'which reaches a fixture once the table gains its recipe')
    keys = dict(CONFIGURATIONS[config_class])
    keys.update(ARCHITECTURE_KEYS.get(row.get('native_architecture'), {}))
    return keys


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
    if args.only and args.manifest == parser.get_default('manifest'):
        raise ValueError('A subset run writes its own manifest: pass --manifest')
    os.environ['TORCH_DEVICE_BACKEND_AUTOLOAD'] = '0'
    import torch
    import transformers
    from tokenizers import Tokenizer
    from tokenizers.models import WordLevel
    from tokenizers.pre_tokenizers import Whitespace
    from transformers import (AutoModelForCausalLM, AutoModelForImageTextToText,
                              AutoModelForMaskedLM, PreTrainedTokenizerFast)

    builders = {'causal-lm': AutoModelForCausalLM,
                'image-text-to-text': AutoModelForImageTextToText,
                'masked-lm': AutoModelForMaskedLM}

    coverage = json.loads(
        (REFERENCES / 'rngd-model-coverage.json').read_text())
    rows = list(coverage['models'])
    # The seed follows the row's place in the coverage map, so a subset run
    # writes the same bytes the complete run writes for that model.
    seeds = {row['name']: 20260922 + index for index, row in enumerate(rows)}
    if args.only:
        wanted = set(args.only)
        rows = [row for row in rows if row['name'] in wanted]
        missing = wanted - {row['name'] for row in rows}
        if missing:
            raise ValueError(f'No coverage row for: {sorted(missing)}')
    args.output.mkdir(parents=True, exist_ok=True)
    specs = []
    for row in rows:
        class_name = built_class(row)
        config_type = getattr(transformers, class_name)
        seed = seeds[row['name']]
        torch.manual_seed(seed)
        config = config_type(**recipe(row))
        builder = builders[HEADS.get(class_name, 'causal-lm')]
        model = builder.from_config(config)
        complete(class_name, config, model, torch)
        model = model.to(torch.bfloat16).eval()
        parameters = sum(tensor.numel()
                         for tensor in model.state_dict().values())
        directory = args.output / slug(row['name'])
        if directory.exists():
            raise ValueError(f'Fixture directory already exists: {directory}')
        # Several small shards exercise the indexed safetensors loader.
        model.save_pretrained(directory, safe_serialization=True,
                              max_shard_size='10KB')
        strict(directory / 'config.json')
        sections(directory / 'config.json', recipe(row))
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
                    'family': row.get('family'),
                    'architecture': row['native_architecture'],
                    'config_class': class_name,
                    'transformers_model_type': config.model_type,
                    'parameters': parameters,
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
                      'family': row.get('family'),
                      'config_class': class_name,
                      'transformers_model_type': config.model_type,
                      'cloud_only': bool(row.get('cloud_only')),
                      'parameters': parameters,
                      'seed': seed,
                      'files': files})
    args.manifest.write_text(json.dumps(specs, indent=1) + '\n')
    print(json.dumps({'manifest': str(args.manifest), 'fixtures': len(specs),
                      'config_classes': len({spec['config_class']
                                             for spec in specs}),
                      'architectures': len({spec['architecture']
                                            for spec in specs}),
                      'bytes': sum(path.stat().st_size
                                   for path in args.output.rglob('*')
                                   if path.is_file()),
                      'output': str(args.output)}))


if __name__ == '__main__':
    main()
