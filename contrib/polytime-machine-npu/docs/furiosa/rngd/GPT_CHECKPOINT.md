# GPT packed checkpoint contract

Primary directory: `/mnt/build/models/furiosa-ai/gpt-oss-120b`.
`model.safetensors.index.json` maps 687 tensors to 15 shards and reports 65248815744B.
The dtype and shape values below come directly from shard headers.
Shard00 header has4640B; shard14 header has6056B after their8B little-endian length words.

| Tensor suffix | dtype | shape |
|---|---|---|
| gate_up_proj_blocks | U8 | [128,5760,90,16] |
| gate_up_proj_scales | U8 | [128,5760,90] |
| gate_up_proj_bias | BF16 | [128,5760] |
| down_proj_blocks | U8 | [128,2880,90,16] |
| down_proj_scales | U8 | [128,2880,90] |
| down_proj_bias | BF16 | [128,2880] |

Shard00 layer25 down blocks span data offsets112859648..643701248; scales643701248..676878848.
Its gate/up blocks span676878848..1738562048; scales1738562048..1804917248.
Absolute file offsets add4648B to these data offsets.
`CheckpointCatalog` reads U8 and BF16 entries through the existing safetensors path and records their byte ranges.
`manifest.rs` takes MXFP4 from `quantization_config.quant_method` and carries MoE/YaRN dimensions from config.
`pe_object_link` preserves packed checkpoint operands; `artifact.template` independently selects kernelwise artifact export.
The GPT v3 serving path consumes own FXB plus the existing official checkpoint directory.
Original typed Copy transforms preserve up/gate device weight[128,96,768,16],scale[128,96,768],bias[128,768].
Down device weight[128,24,3072,16],scale[128,3072,24],bias[128,3072] follows its distinct axis order.
`PeObject.link` retains these Copy nodes and private tensor bindings.
First public KV ports11/12 and mid25/26 retain mutable aliases and two public outputs.

Primary header reproduction:
```sh
dd if=/mnt/build/models/furiosa-ai/gpt-oss-120b/model-00000-of-00014.safetensors bs=1 skip=8 count=4640 status=none | jq '."model.layers.25.mlp.experts.gate_up_proj_blocks"'
```
The 372 original EDF contracts are in `/mnt/build/polytime-goal2-gpt/target-contracts/`.
Their role/bucket metadata initialized `/mnt/build/polytime-goal2-gpt/layout-pe-object.json` for source entry linkage.
