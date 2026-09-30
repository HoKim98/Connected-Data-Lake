# GPT YaRN rotation table

The supplied model config selects base150000, dimension64, factor32,
original context4096, beta_fast32, beta_slow1, and `truncate:false`.
The ordinary guest constructs the same rotation-table formula during loading.

For rotation count r, define
`c(r)=64*ln(4096/(r*2*pi))/(2*ln(150000))`.
The ramp uses `low=max(c(32),0)` and `high=min(c(1),63)` as real values.
Equal endpoints receive `high+=0.001`.
For pair j in0..32, compute these FP32 operations in order:

```text
base = 150000 ** (2*j/64)
ramp = clamp((j-low)/(high-low),0,1)
mask = 1-ramp
frequency = (1/(32*base))*(1-mask) + (1/base)*mask
magnitude = 1 + 0.1*ln(32)
angle = position*frequency
row = [cos(angle), -sin(angle), sin(angle), cos(angle)]*magnitude
```

Store each row with BF16 nearest-even rounding, in
`[131072,32,2,2]` order. Magnitude is approximately1.34657359;
position0 diagonal entries round to BF16 `0x3fac`.

Primary source on the NPU host:
`/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/furiosa/models/core/operators/rotary_embedding.py`.
Read lines366–453 for boundary/ramp/magnitude, lines735–831 for YaRN,
and lines254–314 for matrix order and FP32 trigonometry.
`core/layers/rotary_embedding.py` applies the final model dtype conversion.

Own implementation: `examples/ai-inference/gpt-oss-120b/guest/src/stage_model.rs`,
`Model::load`. It preserves fractional bounds, computes reciprocal interpolation
in the primary operation order, and scales both sine and cosine before BF16 storage.
