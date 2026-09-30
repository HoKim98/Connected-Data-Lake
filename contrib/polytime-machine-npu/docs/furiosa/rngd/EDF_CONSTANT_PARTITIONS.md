# EDF constant partitions

`weight_block.block.size` describes the complete host arena.
`weight_block.host_shape` assigns its axes, offsets and byte strides.
`weight_block.dram_shape.inter_chip_axes.inner` assigns chip coordinates;
`intra_chip_axes` describes each chip's device shape.

All297 GPT legacy EDFs use host axes `[chip:4,inner:N]`, byte strides`[N,1]`,
and per-chip inner size N. The first Attention A128/K0 has host1245184B and
per-chip311296B. Mid T256 has host9551872B and per-chip2387968B.
First T256 has host262144B and per-chip65536B.

The previous resident loader allocated the complete host size on each chip
and uploaded the complete host arena at offset0. `ConstantArena::chip_copy`
now resolves chip coordinates through the declared inter-chip axes, selects
the matching host axes, and forms the declared source/destination slices.
The loader allocates the per-chip device extent and uploads each paired span.
This directly follows the EDF layouts for every resident stage.

Read the primary files in `/mnt/build/polytime-goal2-gpt/target-contracts-legacy`.
Use `runpy.run_path` on `examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py`;
its `decode(io.BytesIO(raw[8:]))` returns `Edf.nodes[].Npu.task_data`.
The arena bytes start at `8 + weight_block.block.buffer.offset`.
For the listed shapes, chip c receives `[c*N,(c+1)*N)`.
