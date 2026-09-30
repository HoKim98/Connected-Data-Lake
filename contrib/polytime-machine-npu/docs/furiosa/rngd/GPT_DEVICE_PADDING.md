# GPT device-side weight padding

Primary EDF: `/mnt/build/polytime-goal2-gpt/target-contracts-legacy/`
`mid_tokenwise_moe_tw4.edf` and `mid_tokenwise_moe_tw256.edf`.
Read the framed CBOR with the existing `inspect-qwen-edf.py` decoder.
Public input IDs select Copy nodes by their `input` field.
Each `srcs_and_dsts[chip]` describes source and device strides in bytes.

| Input | Chip0 source axes(size,stride) | Device axes(size,stride) | Device B |
|---|---|---|---:|
|7/10 packed up/gate|128,4147200;768,1440;1440,1|128,1179648;768,1536;1440,1|150994944|
|8/11 up/gate scales|128,259200;768,90;90,1|128,73728;768,96;90,1|9437184|
|13 packed down|128,4147200;2880,1440;384,1|128,1179648;2880,384;384,1|150994944|
|14 down scales|128,259200;2880,90;24,1|128,73728;2880,24;24,1|9437184|

The up/gate device row has96 extra bytes; its scale row has6 extra bytes.
The down allocation has192 extra output rows per expert.
Each I/O block's initial byte string has length0. Copy transfers cover the
listed tensor regions, leaving the physical padding to allocation preparation.
Zero packed values represent zero, including with a zero scale byte.

`runtime/resident.rs::device_padding` orders destination spans and detects gaps.
A fresh input allocation receives a zero fill before its first Copy upload.
A resident4-MiB zero buffer supplies bounded HBM Copy chunks; chip workers
complete those chunks before submitting their input transfers.
Read-only weights retain this initialized allocation across subsequent calls.

The two token buckets share every weight layout. Variable port ordinals are
first1/9/10, mid0/1/23/24, last0/1. The remaining first/mid cache ports also
share their physical layouts and use the separate mutable-cache protocol.
The gateway's observed GPT response difference precedes this allocation change.
