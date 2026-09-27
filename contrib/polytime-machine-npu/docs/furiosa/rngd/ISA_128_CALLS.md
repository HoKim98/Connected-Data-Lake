# RNGD TUC command invocation inventory

This table gives one callable encoder and four concrete command-word examples for every value of the seven-bit TUC opcode field. The outcomes are the observations recorded by the pinned sweep artifact. They describe these four zero-initialized operand schedules and a bounded queue-head poll. An `R` records retirement, `P` records a pending queue head at the poll limit, and `F` records a lost or mismatched IPC completion. Retirement alone establishes queue progress; execution effects require their own memory/SFR evidence.

The invocation for row `n` is `opcode::command_word(n, operands, option)`. The full task call is `opcode::universe_probe(n, operands, option, record)`, with a caller-owned, 64-byte-aligned DRAM record address. The task initializes TUC general registers 0 through 3 to zero, publishes one command word and records its bounded completion status. The four columns use `(operands, option)` values `(0000, 0)`, `(0123, 0)`, `(0000, 1)` and `(0123, 1)` in that order.

```rust
use polytime_machine_npu::arch::furiosa::rngd::opcode;
let word = opcode::command_word(22, [0, 1, 2, 3], false)?;
let task = opcode::universe_probe(22, [0, 1, 2, 3], false, 0xc010_400000)?;
```

The `effect flag` column transcribes `data_effect_established` from the previous semantic artifact. This inventory verifies the encodings and recorded responses; the flag itself requires a separate whole-task execution receipt to qualify as an ISA guarantee. The source effect contract column transcribes the serializer description when one exists; `unestablished` names an effect whose meaning remains open. The archived sweep JSON includes a hash for its raw JSONL trace, while that raw trace is absent from this workspace. A fresh VM capture supplies independent provenance.

- Sweep artifact SHA-256: `07b39eaae7b57342f2c8801f0157bd9cd561d25031722a9412a7451f410afcb4`.
- Semantic artifact SHA-256: `f42f59b2141c459ba073d1e9848321cd3b3103fba29dbd20386526cd05d47ac5`.
- Raw sweep digest recorded by the artifact: `1fd632d5e8a832c67a7b8c1d3dbf531cd0c459546cf31bba6414f94bea57420b`.

| opcode | source name | source effect contract | 0000 / 0 | 0123 / 0 | 0000 / 1 | 0123 / 1 | effect flag |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 0 | Nop | Consume an instruction without modifying operand registers. | `0x00000000` R | `0x00002106` R | `0x00000001` R | `0x00002107` R | recorded |
| 1 | ImmToSfr | A six-bit operand index and a 19-bit literal; target selection and SFR write effect require execution evidence. | `0x02000000` R | `0x02002106` R | `0x02000001` R | `0x02002107` R | recorded |
| 2 | SetSfrFromRegister | Two register indices; SFR destination and data interpretation require execution evidence. | `0x04000000` R | `0x04002106` R | `0x04000001` R | `0x04002107` R | recorded |
| 3 | unassigned | unestablished | `0x06000000` R | `0x06002106` R | `0x06000001` R | `0x06002107` R | open |
| 4 | LoadSfrFromMemory | Read the map selected by the low 24 address bits and eight-bit count in a TUC register; the upper word selects the SFR destination. | `0x08000000` P | `0x08002106` P | `0x08000001` P | `0x08002107` P | open |
| 5 | LoadSfr | Two registers with packed SFR arguments; address/count modes require execution evidence. | `0x0a000000` R | `0x0a002106` P | `0x0a000001` R | `0x0a002107` P | recorded |
| 6 | unassigned | unestablished | `0x0c000000` R | `0x0c002106` P | `0x0c000001` R | `0x0c002107` P | open |
| 7 | Stall | Queue synchronization operand is a register index; the recorded native schedule uses register value 2. | `0x0e000000` R | `0x0e002106` R | `0x0e000001` R | `0x0e002107` R | recorded |
| 8 | ParallelMemSet | Three registers encode address bounds, fill bits and repeat geometry; the recorded candidate schedule has a failed completion. | `0x10000000` R | `0x10002106` R | `0x10000001` R | `0x10002107` R | recorded |
| 9 | unassigned | unestablished | `0x12000000` R | `0x12002106` R | `0x12000001` R | `0x12002107` R | open |
| 10 | ParallelCopy | Two registers encode copy geometry; overlap and stride semantics require execution evidence. | `0x14000000` R | `0x14002106` P | `0x14000001` R | `0x14002107` P | recorded |
| 11 | LoadTable | Two packed arguments select table data; table geometry and lookup use require execution evidence. | `0x16000000` R | `0x16002106` P | `0x16000001` R | `0x16002107` P | recorded |
| 12 | LoadRegisterFile | Four operand registers configure tensor-register fetch, conversion, layout and strides; the dense schedule loads packed BF16 weights from sliced SRAM. | `0x18000000` R | `0x18002106` P | `0x18000001` R | `0x18002107` P | recorded |
| 13 | LoadVectorRegisterFile | Four packed operands select vector-register loading; numerical interpretation requires execution evidence. | `0x1a000000` R | `0x1a002106` P | `0x1a000001` R | `0x1a002107` P | recorded |
| 14 | unassigned | unestablished | `0x1c000000` P | `0x1c002106` P | `0x1c000001` P | `0x1c002107` P | open |
| 15 | unassigned | unestablished | `0x1e000000` P | `0x1e002106` P | `0x1e000001` P | `0x1e002107` P | open |
| 16 | Execute | Start the SFR-configured units selected by the 16-bit bitmap in the selected main context; observed masks are 0x23, 0x27 and 0x2b. | `0x20000000` R | `0x20002106` P | `0x20000001` R | `0x20002107` R | recorded |
| 17 | Wait | Wait for the selected tensor-unit or DMA completion in the requested context and ID. | `0x22000000` P | `0x22002106` R | `0x22000001` R | `0x22002107` R | recorded |
| 18 | Interrupt | Runtime header identifies an interrupt command; handler and queue ownership effects require whole-model execution evidence. | `0x24000000` R | `0x24002106` R | `0x24000001` R | `0x24002107` R | recorded |
| 19 | TUC_COMMAND_DMA | Operand encoding and complete device effects require architecture evidence. | `0x26000000` R | `0x26002106` F | `0x26000001` R | `0x26002107` F | open |
| 20 | unassigned | unestablished | `0x28000000` R | `0x28002106` R | `0x28000001` R | `0x28002107` R | open |
| 21 | TUC_COMMAND_WAIT_INTERRUPT | Operand encoding and complete device effects require architecture evidence. | `0x2a000000` R | `0x2a002106` R | `0x2a000001` R | `0x2a002107` R | open |
| 22 | DmaWide | Four register indices select per-PE descriptor arguments; the verified PE0 schedule uses an aligned descriptor pointer and 0xffffffff inactive operands. | `0x2c000000` R | `0x2c002106` F | `0x2c000001` R | `0x2c002107` F | recorded |
| 23 | unassigned | unestablished | `0x2e000000` P | `0x2e002106` P | `0x2e000001` P | `0x2e002107` P | open |
| 24 | Profile | Register-selected profile data; counter, event and ordering effects require execution evidence. | `0x30000000` R | `0x30002106` R | `0x30000001` R | `0x30002107` R | recorded |
| 25 | ProfileImmediate | Nine-bit profile kind and 16-bit ID; recorded event interpretation requires execution evidence. | `0x32000000` R | `0x32002106` R | `0x32000001` R | `0x32002107` R | recorded |
| 26 | ProfileFlush | Operand-free profile flush encoding; buffer ownership and completion require execution evidence. | `0x34000000` R | `0x34002106` R | `0x34000001` R | `0x34002107` R | recorded |
| 27 | SetProfileId | Operand-free encoding; the source of the profile ID requires execution evidence. | `0x36000000` P | `0x36002106` P | `0x36000001` P | `0x36002107` P | open |
| 28 | SetProfileIdImmediate | Eight-bit kind, one context bit and 16-bit ID; profile state update requires execution evidence. | `0x38000000` P | `0x38002106` P | `0x38000001` P | `0x38002107` P | open |
| 29 | unassigned | unestablished | `0x3a000000` P | `0x3a002106` P | `0x3a000001` P | `0x3a002107` P | open |
| 30 | unassigned | unestablished | `0x3c000000` P | `0x3c002106` P | `0x3c000001` P | `0x3c002107` P | open |
| 31 | unassigned | unestablished | `0x3e000000` P | `0x3e002106` P | `0x3e000001` P | `0x3e002107` P | open |
| 32 | Add | Three register indices; destination order, arithmetic width and flags require evidence. Recorded candidate schedules failed completion. | `0x40000000` P | `0x40002106` P | `0x40000001` P | `0x40002107` P | open |
| 33 | AddImmediate | Two register indices and a 13-bit literal; destination order and literal extension require evidence. Recorded candidate schedules failed completion. | `0x42000000` P | `0x42002106` P | `0x42000001` P | `0x42002107` P | open |
| 34 | unassigned | unestablished | `0x44000000` P | `0x44002106` P | `0x44000001` P | `0x44002107` P | open |
| 35 | unassigned | unestablished | `0x46000000` P | `0x46002106` P | `0x46000001` P | `0x46002107` P | open |
| 36 | unassigned | unestablished | `0x48000000` P | `0x48002106` P | `0x48000001` P | `0x48002107` P | open |
| 37 | unassigned | unestablished | `0x4a000000` P | `0x4a002106` P | `0x4a000001` P | `0x4a002107` P | open |
| 38 | unassigned | unestablished | `0x4c000000` P | `0x4c002106` P | `0x4c000001` P | `0x4c002107` P | open |
| 39 | unassigned | unestablished | `0x4e000000` P | `0x4e002106` P | `0x4e000001` P | `0x4e002107` P | open |
| 40 | unassigned | unestablished | `0x50000000` P | `0x50002106` P | `0x50000001` P | `0x50002107` P | open |
| 41 | unassigned | unestablished | `0x52000000` P | `0x52002106` P | `0x52000001` P | `0x52002107` P | open |
| 42 | unassigned | unestablished | `0x54000000` P | `0x54002106` P | `0x54000001` P | `0x54002107` P | open |
| 43 | unassigned | unestablished | `0x56000000` P | `0x56002106` P | `0x56000001` P | `0x56002107` P | open |
| 44 | unassigned | unestablished | `0x58000000` P | `0x58002106` P | `0x58000001` P | `0x58002107` P | open |
| 45 | unassigned | unestablished | `0x5a000000` P | `0x5a002106` P | `0x5a000001` P | `0x5a002107` P | open |
| 46 | unassigned | unestablished | `0x5c000000` P | `0x5c002106` P | `0x5c000001` P | `0x5c002107` P | open |
| 47 | unassigned | unestablished | `0x5e000000` P | `0x5e002106` P | `0x5e000001` P | `0x5e002107` P | open |
| 48 | unassigned | unestablished | `0x60000000` P | `0x60002106` P | `0x60000001` P | `0x60002107` P | open |
| 49 | unassigned | unestablished | `0x62000000` P | `0x62002106` P | `0x62000001` P | `0x62002107` P | open |
| 50 | unassigned | unestablished | `0x64000000` P | `0x64002106` P | `0x64000001` P | `0x64002107` P | open |
| 51 | unassigned | unestablished | `0x66000000` P | `0x66002106` P | `0x66000001` P | `0x66002107` P | open |
| 52 | unassigned | unestablished | `0x68000000` P | `0x68002106` P | `0x68000001` P | `0x68002107` P | open |
| 53 | unassigned | unestablished | `0x6a000000` P | `0x6a002106` P | `0x6a000001` P | `0x6a002107` P | open |
| 54 | unassigned | unestablished | `0x6c000000` P | `0x6c002106` P | `0x6c000001` P | `0x6c002107` P | open |
| 55 | unassigned | unestablished | `0x6e000000` P | `0x6e002106` P | `0x6e000001` P | `0x6e002107` P | open |
| 56 | unassigned | unestablished | `0x70000000` P | `0x70002106` P | `0x70000001` P | `0x70002107` P | open |
| 57 | unassigned | unestablished | `0x72000000` P | `0x72002106` P | `0x72000001` P | `0x72002107` P | open |
| 58 | unassigned | unestablished | `0x74000000` P | `0x74002106` P | `0x74000001` P | `0x74002107` P | open |
| 59 | unassigned | unestablished | `0x76000000` P | `0x76002106` P | `0x76000001` P | `0x76002107` P | open |
| 60 | unassigned | unestablished | `0x78000000` P | `0x78002106` P | `0x78000001` P | `0x78002107` P | open |
| 61 | unassigned | unestablished | `0x7a000000` P | `0x7a002106` P | `0x7a000001` P | `0x7a002107` P | open |
| 62 | unassigned | unestablished | `0x7c000000` P | `0x7c002106` P | `0x7c000001` P | `0x7c002107` P | open |
| 63 | unassigned | unestablished | `0x7e000000` P | `0x7e002106` P | `0x7e000001` P | `0x7e002107` P | open |
| 64 | unassigned | unestablished | `0x80000000` P | `0x80002106` P | `0x80000001` P | `0x80002107` P | open |
| 65 | unassigned | unestablished | `0x82000000` P | `0x82002106` P | `0x82000001` P | `0x82002107` P | open |
| 66 | unassigned | unestablished | `0x84000000` P | `0x84002106` P | `0x84000001` P | `0x84002107` P | open |
| 67 | unassigned | unestablished | `0x86000000` P | `0x86002106` P | `0x86000001` P | `0x86002107` P | open |
| 68 | unassigned | unestablished | `0x88000000` P | `0x88002106` P | `0x88000001` P | `0x88002107` P | open |
| 69 | unassigned | unestablished | `0x8a000000` P | `0x8a002106` P | `0x8a000001` P | `0x8a002107` P | open |
| 70 | unassigned | unestablished | `0x8c000000` P | `0x8c002106` P | `0x8c000001` P | `0x8c002107` P | open |
| 71 | unassigned | unestablished | `0x8e000000` P | `0x8e002106` P | `0x8e000001` P | `0x8e002107` P | open |
| 72 | unassigned | unestablished | `0x90000000` P | `0x90002106` P | `0x90000001` P | `0x90002107` P | open |
| 73 | unassigned | unestablished | `0x92000000` P | `0x92002106` P | `0x92000001` P | `0x92002107` P | open |
| 74 | unassigned | unestablished | `0x94000000` P | `0x94002106` P | `0x94000001` P | `0x94002107` P | open |
| 75 | unassigned | unestablished | `0x96000000` P | `0x96002106` P | `0x96000001` P | `0x96002107` P | open |
| 76 | unassigned | unestablished | `0x98000000` P | `0x98002106` P | `0x98000001` P | `0x98002107` P | open |
| 77 | unassigned | unestablished | `0x9a000000` P | `0x9a002106` P | `0x9a000001` P | `0x9a002107` P | open |
| 78 | unassigned | unestablished | `0x9c000000` P | `0x9c002106` P | `0x9c000001` P | `0x9c002107` P | open |
| 79 | unassigned | unestablished | `0x9e000000` P | `0x9e002106` P | `0x9e000001` P | `0x9e002107` P | open |
| 80 | unassigned | unestablished | `0xa0000000` P | `0xa0002106` P | `0xa0000001` P | `0xa0002107` P | open |
| 81 | unassigned | unestablished | `0xa2000000` P | `0xa2002106` P | `0xa2000001` P | `0xa2002107` P | open |
| 82 | unassigned | unestablished | `0xa4000000` P | `0xa4002106` P | `0xa4000001` P | `0xa4002107` P | open |
| 83 | unassigned | unestablished | `0xa6000000` P | `0xa6002106` P | `0xa6000001` P | `0xa6002107` P | open |
| 84 | unassigned | unestablished | `0xa8000000` P | `0xa8002106` P | `0xa8000001` P | `0xa8002107` P | open |
| 85 | unassigned | unestablished | `0xaa000000` P | `0xaa002106` P | `0xaa000001` P | `0xaa002107` P | open |
| 86 | unassigned | unestablished | `0xac000000` P | `0xac002106` P | `0xac000001` P | `0xac002107` P | open |
| 87 | unassigned | unestablished | `0xae000000` P | `0xae002106` P | `0xae000001` P | `0xae002107` P | open |
| 88 | unassigned | unestablished | `0xb0000000` P | `0xb0002106` P | `0xb0000001` P | `0xb0002107` P | open |
| 89 | unassigned | unestablished | `0xb2000000` P | `0xb2002106` P | `0xb2000001` P | `0xb2002107` P | open |
| 90 | unassigned | unestablished | `0xb4000000` P | `0xb4002106` P | `0xb4000001` P | `0xb4002107` P | open |
| 91 | unassigned | unestablished | `0xb6000000` P | `0xb6002106` P | `0xb6000001` P | `0xb6002107` P | open |
| 92 | unassigned | unestablished | `0xb8000000` P | `0xb8002106` P | `0xb8000001` P | `0xb8002107` P | open |
| 93 | unassigned | unestablished | `0xba000000` P | `0xba002106` P | `0xba000001` P | `0xba002107` P | open |
| 94 | unassigned | unestablished | `0xbc000000` P | `0xbc002106` P | `0xbc000001` P | `0xbc002107` P | open |
| 95 | unassigned | unestablished | `0xbe000000` P | `0xbe002106` P | `0xbe000001` P | `0xbe002107` P | open |
| 96 | unassigned | unestablished | `0xc0000000` P | `0xc0002106` P | `0xc0000001` P | `0xc0002107` P | open |
| 97 | unassigned | unestablished | `0xc2000000` P | `0xc2002106` P | `0xc2000001` P | `0xc2002107` P | open |
| 98 | unassigned | unestablished | `0xc4000000` P | `0xc4002106` P | `0xc4000001` P | `0xc4002107` P | open |
| 99 | unassigned | unestablished | `0xc6000000` P | `0xc6002106` P | `0xc6000001` P | `0xc6002107` P | open |
| 100 | unassigned | unestablished | `0xc8000000` P | `0xc8002106` P | `0xc8000001` P | `0xc8002107` P | open |
| 101 | unassigned | unestablished | `0xca000000` P | `0xca002106` P | `0xca000001` P | `0xca002107` P | open |
| 102 | unassigned | unestablished | `0xcc000000` P | `0xcc002106` P | `0xcc000001` P | `0xcc002107` P | open |
| 103 | unassigned | unestablished | `0xce000000` P | `0xce002106` P | `0xce000001` P | `0xce002107` P | open |
| 104 | unassigned | unestablished | `0xd0000000` P | `0xd0002106` P | `0xd0000001` P | `0xd0002107` P | open |
| 105 | unassigned | unestablished | `0xd2000000` P | `0xd2002106` P | `0xd2000001` P | `0xd2002107` P | open |
| 106 | unassigned | unestablished | `0xd4000000` P | `0xd4002106` P | `0xd4000001` P | `0xd4002107` P | open |
| 107 | unassigned | unestablished | `0xd6000000` P | `0xd6002106` P | `0xd6000001` P | `0xd6002107` P | open |
| 108 | unassigned | unestablished | `0xd8000000` P | `0xd8002106` P | `0xd8000001` P | `0xd8002107` P | open |
| 109 | unassigned | unestablished | `0xda000000` P | `0xda002106` P | `0xda000001` P | `0xda002107` P | open |
| 110 | unassigned | unestablished | `0xdc000000` P | `0xdc002106` P | `0xdc000001` P | `0xdc002107` P | open |
| 111 | unassigned | unestablished | `0xde000000` P | `0xde002106` P | `0xde000001` P | `0xde002107` P | open |
| 112 | unassigned | unestablished | `0xe0000000` P | `0xe0002106` P | `0xe0000001` P | `0xe0002107` P | open |
| 113 | unassigned | unestablished | `0xe2000000` P | `0xe2002106` P | `0xe2000001` P | `0xe2002107` P | open |
| 114 | unassigned | unestablished | `0xe4000000` P | `0xe4002106` P | `0xe4000001` P | `0xe4002107` P | open |
| 115 | unassigned | unestablished | `0xe6000000` P | `0xe6002106` P | `0xe6000001` P | `0xe6002107` P | open |
| 116 | unassigned | unestablished | `0xe8000000` P | `0xe8002106` P | `0xe8000001` P | `0xe8002107` P | open |
| 117 | unassigned | unestablished | `0xea000000` P | `0xea002106` P | `0xea000001` P | `0xea002107` P | open |
| 118 | unassigned | unestablished | `0xec000000` P | `0xec002106` P | `0xec000001` P | `0xec002107` P | open |
| 119 | unassigned | unestablished | `0xee000000` P | `0xee002106` P | `0xee000001` P | `0xee002107` P | open |
| 120 | unassigned | unestablished | `0xf0000000` P | `0xf0002106` P | `0xf0000001` P | `0xf0002107` P | open |
| 121 | unassigned | unestablished | `0xf2000000` P | `0xf2002106` P | `0xf2000001` P | `0xf2002107` P | open |
| 122 | unassigned | unestablished | `0xf4000000` P | `0xf4002106` P | `0xf4000001` P | `0xf4002107` P | open |
| 123 | unassigned | unestablished | `0xf6000000` P | `0xf6002106` P | `0xf6000001` P | `0xf6002107` P | open |
| 124 | unassigned | unestablished | `0xf8000000` P | `0xf8002106` P | `0xf8000001` P | `0xf8002107` P | open |
| 125 | unassigned | unestablished | `0xfa000000` P | `0xfa002106` P | `0xfa000001` P | `0xfa002107` P | open |
| 126 | unassigned | unestablished | `0xfc000000` P | `0xfc002106` P | `0xfc000001` P | `0xfc002107` P | open |
| 127 | unassigned | unestablished | `0xfe000000` P | `0xfe002106` P | `0xfe000001` P | `0xfe002107` P | open |

Artifact summary: 23 opcode values retired under at least one recorded schedule; 105 did not retire under these schedules; 17 semantic rows carry an established-effect flag. The complete ISA acceptance gate requires legal operand, effect, fault and whole-task evidence for each value or an explicit reserved-word result.
