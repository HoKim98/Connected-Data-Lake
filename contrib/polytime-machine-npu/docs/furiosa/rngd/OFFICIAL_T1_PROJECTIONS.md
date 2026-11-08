# One-token projections of the SDK compiler

The SDK compiler (`furiosa-tcc`, [OFFICIAL_COMPOSITION](OFFICIAL_COMPOSITION.md) "Compositions of any shape") lowers a BF16 one-token projection `Y[1,N] = X[1,K]·W[N,K]ᵀ` on four PEs, with the Llama tokenwise configuration, into a weight-stationary walk that splits K over a slice group:

- the DPE Main runs route 11 (EXEC `0x2f`; route 15, EXEC `0x3f`, with the tensor unit at a few shapes), VRU `0x0143` over a group of `G = 2^(+0x165)` slices whose partial packets the group accumulator adds, VRD Add `0x10005`;
- depth 5 and read log 5 (`+0xe9 = 5`, `+0xf1 = 5`): roots of 32 products and register reads of 32 elements, each slice's K/G columns in `L` steps of 32 (`acc_info` `0x1001_0000 | L`, `L` the least whole count at or past `K / (32·G)`, padded at some shapes);
- the TRF takes the weights by opcode 12 (feed `[2,0,8,1,0,0,0,3]`) or by a Sub image and EXEC `0x141` (feed `[2,0,8,1,1,1,0,3]`), one fill a DPE pass;
- route-8 relayouts (EXEC `0x23`) split the weight rows into their K parts and carry the input row to each slice of a group;
- the Main contexts turn in strict alternation.

| K    | N: G, TRF fill (DPE passes)                                                                                                                                                               |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 896  | 128: 2, Sub (1); 512: 8, Sub (1); 896: 8, Sub, route 15 (1); 2048: 4, Sub (1); 2880: 2, Sub (1); 4096: 4, Sub (1); 4864: 2, opcode 12 (5); 14336: 2, Sub (4)                              |
| 2048 | 128: 4, Sub (1); 512: 16, Sub (1); 896: 16, Sub (1); 2880: 16, Sub (2); 4864: 16, Sub (4); 14336: 16, Sub (8)                                                                             |
| 2880 | 128: 8, Sub (1); 512: 8, Sub (1); 896: 4, Sub (1); 2048: 2, opcode 12 (2); 2880: 2, opcode 12 (6); 4096: 2, opcode 12 (4); 14336: 2, opcode 12 (14)                                       |
| 4096 | 128: 8, Sub (1); 512: 8, Sub (1); 896: 8, Sub, route 15 (1); 2048: 2, opcode 12 (2); 2880: 8, Sub (4); 4864: 32, Sub (8); 14336: 2, opcode 12 (14)                                        |
| 4864 | 128: 16, Sub (1); 512: 8, Sub (1); 896: 4, opcode 12 (2); 2048: 4, opcode 12 (4); 2880: 4, opcode 12 (6); 4096: 4, opcode 12 (8); 4864, 14336: 2 MAC rows 4, opcode 12, route 15 (10, 28) |

Opcode 12 carries three operand words: the SRAM base of the slice's rows in bits 0..31, the rows a MAC row reads in bits 32..47 and the register half in bit 48 (`0x1c_0001_0000`, `0x1_001c_0001_1c00` for K 896), the network geometry (`0x101_0000_0800`) and the write geometry (`0x1_0001_801c_0000`).
