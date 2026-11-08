# Furiosa NPU machine

`polytime-machine-npu` is the Polytime machine of the Furiosa RNGD card: the
target a record the placement leaves to the card runs on. The crate exposes one
`pub` item, `RngdMachine`, and everything it does answers through the
`polytime-core` trait impls of that struct.

## RngdMachine

`RngdMachine` implements `Machine` over `Emitter` and `Environment`. It spells
float arithmetic, integer division, bulk memory, the exponential, arrays and
matrices beside the integer base, accelerates bulk memory, the exponential,
arrays and matrices on its engines, and demands `BOUNDED_MEMORY` and
`BOUNDED_LOOPS` of every record it takes.

- `open` names the fresh registers and labels of a record and clears its body.
- `emit` joins each instruction of a spelled family to the open record whole,
  and stops an instruction of a family another machine owns.
- `close` writes the command image of the record and answers its byte length.
- `From<&RngdMachine> for Vec<u8>` answers the command image of every record it
  closes, in order: each record's ring counts, its command words and its
  operand words, little endian.
- `Environment::enter` runs the stages of a record over linear memory and the
  globals, answering the typed results or `Interrupted` where the run traps or
  reaches past linear memory.
- `RngdMachine::try_from(&program)` lays linear memory and the globals ahead of
  compilation.

A bulk memory operation runs on the transfer engine as a `DMA_W` to the fused
engines of the cluster and its `WAIT`. An array and the exponential run on the
vector unit as a `LOADSFR` of the Main image, an `EXEC` of the vector unit mask
and its `WAIT`. A matrix runs on the DPE as the same rows under the DPE mask.
The base families run on the PE core.

## Inside the crate

| Module     | Content                                                         |
| ---------- | --------------------------------------------------------------- |
| `arch`     | the device architectures, RNGD first: slices and EXEC masks     |
| `consts`   | the families, the TUC opcodes, the EXEC masks and the SFR bases |
| `emit`     | the Emitter: each spelled instruction joins the open record     |
| `schedule` | the TUC command and operand ring of a record's device stages    |
| `run`      | the run of a record over linear memory and the globals          |

The knowledge base of the device, the driver and the compiler lives in
[docs/furiosa/rngd](docs/furiosa/rngd/README.md).
