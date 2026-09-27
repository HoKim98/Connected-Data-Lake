# The conditions the RNGD coverage score is taken with

`hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py` scores the
fifteen RNGD hardware requirements against the pinned evidence beside this
directory. Every condition it scores with is carried here, so a checkout
answers the score by itself and a review of this repository sees every
file a field rests on.

## 1. The derivation modules

`source_space.py` derives the sweep space each probe declares, reading the
probe's own `cases()` and the crate constants that walk iterates. It opens
every source by a path relative to a root its caller names, and the
assembler names the repository root.

`document_contract.py` parses a specification into sections, tables,
worked examples, citations and numeric claims.

`document_checks.py` holds a parsed specification to the run it publishes
from and to the crate source it cites, raising one finding per claim the
run or the source answers differently.

The last two name their defaults from this file's own location, so the
tree they are read out of is the tree they answer from.

## 2. The pinned run files

`../runs` carries one JSON-lines file per probe stream, named after the
probe that published it: `rngd-<name>-probe.rs` publishes `<name>.jsonl`.
An evidence file pins its run by `run_sha256`. `run_pinned` hashes the
file here as the score is taken and stands its rows one for one against
the cases the evidence declares, so a digest no file answers, a run this
tree does not carry and a run whose bytes moved each answer false.

- `accumulators.jsonl`, 1050984 bytes
  `d8c466165842973b8741312fa74a103b1c71e5590fa50190b4ac2cb3f3f60d51`
- `architectures.jsonl`, 68726 bytes
  `1b2e49fddecd3716b11d2474331c8c3614bf14b24bcfad7475deff6c03e6b3e1`
- `contraction.jsonl`, 1581157 bytes
  `65a3272dd3d42d3c726f2f655f3d54131746f140278736747e0fd0637fec6268`
- `fetch-modes.jsonl`, 93528 bytes
  `90b6f064f628fb9f7c7a7708354771ad24319a69d55214b553fecaab8e027337`
- `fft.jsonl`, 114119 bytes
  `4145cbd4029fb9e4181399bb5af49876a1b4d52eea8eccc86664653a8b74bc36`
- `multi-pe.jsonl`, 1536859 bytes
  `ea6d74c34f3d6625845f63ab34ac8aee9c1ad2ef8b228ddc7584908839d68adc`
- `nonlinear.jsonl`, 2039172 bytes
  `0dff57d75e794543be92eda8ff182c776d23208de81349a15af6eebaeb99f9e5`
- `pcie-transport.jsonl`, 1531223 bytes
  `98e29509b4297e69e391f5d0686dab647d5a9c1589c97604004b055ed27b1e81`
- `performance.jsonl`, 132844 bytes
  `a676d5b071aeb00161d581010fb8efe7bea7f048e41eb89732097f2975dd75e0`
- `register-file.jsonl`, 407970 bytes
  `c004cfdbacdbae6977a9ffdfd3b5c7108984d5bc17cf7cb007f8e51f26d21e46`
- `sparse.jsonl`, 154531 bytes
  `9067cbdf53254e889b0b64c1c3d14d8f30965e5b84925eadfa69aed628733268`
- `training.jsonl`, 41785 bytes
  `818ad333988151a4bc8f65766aa5e950d770a44eeab91e747c3c2bd440fb0120`
- `vector-units.jsonl`, 3752320 bytes
  `62949a204750ed4544434bbe6208ba781eaf9c5f5500e28bdb99965a14c09cf9`

## 3. Naming another tree

Both directories are the assembler's defaults. A caller who wants to score
against a tree of its own names it:

```
assemble-rngd-hardware-coverage.py --derivations DIR --runs DIR
```

The headline carries `derivations_source` and `runs_source`, each
`repository` or `override`, and `conditions_read_from_repository`, true
only when both trees are the repository's own.
