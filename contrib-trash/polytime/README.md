# Polytime

Polytime is a composition of roles that `polytime::Runtime` binds as types.
Each role is one kind of crate, and each crate implements the one
`polytime-core` trait of its role.

## Roles

| Role | Trait | Crates | What it does |
|---|---|---|---|
| Frontend | `Frontend` | `polytime-frontend-*` | Governs everything from source to target: source → PolyASM IR → target. Every frontend is both a source and a target. |
| Backend | `Backend` | `polytime-backend-*` | Defines the form the target takes. |
| Machine | `Machine`, `Environment` | `polytime-machine-*` | Is the target. |
| Plugin | `Plugin`, `Guard` | `polytime-plugin-*` | Checks and rewrites PolyASM IR. |
| Placement | `Placement` | `polylogy-graph` | Chooses the Machine for each record. |
| Runtime | `Runtime<F, G, B, L>` | `polytime` | Binds Frontend, Plugin, Backend and Placement, and runs on the Machines it receives. |

## Frontend

PolyASM IR is the intermediate representation. As a source, a frontend reads
its own language into PolyASM IR. As a target, it carries PolyASM IR all the
way to the target, in the form the Backend defines, for the Machine.

| Crate | Source | Target |
|---|---|---|
| `polytime-frontend-llvm` | LLVM IR → PolyASM IR | PolyASM IR → LLVM → target |
| `polytime-frontend-cranelift` | Cranelift IR → PolyASM IR | PolyASM IR → Cranelift → target |
| `polytime-frontend-c` | C and C++ → PolyASM IR | PolyASM IR → C code |
| `polytime-frontend-polyasm` | PolyASM bytecode → PolyASM IR | PolyASM IR → PolyASM bytecode |

LLVM IR is a step inside `polytime-frontend-llvm`, and LLVM lives inside that
crate's Frontend impl alone. Cranelift lives inside
`polytime-frontend-cranelift` in the same way.

## Backend

| Crate | Form of the target |
|---|---|
| `polytime-backend-aot` | ahead of time |
| `polytime-backend-jit` | just in time |
| `polytime-backend-interpret` | interpreted |
| `polytime-backend-pulley` | Pulley bytecode |

## Machine

Each `polytime-machine-*` crate is one target: `host`, `gpu`, `npu`, `dpu`,
`ebpf`, `ubpf`, `wasm`, `verilog`, `shader`, `qemu`, `linux`, `device` and
`polyasm`.

## Crate rules

- Each crate exposes exactly its impl struct, the struct that implements its
  role's trait. Settings are fields of that struct, and construction goes
  through trait impls such as `Default` and the `clap` derive. Functions,
  methods, constants, modules and re-exports stay private to the crate.
- Each crate does its own role alone; the work of a role lives in that role's
  crate.
- `polytime-core` holds the traits and `polytime` holds `Runtime`. Both stand
  as the system defines them, and every crate learns from them.
- `polytime` redistributes every `polytime-*` crate behind a feature named
  after its role, and every component serves inside `Runtime`.
- Callers reach a component through its impl struct, its trait and `Runtime`.

## A composition

A `Runtime` composed of `polytime-frontend-llvm` and `polytime-backend-aot`,
running on `polytime-machine-host`: the frontend carries PolyASM IR through
LLVM to the x86-64 host target, in the ahead-of-time form the backend defines,
and the host machine is that target.
