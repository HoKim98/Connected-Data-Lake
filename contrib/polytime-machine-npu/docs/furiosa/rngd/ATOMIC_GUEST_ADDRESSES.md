# Atomic guest addresses

GPT checkpoint loading places ordinary Rust allocations above 4 GiB.
The tokenizer then clones reference-counted regex state in that address range.

The captured address was `0x103bb965d0`. The x86 sequence loaded its low
32 bits into R11D, added the guest-memory base, and performed `lock xadd`.
It therefore accessed guest `0x3bb965d0`. That location contained BF16 weight
bytes; the returned word `0xbd683f17bf3fbea1` triggered Arc's overflow abort.
The generated function was `regex_automata::hybrid::dfa::Lazy::cache_next_state`.

`polyasm-format/src/consts.rs::ATOMIC_ADDRESS_BYTES` now names 8 bytes.
Atomic rows retain the full base register plus their signed 32-bit displacement.
The interpreter reads that address width from the access description.
The x86-64, AArch64, and RISC-V emitters load each atomic base at 64-bit width.
Each architecture has 98 affected load, store, exchange, and update rows.
Narrow guest pointers enter these rows as zero-extended integer values.

Inspection uses the full GPT HTTP PolyASM and ordinary checkpoint loading:

1. Instantiate it with `wasm-direct gateway --polytime-mode aot`.
2. Send one chat request to load the checkpoint and encode its prompt.
3. Stop at the generated Arc increment inside `cache_next_state`.
4. Read the base register and the effective address before `lock xadd`.
5. The effective address includes all bits of the base register.

The complete pointer reaches the same allocation on either side of 4 GiB.

After this change, the full GPT checkpoint loads and the same HTTP prompt
reaches `gpt_first_tokenwise` with 88 prompt tokens in the recovered VM.
The AOT breakpoint is at the ordinary model function before placement.
