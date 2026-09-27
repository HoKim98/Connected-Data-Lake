# RNGD Multi-PE Semantics

The answers the FuriosaAI RNGD card gives to unrouted data-aperture reads,
to DMA completion selectors and to a receive between two single-chip
sessions, specified from four recorded two-card runs.

**Contents**

- [Scope](#scope)
- [Families](#families)
- [Unrouted Data-Aperture Entries](#unrouted-data-aperture-entries)
- [The Four-Card Partition](#the-four-card-partition)
- [DMA Completion Selectors](#dma-completion-selectors)
- [Card-to-Card Receive](#card-to-card-receive)
- [Reproduced Families](#reproduced-families)
- [Verification](#verification)
- [A Fresh Two-Card Run](#a-fresh-two-card-run)

<a id="scope"></a>

## Scope

Every number below is a value the device returned. An expected value below
comes from the inputs of the case it predicts, from the values the vendor
header publishes and from the identity the session publishes, never from the
answer it is checked against.

The address and request-word families carry one more reading. The device
formed those answers from `REMOTE_ENTRY_SIZE`, `REMOTE_ENTRY_SIZE_PER_PE`,
`NPU_ENTRIES`, `TRAMPOLINE_RECV_MESSAGE` and the three `dma_w_operand0_t`
positions that `src/arch/furiosa/rngd/transport.rs` passed its kernels as
immediates, so what those rows establish is the arithmetic the PE performed
over them. The vendor header stands outside that circle, and the values
below are read from it.

The pinned run is the 5135 JSON lines
`rngd-multi-pe-probe CHIP BOOT FIRMWARE` printed with card 1 as `CHIP` and
card 0 as its peer, sha256
`e123cbcbbc577ec7250879476f71bb610d1d87a75dd3e55657a352cacbd97bbe`,
kept at `/mnt/build/polytime-npu-work/multipe-reconcile/probe-multi-pe.jsonl`.
`tests/reference/rngd-multi-pe.json` carries that digest as `run_sha256` and
those 5134 case lines as `cases`, followed by the summary line.

Two earlier runs of 5071 lines each carry 2534 cases per card, the pinned
space without its 32 bare-selector cases, and count in the families below:

| Run | Cards | Difference from the pinned run |
| --- | --- | --- |
| `c272e85e017b` | 1, 0 | Completion cases stage a Tensor DMA per tag |
| `ea6d74c34f3d` | 2, 3 | The same, plus a window task that reads alone |

Their evidence is kept at
`/mnt/build/polytime-npu-work/multipe-reconcile/earlier-c272e85e.json` and
`/mnt/build/polytime-npu-work/multipe-reconcile/earlier-ea6d74c3.json`.

The fresh run of the section [The Four-Card
Partition](#the-four-card-partition) is the 957 JSON lines
`rngd-multi-pe-probe 1 BOOT FIRMWARE 0` printed on 2026-09-23 with card 1 as
`CHIP` and card 0 as its peer, sha256
`62897cb3208465c4b8685bd020424aea68a65d6c464f4dd023c359c93ece008c`, kept at
`tests/reference/runs/multi-pe-fresh.jsonl`. The probe that printed it has
sha256
`264eb3358f029974b77429bdf4bbce542dfa9fc7119030e222f67013babf4907`. Its
rows are 2 identity rows, 720 unrouted shape rows, 8 unrouted session rows,
162 completion rows, 64 send-only rows and 1 pair row: 957 of the 972 the
run plans, because the pair phase stopped after its first row when card 1
answered `Furiosa device is not ready` on reopen. All four cards are healthy
since.

All four runs publish the same session identity: `npu_vid` 0, `pe_id` 0
and `num_peers` 1 on both cards, with the two `npu_id` values each card pair
carries. Every formula below reads that identity as a session input.

The release `REVERSE_ENGINEERING.md` names embeds `pe.h` and `tuc.h`, and its
driver member has sha256
`32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049`. This
command prints the header the values below come from:

```
python3 - <<'EOF'
path = 'cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver'
data = open(path, 'rb').read()
head = data.find(b'#ifndef _PE_H')
print(data[head:data.find(b'#endif // _PE_H', head)].decode())
EOF
```

| Value | Header line |
| --- | --- |
| `0x8000000000` | `pe.h` `REMOTE_PE_DATA_BASE` |
| `0x4000000000` | `pe.h` `REMOTE_PE_DATA_BASE_CORE` |
| `0x100000000` | `pe.h` `REMOTE_ENTRY_SIZE` |
| `0x20000000` | `pe.h` `REMOTE_ENTRY_SIZE_PER_PE` |
| `0xc000000000` | `pe.h` `DRAM_BASE` |
| `16` | `pe.h` `get_base_raw_dram`, its `16 - num_npu` term |
| `8` | `pe.h` `msg_recv`, `peer_id = npu_vid * 8 + pe_id` |
| `4` | `pe.h` `self_cluster_pe_base`, its `pe_offset & 0b11` mask |
| `0x100` | `tuc.h` `TRAMPOLINE_RECV_MESSAGE (1 << 8)` |
| `0x300` | `tuc.h` `TRAMPOLINE_COMPLETE_DMA (3 << 8)` |
| `0xeb000` | `tuc.h` `SHARED_FIELDS_ADDR` |
| `0x15000` | `tuc.h` `sizeof(struct shared_field_t)` |
| `0x100000` | `0xeb000 + 0x15000`, the first byte past the shared tail |
| `40, 6, 1, 1, 16` | `tuc.h` `dma_w_operand0_t` field widths |
| `32` | `tuc.h` `NUM_DMA_COMPLETION_IDS` |
| `4` | `tuc.h` `TDMA_DESC_PER_REQUEST` |

<a id="families"></a>

## Families

| Family | Inputs | `e123cbcb` | `c272e85e` | `ea6d74c3` |
| --- | --- | --- | --- | --- |
| Unrouted words | No | 0 of 240 | 0 of 240 | 240 of 240 |
| Unrouted read shape | Yes | 240 of 240 | 240 of 240 | 240 of 240 |
| Completion, `dma_send` | Yes | 128 of 128 | no case | no case |
| Completion, Tensor-staged | No | no case | 0 of 64 | 0 of 64 |
| Card-to-card pair | Yes | 2 of 2 | 1 of 2 | 2 of 2 |
| Window and core reads | Yes | 272 of 272 | 272 of 272 | 272 of 272 |

The `Inputs` column answers whether the family's expected value is computable
from the inputs of its own case. The unrouted read shape covers the retired
outcome, the DRAM address the partition names, the four zero words that DRAM
answers through `DRAM_BASE` and the absence of the planted tag. The unrouted
words of the fresh run follow the partition entry each case names, which the
section [The Four-Card Partition](#the-four-card-partition) specifies and
which the three runs of this table answer one response apiece to.

<a id="unrouted-data-aperture-entries"></a>

## Unrouted Data-Aperture Entries

### Rule

A data-aperture entry at or above the peer count that belongs to the running
card's own DRAM partition is unrouted. The shape of the read follows from the
case inputs: the read retires, the same launch reads the DRAM the partition
names through `DRAM_BASE` and finds four zero words there, and the tag the
sender planted appears in none of the four words the aperture answers.

The four words themselves follow the partition entry the read names, which
the section [The Four-Card Partition](#the-four-card-partition) specifies
from the fresh run. The model of the verifier below predates that section:
it checks the one candidate a constant fixed before the run offers, the zero
landing line, and counts every read that answers anything else as a
failure.

### Formula

For entry `e`, PE `p` and card `c`, with peer count `n`, running entry
`r = min(npu_vid, n - 1)` and `open(k) = n + k * (16 - n) / n`:

```
unrouted(e)       = e >= n and (holder(e) == r or open(r) == e)
holder(e)         = max { k < n : open(k) <= e }
alias(e, p)       = 0xc000000000 + 0x100000000 * (e - open(holder(e)))
                    + 0x20000000 * p + 0xeb000
mirror(e, p, c)   = [0, 0, 0, 0]
alias_outcome     = 0
outcome           = Retired
tag(e, p)         = 0xa5a5000000000000 | e << 8 | p,  tag not in sample
sample(e, p, c)   = [0, 0, 0, 0]   the candidate the verifier checks
```

With `n = 1`, every entry from 1 through 15 is unrouted, which gives 15
entries times 8 PE sub-entries times 2 cards, or 240 reads per run.

### What the device returned

Each of the three runs recorded before the fresh one answers one four-word
response on all 240 of its reads, on both cards, on every entry and on every
PE sub-entry:

```
e123cbcb  0xf768000000000065 0xf768000000007821
          0xf768000000007829 0xf768000000007831
c272e85e  0xf76800000000006c 0xf768000000007829
          0xf768000000007831 0xf768000000007839
ea6d74c3  0x0                0x0
          0x0                0x0
```

The two nonzero runs agree on the shape of a word: `0xf768` in bits 48
through 63, zero in bits 16 through 47, and words one through three rising in
steps of eight. Word for word, `e123cbcb` sits below `c272e85e` by 7, 8, 8 and
8. The shape fixes 48 of the 64 bits of a word and names none of the
remaining 16.

The three runs share every case input and all 40 shared-field readings,
including every firmware callback address and every window queue head. Run
`ea6d74c3` differs in the task only: its window task issues the aperture read
alone, while the later two add a second descriptor that reads the DRAM the
partition names into a second landing line of the same launch.

### Candidates and their scores

`UNROUTED_CANDIDATES` in `hack/polytime/furiosa-npu/verify-rngd-multi-pe.py`
names every response a constant fixed before a run offers, and
`candidate_scores` counts the reads each one predicts:

| Candidate | `e123cbcb` | `c272e85e` | `ea6d74c3` |
| --- | --- | --- | --- |
| `zero-landing-line` = `[0, 0, 0, 0]` | 0 of 240 | 0 of 240 | 240 of 240 |
| `high-half-pattern` | 240 of 240 | 240 of 240 | 0 of 240 |

`zero-landing-line` takes its words from three places fixed before any run:
the value the window rule predicts for an aperture address no PE window
serves, the value the DRAM alias read of the same launch answers, and the
value run `ea6d74c3` answered on all 240 of these reads.
`high-half-pattern` is the one shape the two nonzero runs share, and it names
no response.

`transport.rs` carries no response constant; the words appear in it only as
the readings its documentation repeats. `pcie.rs` and `pcie_mapping.rs` carry
none of the eight recorded words.

`adopted_candidate` takes a candidate as the expected value of the family as
soon as it predicts every unrouted read of the run under test. None does for
the pinned run, so all 240 of its reads count as failures, and
`recomputation_failures` in `tests/reference/rngd-multi-pe.json` holds exactly
those 240 case names. `rngd-multi-pe-probe` checks the same candidate row by
row, so a fresh run's own verdicts and the verifier's recomputation agree.

<a id="the-four-card-partition"></a>

## The Four-Card Partition

The fresh run reads the same 240 unrouted cells three times on one boot, in
three task shapes, and reads one cell again in each of four sessions. Its 728
unrouted answers follow the entry and the card. The data aperture is cut for
the four cards the host carries, whatever peer count the session publishes,
and each read answers what its own partition entry names.

Two commands state the rule, count the rows it names and set the four runs
beside each other:

```
python3 /mnt/build/polytime-npu-work/confirm-unrouted-rule.py
python3 /mnt/build/polytime-npu-work/compare-earlier-entries.py
```

### What a row carries as an input

Each of the 240 aperture-only rows carries `aperture` `get_base_raw`, `entry`
1 through 15, `pe` 0 through 7, `landing` `0xc010a08040`, `record`
`0xc010a08000`, `offset` `0xeb000`, `num_peers` 1, `running_entry` 0, `reads`
1, `read_order` `aperture`, `shape` `aperture-only` and `session` `null`,
under the card its `chip` field names, 1 or 0. It also carries
`derived.alias`, `derived.candidate`, `derived.source`,
`derived.first_source`, `derived.tag`, `derived.first_landing`,
`derived.second_landing`, `derived.second_source`,
`derived.aperture_landing_line` and `derived.entry_role`, each a function of
the entry and the PE, and the four host counters `card_launch_index`,
`card_session_index`, `launches_in_session` and `host_elapsed_ms`, which the
launch reports rather than the case fixes.

Three of those fix a row: the card, the entry and the PE. The other twelve
inputs hold one value over all 240 rows, the derived fields follow the entry
and the PE, and the host counters count launches.

### The three shapes

`derived.aperture_landing_line` names the line that holds the aperture
answer: line 0 in the two shapes that read the aperture first, line 1 in the
shape that reads the DRAM alias first.

```
  aperture-only       aperture   6  alias   0  first_line   6
  aperture-then-alias aperture   6  alias  78  first_line   6
  alias-then-aperture aperture   6  alias  78  first_line  78
  aperture-then-alias aperture equals aperture-only on 240 of 240
  alias-then-aperture aperture equals aperture-only on 240 of 240
  alias-then-aperture alias equals the other shape on 240 of 240
```

The aperture answers the same four words in all three shapes, cell for cell,
so neither a second descriptor nor its order reaches the answer. The 78
distinct tuples of the third shape belong to its DRAM alias read, which lands
on line 0 there, and both shapes that issue that read answer the same 78.

### The three answer groups

```
  high-half words 0xf76800000000005e 0xf768000000007819
                  0xf768000000007821 0xf768000000007829
  counts {'high-half': 56, 'zero': 178, 'data': 6}
  high-half  56 cells, PEs [0, 1, 2, 3, 4, 5, 6, 7]
            card,entry [(0, 4), (0, 5), (0, 6), (1, 1), (1, 7), (1, 8), (1, 9)]
  data        6 cells, PEs [0]
            card,entry [(0, 7), (0, 10), (0, 13), (1, 4), (1, 10), (1, 13)]
  zero      178 cells, PEs [0, 1, 2, 3, 4, 5, 6, 7]
            card,entry pairs 23
```

The groups follow the entry and the card. Within an entry the eight PE cells
answer alike, except on the six entries whose PE 0 carries words.

### The rule

For entry `e`, PE `p` and card `c`, with `open(k) = 4 + 3k`, the entry at
which `pe.h get_base_raw_dram` opens card `k` when `num_npu` is 4:

```
npu(c)          = the npu_id card c publishes in its identity phase
target(e)       = the PE window of card e                for e < 4
                = block (e - 4) % 3 of card (e - 4) / 3  for e >= 4
answer(e, p, c) = fill              when target(e) names card npu(c)
                = [0, 0, 0, 0]      when target(e) is the PE window of
                                    another card
                = dram(k, off, p)   when target(e) is block off of card k
                                    and k differs from npu(c)
dram(k, off, p) = the four words card k holds at
                  0xc000000000 + 0x100000000 * off + 0x20000000 * p
                  + 0xeb000
fill            = one four-word pattern the boot fixes
```

Card 1 publishes `npu_id` 1, so entry 1 is its own PE window and entries 7
through 9 its own three blocks: those 32 cells answer the fill. Card 0
publishes `npu_id` 0, so entries 4 through 6 are its own blocks and its own
PE window sits at entry 0, which this phase does not read: its 24 cells
answer the fill. The 40 cells that name another card's PE window answer four
zero words. The cells that name another card's DRAM answer that card's own
words, and each card holds words at offset `0xeb000` of its block 0 and zero
at blocks 1 and 2, so one cell of each peer block carries them.

### The peer DRAM

```
  card 1 entries [4, 5, 6] against card 0 own DRAM: 24 of 24 equal
    entry 4 pe 0 0x410b40e8c095c08c = card 0 block 0 offset 0xeb000
  card 0 entries [7, 8, 9] against card 1 own DRAM: 24 of 24 equal
    entry 7 pe 0 0x407bbfcbc08cbfcf = card 1 block 0 offset 0xeb000
  entries [10, 11, 12] name card 2: the two readers agree on 72 of 72 cells
  entries [13, 14, 15] name card 3: the two readers agree on 72 of 72 cells
```

Card 1 reading entries 4 through 6 answers what card 0's own DRAM alias read
answers on all 24 cells of the shape, and card 0 reading entries 7 through 9
answers card 1's on all 24. The one cell of each direction that carries words
matches word for word. Entries 10 through 15 name cards 2 and 3, which this
run never opened: the two readers answer the same words on all 144 of those
cells across the three shapes, and the two cells that carry words sit where
the rule puts them, at each card's block base at PE 0.

### Coverage

```
  identity chip -> npu_id {1: 1, 0: 0}
  own DRAM from each card's own alias reads: 240 cells, 80 nonzero
  blocks 0 to 2, the ones a four-card aperture reaches, carry data
  at 2 of 48 cells, as (card, block, pe): [(0, 0, 0), (1, 0, 0)]
  rows by the role of the entry, over the three shapes
    open, card 2 or card 3  288
    own-block               144
    own-window               24
    peer-block              144
    peer-window             120
  the rule names the words of 432 of 720 rows, misses 0

  rows by predicted group {'high-half': 168, 'zero': 534, 'data': 18}
  the group rule names 720 of 720 rows, misses 0
  and 8 of 8 session-phase rows
```

The rule names the group of all 720 shape rows and all 8 session rows and
misses none. It names the four words of 432 rows:

- 120 rows from the case inputs alone, the entries that name another card's
  PE window, which answer four zero words.
- 168 rows from the fill pattern, which one reading of the boot fixes.
- 144 rows from the peer card's own alias read, recorded in the same run.

The remaining 288 rows name a source this run never read directly, the DRAM
of card 2 or card 3, and the rule names their words as soon as a run reads
those two cards.

### The fill pattern

```
  word 0 0xf76800000000005e high 0xf768 mid 0x0 low 0x005e
  word 1 0xf768000000007819 high 0xf768 mid 0x0 low 0x7819
  word 2 0xf768000000007821 high 0xf768 mid 0x0 low 0x7821
  word 3 0xf768000000007829 high 0xf768 mid 0x0 low 0x7829
  steps between the low halves [30651, 8, 8]
  rows answering exactly these words 172, distinct fill tuples in the run 1
  rows by card and shape
    card 1 alias-then-aperture 32, aperture-only 32, aperture-then-alias 36
    card 0 alias-then-aperture 24, aperture-only 24, aperture-then-alias 24
```

The high half is `0xf768` in each of the four words and bits 16 through 47
are zero, so the pattern fixes 48 of the 64 bits of a word. Words 1 through 3
rise in steps of eight and word 0 sits `0x77bb` below word 1. The run carries
one fill tuple: every row that answers the pattern answers these same four
words, on both cards, in every shape and in every session.

### Sessions, launches and the boot

```
  session0-card1-npu  session 2 launch 362 elapsed    572 ms
    aperture 0xf76800000000005e alias 0x407bbfcbc08cbfcf
  session1-card1-npu  session 3 launch 363 elapsed   1055 ms
    aperture 0xf76800000000005e alias 0x407bbfcbc08cbfcf
  session2-card1-npu  session 4 launch 364 elapsed   1533 ms
    aperture 0xf76800000000005e alias 0x407bbfcbc08cbfcf
  session3-card1-npu  session 5 launch 365 elapsed   2012 ms
    aperture 0xf76800000000005e alias 0x407bbfcbc08cbfcf
  session0-card0-npu  session 2 launch 362 elapsed 500173 ms
    aperture 0x0                alias 0x410b40e8c095c08c
  session1-card0-npu  session 3 launch 363 elapsed 500653 ms
    aperture 0x0                alias 0x410b40e8c095c08c
  session2-card0-npu  session 4 launch 364 elapsed 501133 ms
    aperture 0x0                alias 0x410b40e8c095c08c
  session3-card0-npu  session 5 launch 365 elapsed 501613 ms
    aperture 0x0                alias 0x410b40e8c095c08c
  card 1: 1 distinct aperture reading over the four sessions
  card 0: 1 distinct aperture reading over the four sessions
```

Each card answers one reading across its four sessions, and the shapes phase
of session 1, 360 launches earlier, answers the same. Nothing advances per
session and nothing per launch: the pattern is fixed for the boot. Across
boots it moves by a constant step. In the order the runs were recorded, word
0 reads `0x6c` in `c272e85e`, `0x65` in `e123cbcb` and `0x5e` here, each 7
below the one before it, and words 1 through 3 each 8 below.

### What stays open

The four words of the fill. No case input names them, one boot holds one
tuple, and the step between boots rests on the three runs that answer the
pattern.

The DRAM of cards 2 and 3. Those 288 rows name a source, and a run that opens
all four cards in one session set and reads each card's own DRAM at blocks 0
through 2 names their words.

The three earlier runs. Each answers four zero words at entry 0 and one value
at every entry from 1 through 15:

```
Z the eight cells answer four zero words each
F the eight cells answer the fill pattern each
D the cells differ: PE 0 answers words, the other seven answer zero
. the phase does not read that entry
  e123cbcb card 0 entries 0-15: Z F F F F F F F F F F F F F F F
  e123cbcb card 1 entries 0-15: Z F F F F F F F F F F F F F F F
  c272e85e card 0 entries 0-15: Z F F F F F F F F F F F F F F F
  c272e85e card 1 entries 0-15: Z F F F F F F F F F F F F F F F
  ea6d74c3 card 2 entries 0-15: Z Z Z Z Z Z Z Z Z Z Z Z Z Z Z Z
  ea6d74c3 card 3 entries 0-15: Z Z Z Z Z Z Z Z Z Z Z Z Z Z Z Z
  62897cb3 card 1 entries 0-15: . F Z Z D Z Z F F F D Z Z D Z Z
  62897cb3 card 0 entries 0-15: . Z Z Z F F F D Z Z D Z Z D Z Z
```

The fresh run answers a four-card cut of the aperture, and the two earlier
nonzero runs answer as if every entry from 1 through 15 named the running
card itself. No run records the partition width the driver programmed into
the aperture, so a further run records that width, reads the same 240 cells
and reads every card's own DRAM at blocks 0 through 2.

Entry 0. The unrouted phase reads entries 1 through 15, so this run carries
no reading of entry 0 to set beside the four zero words each earlier run
answers there.

<a id="dma-completion-selectors"></a>

## DMA Completion Selectors

### Rule

`TRAMPOLINE_COMPLETE_DMA | id` answers by the number of PCIe DMA requests the
task issues before it, a case input the probe fixes when it builds the task. A
session that issues none holds the selector until the session timeout. A task
that calls `shared->dma_send` `id + 1` times and then enters
`TRAMPOLINE_COMPLETE_DMA | identifier` ends its launch with a nonzero status.

### Formula

For identifier `i` in 0 through 31 and card `c`:

```
selector(i)                 = 0x300 | i
answer(i, c, 0 sends)       = "missing or mismatched IPC completion"
answer(i, c, i + 1 sends)   = "RNGD task launch failed"
```

Each send is `dma_send(0xc010a0c000, 0xc010a0e000, 0x20)`, and the task
enters the selector once for each send in issue order. `Session::execute_task`
(`src/arch/furiosa/rngd/runtime.rs`) reads the record back only after a
launch that completes, so a failed launch publishes no identifier list,
request count or completed selector, and the run names neither the identifier
`dma_send` answers nor which of the two calls ends the task.

### Coverage

The formula explains 64 of the 64 bare-selector cases
(`trampoline-unissued-dma-id0` through `id31` on both cards) and 64 of the 64
issued cases (`trampoline-complete-dma-id0` through `id31` on both cards) of
run `e123cbcb`.

The run carries two request counts only, zero and `id + 1`. The rule states
that those two groups answer apart and uniformly, and it names no answer for
a count between them, so a task that issues `s` requests and then waits on an
identifier at or above `s` separates "the launch issued a request" from "the
launch issued this identifier". No recorded run carries such a case.

Runs `c272e85e` and `ea6d74c3` staged a Tensor DMA under `dma_tag_id = i`
instead of calling `dma_send`, so their 64 completion cases each carry a
different case input and sit outside this rule. Their answers follow the card:
card 1 of `c272e85e` ended all 32 with a nonzero status while card 0 held 31
and ended identifier 7 with a nonzero status, and both cards of `ea6d74c3`
held all 32. No formula over the identifier gives both cards of `c272e85e`.

<a id="card-to-card-receive"></a>

## Card-to-Card Receive

### Rule

Two cards booted as separate single-chip sessions each hold entry zero of
their own space. The send names the sender's own entry and waits for a PE of
that card to drain it, so it holds. The receive enters
`0x100 | (npu_vid * 8 + pe_id)` of the sender, which names peer 0, the
receiving PE's own peer id. A session that publishes one peer runs no PE that
writes that mailbox, so the receive holds as well, whatever peer the selector
names.

### Formula

For a direction from card `s` to card `d`, both with `npu_vid` 0 and
`pe_id` 0, and `num_peers(d)` the peer count card `d` publishes in its
identity phase:

```
selector       = 0x100
answer(s, d)   = "send missing or mismatched IPC completion
                  receive missing or mismatched IPC completion"
                 when num_peers(d) = 1
```

The peer count is a session input the receiving card publishes before the
pair phase runs, so the expectation reads no answer of the direction it
predicts.

### Coverage

The formula explains both directions of run `e123cbcb`, both directions of
run `ea6d74c3`, and the `npu1-to-npu0` direction of run `c272e85e`: five of
the six recorded directions.

It misses the sixth. Run `c272e85e` answered
`send missing or mismatched IPC completion receive RNGD task launch failed`
to its `npu0-to-npu1` direction, on the inputs every holding direction
carries: selector `0x100`, peer 0, receiving `npu_vid` 0, receiving `pe_id` 0
and one published peer. No recorded input separates that receive from the
five that hold. In the same run, card 1 ended all 32 of its Tensor-staged
completion waits with a nonzero status while card 0 held 31 of its own, so
the refusal follows card 1 of that run rather than any input of the case. A
run that carries that answer counts the direction as a failure.

<a id="reproduced-families"></a>

## Reproduced Families

Every phase of the pinned run re-derives from the inputs of its own cases,
from the values `pe.h` and `tuc.h` publish and from the identity the session
publishes. The `Open` column counts the rows of a phase whose recorded value
none of those three sources fixes.

| Phase | Cases | Open | Rule |
| --- | --- | --- | --- |
| `shared-fields` | 40 | 16 | The live shared tail and the two task slots |
| `address-helpers` | 1568 | 0 | The `pe.h` entry arithmetic |
| `dram-entries` | 272 | 0 | `get_base_raw_dram` |
| `peer-selectors` | 256 | 0 | `0x100 \| (npu_vid * 8 + pe_id)` |
| `request-word` | 2048 | 0 | The four `dma_w_operand0_t` fields |
| `remote-windows` | 512 | 240 | A window reads zero at its own offset |
| `fusions` | 28 | 0 | The four-slot descriptor map |
| `slot-masks` | 16 | 0 | The four-slot descriptor map |
| `trampoline` | 134 | 2 | The exit status and the completion selectors |
| `message-send` | 256 | 0 | A send returns from every entry but its own |
| `message-loopback` | 2 | 0 | An own-entry send holds a one-PE session |
| `card-to-card` | 2 | 0 | A one-peer session holds a receive |

The twelve phases carry the 5134 cases of the run and leave 258 of them
open. The 240 unrouted reads answer the words the section above records.
Fourteen shared-tail rows carry a firmware callback address the run reads
and no case input names: `prepare_tuc_clock_control`, `dma_send`,
`msg_send`, `panic`, `trampoline`, `span_enter` and `span_leave`, on each
card. Two shared-tail rows carry `self_remote_base`, which the identity task
writes from its own live `npu_vid` and `pe_id` before the copy, so a check
over that identity reads back the value the task published. The run fixes
that address to its entry alone: each card read all sixteen data-aperture
entries in the window phase and the device answered entry zero apart from
the other fifteen, while the eight PE sub-windows of that entry answered
alike. Two trampoline rows carry the words the controller wait returns on an
idle queue, `0x2b210` and `0x2`, which no case input names.

<a id="verification"></a>

## Verification

The verifier reads the pinned evidence when it is given no run, and writes
every derived field again from the rows that file carries:

```
python3 hack/polytime/furiosa-npu/verify-rngd-multi-pe.py
```

```
{"output": ".../tests/reference/rngd-multi-pe.json",
 "source": ".../tests/reference/rngd-multi-pe.json",
 "cases": 5134, "misses": 307, "recomputation_failures": 240,
 "unrouted_reads": 240, "unrouted_predicted": 0,
 "candidate_scores": {"zero-landing-line": 0, "high-half-pattern": 240},
 "multi_pe_verified": false}
```

It exits 1 while any recorded verdict reads `false` or any recomputation
misses.

`recomputation_failures` counts the cases whose device answer the verifier's
own model misses: the 240 unrouted reads, and nothing else in this run.
`misses` counts the recorded rows whose `matches_model` reads `false`, the
verdict the probe formed on the accelerator host when it printed the row: 240
unrouted reads, 64 issued completion cases, 2 card-to-card directions and the
summary row. The probe now carries the three rules above, so a fresh run
records each verdict from them and the 64 completion cases and 2 directions
turn.

The verifier separates the recorded answers from any prediction. A copy of
the run whose 240 unrouted answers read `0x1 0x2 0x3 0x4` records

```
{"cases": 5134, "misses": 307, "recomputation_failures": 240,
 "unrouted_reads": 240, "unrouted_predicted": 0,
 "candidate_scores": {"zero-landing-line": 0, "high-half-pattern": 0},
 "multi_pe_verified": false}
```

and a copy whose 240 unrouted answers read four zero words records
`recomputation_failures` 0 with `unrouted_predicted` 240, because the
`zero-landing-line` candidate then predicts every read of that run.

The earlier verifier took the expected response from the run's own first
retired unrouted read. It answered `recomputation_failures` 0 on the recorded
run and `recomputation_failures` 0 on the same copy whose 240 unrouted answers
read `0x1 0x2 0x3 0x4`, so the count it reported held whatever the device
returned. It also required a run argument and answered
`error: the following arguments are required: run` without one.

`tests/multi_pe.rs` checks every recorded window, completion and
card-to-card answer against the same rules, with the aperture arithmetic, the
partition roles and the DRAM aliases written from the embedded `pe.h` at the
head of the test file rather than read back from the crate:

```
CARGO_TARGET_DIR=/mnt/build/polytime-npu-work/target cargo test --offline \
  -p polytime-machine-npu --all-features --test multi_pe
```

```
test result: ok. 30 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

<a id="a-fresh-two-card-run"></a>

## A Fresh Two-Card Run

One run on two cards settles what the three earlier runs leave open. The
owner ran it on the accelerator host on 2026-09-23, with `BOOT` and
`FIRMWARE` the images the pinned run used:

```
T=/mnt/build/polytime-npu-work/target
R=/mnt/build/polytime-npu-work/runs/multi-pe-fresh.jsonl
CARGO_TARGET_DIR=$T cargo run --offline -p polytime-machine-npu \
  --all-features --example rngd-multi-pe-probe -- 1 BOOT FIRMWARE 0 > $R
python3 hack/polytime/furiosa-npu/verify-rngd-multi-pe.py $R \
  --binary $T/debug/examples/rngd-multi-pe-probe
```

The run carries the 2566 cases of the current probe and five new phases:

1. **The unrouted response against a quiet launch.** Repeat the 240
   unrouted reads three times in one session, 720 reads in the run and 360
   on each card: once with the window task that issues the aperture read
   alone, once with the task that adds the DRAM alias read, and once with a
   task that issues the alias read first and the aperture read second. The
   run answers that the three shapes give the same four words cell for
   cell, so the response names the partition entry the read carries and not
   the landing line, and the section [The Four-Card
   Partition](#the-four-card-partition) specifies what it names.
2. **The unrouted response across four sessions of one boot.** Read one
   entry, close the session, reopen it and read the same entry again, four
   times, 4 reads on each card. The two nonzero runs differ word for word by
   7 in word 0 and by 8 in words 1 through 3, so a rule that names the words
   names a counter. The run answers that the counter holds for the boot:
   each card answers one reading across its four sessions and across the
   360 launches that separate them from its shapes phase.
3. **The completion selector against a request count between the two
   groups.** For each `s` in 1 through 9 and each identifier `i` in 0 through
   8, run `pcie_completion_probe` with `sends = s` and the selector `0x300 |
   i`, 81 cases per card. The recorded runs carry `i = s - 1` only, so each
   identifier meets a send count below, at and above its recorded one, and
   this phase separates "the launch issued a request" from "the launch
   issued this identifier".
4. **Which call ends the task.** For each `s` in 1 through 32, run
   `transport::pcie_send_only_probe(s, source, destination, size, record)`,
   already in the crate: it runs the issue loop of `pcie_completion_probe`
   word for word and exits with status zero without entering any trampoline
   selector. A launch that reports `Launched` with marker one and publishes
   `s` identifiers shows that `dma_send` returns and leaves the exit intact,
   so the completion selector ends the `pcie_completion_probe` launch. A
   launch that ends on "RNGD task launch failed" shows that the requests
   alone end it. Either answer also publishes the identifier `dma_send`
   returns for each request, which no recorded run carries.
5. **The card-to-card receive, repeated.** Run both directions eight times,
   reopening both sessions at the head of each direction and recording the
   order in which the directions run. One direction of run `c272e85e`
   refused while five other recorded directions held; eight repetitions per
   direction say whether the refusal follows the card, the direction, the
   order or nothing the run records.

The run closes the multi-PE row when the 240 unrouted reads answer a
candidate a constant fixed before the run names, the completion selector
answers its request count, both card-to-card directions answer the peer
count the receiving card publishes, and the two `self_remote_base` slots
answer a source outside the launch that wrote them. The fourteen firmware
callback addresses stay open by their nature: the run reads them and no case
input names them.
