# Round 001 — 심사표 아카이브 (동결 PDF abfcebf7…f0331d, 10p)

심사자 3인 독립·무기억·PDF 단독 입력. Accept 요소는 목록으로 축약, 비-Accept 행은 원문 그대로 보존.

## Reviewer 1 (systems; 재시도 실행분)

Accept: 3,4,11,12,13,14 / M1–M4, M6, M8, M9, M11–M14, M16, M18–M27, M29–M33, M35–M38, M40–M42, M44–M51 (M49 포함).

비-Accept (전부 Minor Revision):
| Element | Page/Locator | Violated | Chain (요지 원문) |
|---|---|---|---|
| 1 Title | p.1; p.3 §4.1; p.6 Table 2 | M5/M48 spirit | "over CXL" promised; Table 2 has no CXL device; every measurement intra-host; spec-level binding not signaled by title. |
| 2 Abstract | p.1; §6.3; §7.2 | M5/M39 | "wins from 256 MiB onward" unqualified while grid shows 0.494 at 256-KiB/credit-64; scope (64-KiB/16-credit sweep config) omitted. |
| 5 Rules | §6.3; §7.2 | M43 | slope band values never printed; "within the declared bands" unverifiable. |
| 6 Theorems | §1; §5.2–5.3; Table 1 | M5 | "proves the contract sufficient" but no theorem takes ρ∈L_ctr as hypothesis; P1–P7→Table-1 bridge unprinted. |
| 7 Design | §4.1; Table 2; Fig.3/Table 3 | hidden assumption | placement named "fabric" imports CXL connotation into UPI data; gated classes asserted as "the transfer classes the architecture operates in" without derivation. |
| 8 Controls | §6.2; Table 2; §7.2 | fairness | credits added to TCP beyond kernel flow control without rationale; confirmatory win depends on operating class justified by uncited premise (Wasm small-transfer regime). |
| 9 Stats | §6.2; Table 3 caption; Fig.3 | M43 | "retained" undefined; 5→1 collapse statistic unstated; if discretionary, 2^-11 exactness fails. |
| 10 Results | §7.2 vs §6.3 | M14/M43 | 24 gated cells not derivable from printed 3×3 spec (fold/transport doubling undeclared). |
| 15 Readability | §1; §4.2 | first-use | "chunking, credits, folds", "retained block/seeded campaign" pre-definition; "ambient graph element" never defined. |
| M5 | §1; §5.3 | M5 | "proves sufficient" exceeds printed propositions. |
| M7 | §7.2; §1 | M7 | "honestly", "deliberately" self-characterization. |
| M10 | Fig.3/Fig.4 captions | M10 | interpretive result-narration inside captions. |
| M15 | Abstract | M15 | 60+ word sentence, five comma clauses. |
| M17 | §1; §7.1; §9 | M17 | payment-metaphor epigrams ×3. |
| M28 | §4.2 | M28 | "Parallel, reverse, self, ambient, nested … inadmissible" — ambient undefined. |
| M34 | §1 vs §4.2/§6.2 | M34 | folds/retained/seeded first-use unresolved. |
| M39 | §7.2; Abstract | M39 | "small-transfer regime that WebAssembly streaming occupies" uncited; 256-MiB claim past fixed config. |
| M43 | §6.2–6.3; §7.1–7.2 | M43 | four reconstruction gaps (bands, retention, collapse, 24-cell). |

## Reviewer 2 (theory)

Accept: 8,12,14 / M2, M6, M8, M10–M13, M16, M18, M20–M26, M29–M32, M35, M37, M40–M42, M44–M47, M50, M51.

비-Accept:
| Element | Verdict | Page/Locator | Violated | Chain (요지 원문) |
|---|---|---|---|---|
| 1 Title | Minor | p.1; §4.1; Table 2 | M5/M39 | titled transport never instantiated; spec-citation only. |
| 2 Abstract | Minor | p.1 | M36/M15/M14 | contribution precedes results, ends on results; "three theorems" vs unnumbered proof-less non-entailment; 48-word sentence. |
| 3 Core claim | **Major** | Abstract; §1; §5.3 | M39/M5; M2 | no printed ρ∈L_ctr ⇒ Φ; no lemma deriving Table-1 premises from P1–P7; sufficiency asserted never proven. |
| 4 Contributions | Minor | §1 bullets | M37/M39 | bullet 1 "proved sufficient" absent; bullet 2 "three theorems" miscounts (Thm2 premised on Table 1, Thm3 on witness). |
| 5 Rules | Minor | §6.2; §6.3 | M42/M14 | "retained" domain undefined ex ante; "require … admit either outcome" contradiction in one sentence. |
| 6 Theorems | **Major** | §5.3; §4 | M14/M27/M34 | (a) Thm3 asserts "lock-transition set", proof concludes "blocking-transition set", neither defined; (b) proof rests on unmodeled "credit"; (c) Thm1 substantive step asserted; (d) Thm2 "live allocation" undefined + final step outside premises; (e) Prop 1 witnesses not exhibited. |
| 7 Design | Minor | §6.3; §7.2 | M43 | 9-cell grid vs 24 gated cells; ×2×2 undeclared. |
| 9 Stats | Minor | §6.2; §7.1 | M42/M14 | exactness conditional on retention rule that is unprinted. |
| 10 Results | Minor | §6.3; §7.2 | M14 | slope band absent → "within the declared bands" uncheckable. |
| 11 Related | Minor | §4.1; §8/Table 4 | coverage | memory-consistency-model lineage row absent though Vis/Atm are memory-model content. |
| 13 Conclusion | Minor | §9; Table 2 | M5/M39/M48 | "Streams built on fabric memory need not move bytes" generalizes to unexercised hardware class. |
| 15 Readability | Minor | §4.2; §5.1; §7.2 | M28/M15/M7 | "available-to-spent" unparseable; semicolon chains; "honestly"/"deliberately". |
| M1 | Minor | §5.3 | M1 | expert stopped by undefined set/unmodeled credit/absent sufficiency proof. |
| M3 | Minor | §1; §5.3 | M3 | first-line formal objections left open. |
| M4 | Minor | §5.1; §4.2 | M4 | erasure sentence 3 semicolon clauses; TCB sentence 10-item enumerations. |
| M5 | Minor | Title; §9 | M5 | over-CXL/fabric-memory scope. |
| M7 | Minor | §7.2; §1; §9 | M7 | self-expressive wording ×3. |
| M9 | Minor | Abstract; §7.2–7.4 | M9 | falsifier outcomes and grid have no visual encoding. |
| M14 | Minor | Thm3; §6.3; §7.3 | M14 | lock- vs blocking-transition two coins undefined; 9 vs 24 cells. |
| M15 | Minor | Abstract; §4.2 | M15 | 48-word sentence; TCB sentence. |
| M17 | Minor | §1; §7.1; §9 | M17 | aphorisms ×3. |
| M19 | Minor | §5 heading | M19 | "The Transport-Erased Contract" paper-coined heading. |
| M27 | Minor | Thm3 vs §6.3/§7.3; §1; Table 4 | M27 | lock/blocking drift; predecessor named four ways; folds/credits first-use. |
| M28 | Minor | §4.2 | M28 | "available-to-spent" states nonexistent in Fig.2(a). |
| M33 | Minor | Abstract; §4.1–4.2; Thm3; §6.2 | M33 | coins without in-body definition: lock-transition set, coordination words, available-to-spent, retained. |
| M34 | Minor | §1; Thm3 proof; §6.1/Table 2 | M34 | credits/folds late definitions; credit load-bearing in proof. |
| M36 | Minor | Abstract | M36 | order ends on results, not contribution. |
| M38 | Minor | §1 final para | M38 | differentiation fused into roadmap, not standalone. |
| M39 | **Major** | Abstract; §1; §5.3 | M39 | claim of proof without proof (sufficiency). |
| M43 | Minor | §6.3; §7.2 | M43 | bands unprinted; 24-cell factors undeclared. |
| M48 | Minor | §9 | M48 | fabric-memory hardware-class breadth. |
| M49 | **Major** | §6.2 | M49 | "five conditions … = five; milestone requires six conditions" (실용성 실험 조건 수로 오독). |

## Reviewer 3 (methodology)

Accept: 9,11,12 / M1–M3, M6, M8, M9, M11, M12, M16, M18–M24, M26, M30–M33, M35, M37, M38, M40, M42, M44, M46–M48, M50, M51.

비-Accept:
| Element | Verdict | Page/Locator | Violated | Chain (요지 원문) |
|---|---|---|---|---|
| 1 Title | Minor | p.1; §4.1; Table 2 | M7 risk; M25 | titled substrate never instantiated/measured; fabric = cross-socket UPI. |
| 2 Abstract | Minor | sentences 8–11 | M36 | contribution before results; ends on results. |
| 3 Core claim | **Major** | Abstract; §1; §5 | M5 | "proves sufficient" → no P1∧…∧P7 ⇒ property statement exists; target never named. |
| 4 Contributions | Minor | §1 bullet 1 | M5/M37 | bullet misstates what is proved. |
| 5 Rules | Minor | §6.2; §6.3; §7.2 | completeness | "retained" undefined; band values unprinted. |
| 6 Theorems | Minor | §5.2 Prop 1 | verifiability | counterwords not displayed; inspection unreproducible. |
| 7 Design | Minor | §6.2–6.3; Fig.4 caption | M43/M25 | 5→1 collapse formula unprinted; sweep/grid placement and values unstated. |
| 8 Controls | Minor | Table 2 TCP row | verifiability | "requested" buffers; effectiveness only in out-of-PDF archive. |
| 10 Results | Minor | §7.1 vs Table 3; §7.2 | M14 | "between 1.06 and 1.21" excludes printed 1.2144; bands unprinted. |
| 13 Conclusion | Minor | §9 | M39/M5 | "in every retained block" drops 1-GiB qualifier; own data contain contrary blocks (0.661@1MiB, 0.494 grid). |
| 14 Format | Minor | Tables 1–2 | M29 | single-column tables read as violating full-width rule. |
| 15 Readability | Minor | Abstract s.9; §4.2 | M15/M28 | 61-word sentence; "available-to-spent" + elliptical "Affinity". |
| M4 | Minor | §§4.2–5.2 | M4 | undefined coins, unglossed shorthand, long enumerations. |
| M5 | **Major** | Abstract; §1; §5 | M5 | sufficiency claim without theorem (element 3 chain). |
| M7 | Minor | §7.2; §6.3 | M7 | "honestly"; "itself informative" self-commentary. |
| M10 | Minor | Fig.3/Fig.4 captions | M10 | interpretive conclusions inside captions. |
| M13 | Minor | §4.1 lead-in; §4.2 closing | M13 | 2-sentence and 3-sentence paragraphs. |
| M14 | Minor | §7.1 vs Table 3 | M14 | 1.21 vs 1.2144 (invalid downward rounding of an upper bound). |
| M15 | Minor | Abstract s.9 | M15 | 61-word sentence, four splittable units. |
| M17 | Minor | §1; §7.1; §9 | M17 | aphorisms ×3 (deletable without content loss). |
| M25 | Minor | Table 2; §4.1 | M25 | NUMA/DRAM/UPI undisclosed; TCP effectiveness unprinted. |
| M27 | Minor | §1; §6.2 | M27 | "folds" pre-definition; "stationary path"→guest mapping implicit. |
| M28 | Minor | §4.2 | M28 | "available-to-spent" single-occurrence, undefined. |
| M29 | Minor | Tables 1–2 | M29 | (동일 지적) |
| M34 | Minor | Abstract; §1; §4.2 | M34 | TCP unexpanded in body; "available-to-spent" coin. |
| M36 | Minor | Abstract | M36 | order chain of element 2. |
| M39 | Minor | §9; Abstract; §7.2 | M39 | unqualified conclusion + 256-MiB onward claim vs grid reversal. |
| M41 | Minor | Table 4 caption | M41 | "not a defect" pre-defense in caption. |
| M43 | Minor | §6.3; Fig.4 | M43 | placements/values/formula/bands absent. |
| M45 | Minor | §7.2 | M45 | ns/B read as composite unit. |
| M49 | **Major** | §6.2 | M49 | five conditions counted; "mandated six-condition design unmet" (조건 수 오독). |
