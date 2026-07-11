# Final Frozen Static and Visual Audit

Audit time: 2026-07-22 07:54:07 UTC  
Auditor role: fresh independent static/visual auditor  
Frozen candidate: `paper-indis-2026/main.pdf`

## Verdict and scope

No blocking static, integrity, nomenclature, citation, evidence-manifest, metadata, page-count, or rendered-layout defect was found in the frozen candidate. T01 is satisfied at SHA-256 `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`.

T02 is **not** completed or adjudicated by this report. The eight-consecutive-round sequence remains a separate pending determination, as required. Nothing in this report should be read as an overall PDF-only review verdict or as completion of T02.

The audit read `PAPER-GUIDELINE.md` in full, then inspected `main.pdf`, `main.tex`, `refs.bib`, `NOMENCLATURE.md`, `SOURCE-EVIDENCE.md`, `MILESTONES.md`, `reports/frozen-pdf.sha256`, `backups/frozen`, and `backups/round-01` through `backups/round-08`. It did not invoke Git, access `.git`, rebuild the manuscript, alter the PDF or manuscript, inspect or change branch state, run an experiment, or modify source/code/`contrib`. The only workspace write is this report. Page rasters used for visual inspection were generated outside the workspace in an ephemeral `/tmp` directory.

## Frozen-file integrity

The live PDF digest is exactly the digest recorded in `reports/frozen-pdf.sha256`:

`f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

The record also states 8 pages, 291 abstract words, code time `0 s`, and no Git/`.git`, source-code, or experiment change. The independent checks below reproduce the page and word counts and confirm the current public-interface file digests.

Every required artifact is byte-identical to its copy in all nine required backup directories: `frozen` plus `round-01` through `round-08`. This is 54/54 successful comparisons and 0 mismatches.

| Artifact | Live SHA-256 | Required backup matches |
|---|---|---:|
| `main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | 9/9 |
| `main.tex` | `aa189222f084745417384ee7c59d1094355da2cd4ec87a9c56e0177f371f4b58` | 9/9 |
| `refs.bib` | `209f1aa51bc5f92f3e884ba1259c82a1748f2d8d42f88346b9b5f5840f28887c` | 9/9 |
| `NOMENCLATURE.md` | `726f18b48ddd30d7033b3d088b926fdb5222dcd785bdfaf90718abc042ca4f21` | 9/9 |
| `SOURCE-EVIDENCE.md` | `08a343c3c2dc28afebd7bfaaac0cc9383f32c2f51c642cc28147e2600a53dc48` | 9/9 |
| `MILESTONES.md` | `2bb0901a9fcded0c941729e3e57df2bd2daaf7d7678fc032c27360879b31bd7d` | 9/9 |

## PDF identity, metadata, and format

| Property | Independently observed value |
|---|---|
| SHA-256 | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` |
| Pages | 8 |
| Page size | 612 x 792 points, US Letter |
| File size | 126,570 bytes |
| PDF version | 1.5 |
| Title metadata | `From Connectable to Connected: Separating Network Transfer Volume from Storage Placement in a Programmable Data Lake` |
| Author metadata | `Ho Kim and JongWon Kim` |
| Visible authors | Ho Kim and JongWon Kim |
| Visible affiliation | Department of AI Convergence, Gwangju Institute of Science and Technology; Gwangju 61005, Republic of Korea |
| Visible corresponding author | JongWon Kim (`jongwon@smartx.kr`) |
| Fonts | Five Type 1 fonts; all embedded, subset, and Unicode-mapped |
| PDF parse | All eight pages, one media box, and all font resources parsed successfully |

The title and author metadata exactly match the `\hypersetup` values in `main.tex`; the visible title and author line match the manuscript title and author block. The six-line `\author{...}` block, including affiliation, corresponding-author text, punctuation, and all three funding statements, has SHA-256 `fd2bffc23d9f0ed96d4c322f72b68c4d94b5c12e6e1b2d362600e20ec946f76f`. That block digest is identical in the live source, `backups/pre-final-label-adjustment/main.tex`, `backups/frozen/main.tex`, and every `round-01` through `round-08` copy. Page 1 visibly contains the same author, affiliation, corresponding-author, and funding material without clipping. The supplied spacing and punctuation in the immutable funding text were preserved rather than normalized.

## Eight-page top-to-bottom visual inspection

All eight pages were rendered at 180 dpi and inspected individually from the top edge to the bottom edge. No page has visible clipping, overlapping body text, missing glyphs, a table crossing its bounds, an obscured figure label, or content outside the page. The existing build log contains no overfull-box or undefined-reference warning; it contains two underfull vertical-box notices that produce no visible defect.

| Page | Top-to-bottom observation |
|---:|---|
| 1 | Full title, author/affiliation/corresponding-author block, one-paragraph abstract, index terms, Introduction opening, and immutable funding note are all visible. The abstract and funding note do not collide; both columns remain within bounds. |
| 2 | Introduction completes and Research Lineage begins. The three contribution bullets are aligned and unclipped. The Connectable/Connected distinction, B1--B3 language, and conventional roadmap sentence read continuously across the two columns. |
| 3 | Figure 1 is fully visible across both columns. Resource boxes, solid/dashed arrows, endpoint labels, Group B values, and caption do not overlap or clip. Table I fits one column; Related Work begins cleanly below it. |
| 4 | Related Work and Analysis Boundaries continue in normal two-column order. Citations, subsection headings, italics, dashes, and the network/storage criteria render correctly with no boundary overflow. |
| 5 | Table II spans the page width and remains legible with all five columns inside its rules. Analysis Boundaries completes, Network Transfer Volume is presented, and Storage Placement begins without visual collision. |
| 6 | Table III spans the page width; its dense environment, transport, unit, and license entries remain inside the table and page. Storage-placement prose resumes below it in two clean columns. |
| 7 | Tables IV and V occupy their respective columns with complete captions, rows, and rules. No cell text crosses a column or rule. Discussion follows beneath the tables and remains balanced and readable. |
| 8 | Conclusion is complete, followed by references [1] through [24]. Both reference columns terminate inside the page; URLs, diacritics, en dashes, and the repeated-author dash render without clipping or missing glyphs. |

## Abstract audit

The abstract is one source paragraph. Counting whitespace-delimited lexical items in the content between `\begin{abstract}` and `\end{abstract}`, excluding the environment commands, gives **exactly 291 words**. This is within the required 250--300 range and agrees with the frozen record.

Its sequence is intact:

1. problem/context: the Connectable and Connected layers and the cross-layer data-lake question;
2. predecessor limit: Group B reports a total without counter/interface/link separation and neither publication supplies a shared binding/invocation instance;
3. approach: compare the declared records with explicit completeness criteria and a digest-fixed source supplement, without assuming integration;
4. core result: retain the reported B1--B3 result while finding no separately reported storage--server volume or binding-to-invocation supplier relation;
5. bounded contribution: decompose Connected's central hypothesis into network-transfer-volume and storage-placement evidence.

The abstract's quantities, topology, negative-record scope, terminology, and conclusion agree with the body. It does not generalize a Group B result to the whole fabric or equate absence from the declared record with absence from the implementation.

## Citation and bibliography coverage

Static parsing found 32 citation commands, **24 unique cited keys**, and **24 defined bibliography entries**. The cited-but-undefined set is empty; the defined-but-uncited set is empty. The existing bibliography contains 24 `\bibitem` entries, and extracted PDF text contains no unresolved `[?]` or `??` marker. Page 8 visibly contains references [1]--[24].

The exact covered keys are:

`bazzaz2025hotspot`, `chakraborty2022skyhook`, `durner2023anyblob`, `jeong2025upp`, `kim2026connectable`, `kim2026connected`, `kwon2025dockerssd`, `lee2023aide`, `lu2025fusion`, `men2026duhu`, `moon2026offloadfs`, `pioli2024edge`, `reidys2023rackblox`, `sreekanti2020cloudburst`, `sun2025scalio`, `tang2024alluxio`, `vuppalapati2020snowflake`, `wang2026nvmeof`, `yang2021flexpushdown`, `zarkadas2023bpfof`, `zhang2019shredder`, `zhang2024dds`, `zhao2025rtsfaas`, and `zhong2022xrp`.

## Source-evidence manifest

`SOURCE-EVIDENCE.md` has 18 unique locator paths and 18 unique digest paths. The two sets are identical: there is no locator without a digest and no digest without a locator. Every file exists, every recorded SHA-256 matches its current bytes, and the greatest cited line number for every path is within the current file length.

| Evidence file | Digest result | Locator bound |
|---|---|---|
| `crates/wasm-direct/src/watcher.rs` | Match: `d60e51b1c20bada7a777780509d57a1855b4a67c2a376b2f288988ad4a9f4ee8` | 127 <= 198 |
| `crates/wasm-direct/src/gateway.rs` | Match: `ebe896793bd2ce85c98e418f72ebfe57d2872a43cdf4d2c0adbc298adab53373` | 220 <= 307 |
| `crates/wasm-direct-http-bindgen/src/rpc.rs` | Match: `399aea316d3bed284f42d7caa654836d67dac9b7801b4e408d9b90aa1fd147e8` | 155 <= 169 |
| `crates/wasm-direct-http/src/server.rs` | Match: `1e28f54afa44e6f328769e81fcdb1acc80bee3ed1ff455232260ee9fa6b09503` | 2267 <= 2269 |
| `crates/wasm-direct-http/src/h1.rs` | Match: `d23126795b368485a782ba2c394edc51c488f0180a1dfb68af4ad71e90c14ea7` | 28 <= 93 |
| `crates/wasm-direct-http/src/lib.rs` | Match: `86b51f6636ecb7b72145af632ff845006138d99ffbb53b037cd647bf6d9d535b` | 1155 <= 1423 |
| `scenarios/log-filter-http-server/src/lib.rs` | Match: `aeda96205468c541e7b219fc092b8a4ebacc32215415e27e471a2c423b929492` | 86 <= 87 |
| `crates/wasm-direct-core/src/epipe/builtins/filesrc.rs` | Match: `667fb58ed840efcd46f38a8df271bd6a46c0dc4587313eacea44f22a3ffbfb66` | 100 <= 165 |
| `crates/cdl/src/lib.rs` | Match: `58c21014c6ca36a7fefd53c12491558a7a78f088e49573db7ed93832e3d15b9f` | 375 <= 546 |
| `crates/wasm-direct-s3v4/src/lib.rs` | Match: `d204e207b78cb19d69f97eb63e3bc9aef40aad43476ae0a94e21b8616c0843ac` | 195 <= 196 |
| `models/s3/src/api/list_buckets.rs` | Match: `e004c431671df5e34d6dca8d94bb47422da8efb6df9a0e0c6ef4486428cac069` | 15 <= 34 |
| `services/s3/object-get/src/lib.rs` | Match: `8ee2b4078a51bc9fd955c5f40ec34a5969b1566a6a830fd7698250e3d3e66e00` | 29 <= 30 |
| `services/s3/bucket-get/src/get_bucket_versioning.rs` | Match: `7b427d41df9deb8678451e90e0b450d10888dfd83086fa16075b8b2890e0d7ff` | 21 <= 23 |
| `models/s3/src/api/get_bucket_versioning.rs` | Match: `83d48c43a38d45599da7ca286ac363e4afbe8aede8fa3bf96e92478b2af4db11` | 31 <= 32 |
| `charts/data-pond/Chart.yaml` | Match: `ad84dd793a65208f514caa8269a065dd6f74460491533f419b85a092944043dc` | 30 <= 30 |
| `charts/data-pond/values.yaml` | Match: `79548ca2e091d94fc38fff81c2a8d1676b741217c804d458fd68120f755a0b01` | 128 <= 144 |
| `charts/data-pond/templates/httproute.yaml` | Match: `984ecb01f2a9883dc271f3078cadb6bff5b8665fc2b92fee0681ed764841a43d` | 48 <= 48 |
| `charts/data-pond/templates/_helpers.tpl` | Match: `79e09244a72fc273f4cebf44e097e4f8b92a6fa39e5a50720a9881c153385f6d` | 51 <= 51 |

Result: **18/18 files present, 18/18 digests matched, 18/18 locator maxima in bounds, 0 mismatches**.

## Structure and terminology

The manuscript retains exactly eight main sections, in this order:

1. Introduction
2. Research Lineage
3. Related Work
4. Analysis Boundaries
5. Network Transfer Volume
6. Storage Placement
7. Discussion
8. Conclusion

The exact Connectable/Connected distinction is stable from title through conclusion. Connectable is the Ops-centric orchestration/allocation/synchronization predecessor; Connected is the Dev-centric programmable-data-operation predecessor. Model, ModelStorage, ModelStorageBinding, Data Pond, Owned/Borrowed/Cloned, Dataset Synchronization, Data Pond Synchronization, Group B, B1--B3, `in-storage-node`, Accelerated Data Transfer, Direct Node Access, and the quoted `Decentralized Page Group` retain their declared source meanings.

The required conceptual split is explicit and not recombined:

- network transfer volume asks for a same-condition quantity and unit associated with named endpoints/path boundaries;
- storage placement asks for a binding/dataset state/invocation/execution-host relation to the set of nodes, replicas, daemons, or devices supplying input ranges.

The split appears in the title, abstract, two binary Introduction questions, three contribution bullets, Figure 1, Analysis Boundaries, separate Sections V and VI, Discussion, and Conclusion. The manuscript does not derive a storage-facing byte count, a storage-internal count, or a new whole-fabric percentage from the Group B logical arrows or replica count. The prohibited `H_A`, `H_N`, `H_S`, `B(c)`, `X/Y/Z`, and `49.99%` constructs do not occur.

The nomenclature and rendered first-use checks found no out-of-scope coin or unexplained manuscript abbreviation. Every visual repeats the meanings needed locally: Figure 1 defines Group B, B1, B3, Wasm, GiB, MiB, and RBD; Table I defines Group B, CRD, B1--B3, and Wasm; Table II defines its system abbreviations; Table III defines its conditions, software/transport abbreviations, and units; Table IV defines Group B, B1, B3, Wasm, units, and RBD; Table V defines CRD and RBD.

## No code, source, `contrib`, or experiment work

The frozen documentary record is internally consistent on this point:

- `SOURCE-EVIDENCE.md` states that inspection used the user-supplied master working tree, was read-only, used no Git/`.git`, and changed no source, experiment, or `contrib` file.
- `MILESTONES.md` records G47 as satisfied by no code work and U03 as no new experiment/code work with a `0 s` code-time ledger.
- `reports/frozen-pdf.sha256` repeats code time `0 s` and no Git/`.git`, source-code, or experiment change.
- all 18 current evidence-file bytes still match the frozen manifest, and the manuscript/evidence/milestone files match every required frozen/round backup.

This audit itself performed only reads and external rendering, plus creation of this report. It did not run code from the project, execute a benchmark, inspect generated experiment output, or write to source/code/`contrib`/experiment paths.

## Individual guideline findings

`Satisfied` below means that this independent static/visual inspection found no violation in the frozen corpus. `Satisfied--N/A` means the condition is inapplicable because no new code or practical experiment was undertaken.

| ID | Status | Independent finding |
|---|---|---|
| G01 | Satisfied | The paper is written for systems/storage/network readers and uses exact predecessor topology, conditions, interfaces, and primary literature rather than introductory exposition alone. |
| G02 | Satisfied | The core claim is expressed as two falsifiable record questions with explicit required fields and bounded negative results. |
| G03 | Satisfied | The text explicitly addresses integrated-instance, topology, metric-boundary, replica/supplier-set, novelty, and `not reported` versus `not implemented` attacks. |
| G04 | Satisfied | The eight-page top-to-bottom read is coherent; Figure 1 and Tables I--V make the principal lineage, environment, network, and placement records scannable. |
| G05 | Satisfied | Claims stay within the declared publications/public interfaces; no byte count or percentage is derived for an unreported path. |
| G06 | Satisfied | The manuscript remains an academic argument. Exact code-file locators and implementation field inventories are kept in the separate source-evidence supplement. |
| G07 | Satisfied | The prose distinguishes publication facts, topology, inspected-interface records, and inference, and contains no meta-review or self-promotional claim. |
| G08 | Satisfied | Abbreviations are restrained, governed by `NOMENCLATURE.md`, expanded at first use where required, and repeated in captions. |
| G09 | Satisfied | Figure 1 and the five tables expose the core record split, related boundaries, environment, network findings, and storage findings without relying only on body prose. |
| G10 | Satisfied | Figure 1 uses compact role/edge labels; its visual relations are not replaced by prose blocks, and no label overlaps another element. |
| G11 | Satisfied | The abstract is one paragraph and exactly 291 words. |
| G12 | Satisfied | There is no instruction telling the reader how to read the paper; only the conventional one-sentence section roadmap closes the Introduction. |
| G13 | Satisfied | Paragraphs form coherent academic units; the one-paragraph abstract honors the stated exception. The 5--7-sentence rule is advisory, not contradicted by fragmented prose. |
| G14 | Satisfied | The abstract is 291 words, within 250--300, and its quantities, topology, method, scope, and conclusion agree with the body. |
| G15 | Satisfied | The rendered prose is readable sentence-by-sentence; long evidence criteria are separated into direct declarative sentences rather than comma chains. |
| G16 | Satisfied | Scope boundaries are framed as claim/falsifier boundaries, not as a generic defensive limitations catalogue. |
| G17 | Satisfied | The style is plain academic prose without aphorisms or rhetorical flourishes. |
| G18 | Satisfied | The Introduction separates the question/result from both predecessors in one paragraph, and Section II gives the detailed independent lineage. |
| G19 | Satisfied | Main section titles are short and general: Introduction, Research Lineage, Related Work, Analysis Boundaries, Network Transfer Volume, Storage Placement, Discussion, Conclusion. |
| G20 | Satisfied | The Introduction characterizes the contribution as a bounded decomposition/foundational record analysis rather than an integrated mechanism. |
| G21 | Satisfied | No unrelated implementation feature is introduced; only predecessor interfaces and cited mechanisms needed to delimit the record questions appear. |
| G22 | Satisfied | No unnecessary manuscript abbreviation was found outside the nomenclature and caption definitions. |
| G23 | Satisfied | All eight rendered pages were independently read and inspected from top to bottom in final PDF form. |
| G24 | Satisfied | Self-reference consistently uses `paper`; other `paper`/`study` occurrences refer to predecessor or cited works, while `This work` occurs only in immutable funding text. |
| G25 | Satisfied | Table III records hardware, storage, network, operating system/kernel, package versions, transport/socket parameters, workload, trials, confidence intervals, sampling, cache control, correctness, and license-reporting scope. |
| G26 | Satisfied | The document uses IEEE conference format, embedded Type 1 fonts, US Letter pages, and an eight-page systems-workshop presentation. |
| G27 | Satisfied | Connectable/Connected, Group A/Group B, B1--B3, resource names, roadmap labels, endpoints, and physical roles remain consistent across source and all visuals. |
| G28 | Satisfied | The complete rendered reading found no materially opaque sentence or terminology discontinuity. |
| G29 | Satisfied | All five tables use `tabularx` at exactly `\columnwidth` or `\textwidth`; rendering shows no table boundary overflow. |
| G30 | Satisfied | Technical product/version/socket detail is confined to lineage, cited-system comparison, or the published experimental environment; the argument uses academic abstractions elsewhere. |
| G31 | Satisfied | No function, source filename, crate, CLI, log format, concrete route, or procedural implementation recipe appears in `main.tex`. |
| G32 | Satisfied | The paper makes no open-source repository/link claim; bibliography publication URLs do not constitute a repository claim. |
| G33 | Satisfied | `NOMENCLATURE.md` covers manuscript coins, abbreviations, units, source-defined terms, environment names, immutable text, and prohibited constructs; the source/PDF cross-check found no violation. |
| G34 | Satisfied | Nonstandard terms are expanded or given their source-defined role on first use; B1--B3 and Wasm are defined when first introduced. |
| G35 | Satisfied | Figure 1 and Tables I--V each define the abbreviations, coins, and units they use in their own captions. |
| G36 | Satisfied | The abstract follows problem/context, predecessor limitation, comparison approach, bounded results, and contribution in that order. |
| G37 | Satisfied | The Introduction explicitly lists three proven, bounded contributions. |
| G38 | Satisfied | One Introduction paragraph distinguishes both predecessor papers and points to Section II for detail. |
| G39 | Satisfied | Contribution claims remain scoped to Group B and the declared corpus; they do not claim whole-fabric reduction or implementation-wide absence. |
| G40 | Satisfied | The exact six-line author/affiliation/corresponding-author/funding block has the same digest in the preserved pre-final copy, live source, frozen copy, and all eight round copies; page 1 renders it intact. |
| G41 | Satisfied | There is no generic `Limitations` section; relevant scope qualifications are attached directly to the claims they bound. |
| G42 | Satisfied | The analytical evaluation is simple and explicit: preserve the published B1--B3 experiment, then ask separate network-volume and storage-placement record questions without adding a benchmark. |
| G43 | Satisfied | The central hypothesis, same-node definition, condition, evidence criteria, results, and falsifiers are sufficient to state purpose and guarantee scope. |
| G44 | Satisfied | The paper deconstructs network transfer and storage placement instead of composing them into a new locality score or aggregate. |
| G45 | Satisfied | No new protocol or sprawling multi-component mechanism is proposed. |
| G46 | Satisfied | The contribution is a digest-fixed documentary/topological analysis whose value does not depend on running a new experiment. |
| G47 | Satisfied--N/A | No code was written or modified; the code-time ledger is `0 s`, so the Rust/dependency restriction is not triggered. |
| G48 | Satisfied | Scope is narrow: the Connectable-to-Connected handoff and the published Group B topology/records. Conclusions follow that declared scope. |
| G49 | Satisfied--N/A | No new practical experiment is proposed or executed; the predecessor experiment is reproduced only as published evidence. |
| G50 | Satisfied | The argument attacks the assumption that one offload number/locality label resolves both traffic and placement, and tests the two components separately. |
| G51 | Satisfied | Reproducibility details are expressed as evidence criteria/environment in the paper; concrete source locators remain outside `main.tex` in the supplement. |

## Individual user-constraint findings

| ID | Status | Independent finding |
|---|---|---|
| U01 | Satisfied | No Git command or `.git` access was used in this audit; the frozen evidence files and ledger state the same permanent prohibition. |
| U02 | Satisfied | `SOURCE-EVIDENCE.md` identifies the user-supplied master working tree as the source basis without a branch operation or Git-derived claim. |
| U03 | Satisfied | No new experiment or code work is present in the frozen record; code time is `0 s`, and all 18 evidence digests still match. |
| U04 | Satisfied | The paper retains its large structure as exactly eight main sections; this audit made no manuscript change. |
| U05 | Satisfied | The two 2026 predecessor papers control the Connectable/Connected resource, condition, topology, and roadmap terminology throughout. |
| U06 | Satisfied | Related work covers 24 primary references across storage functions, pushdown, placement, disaggregation, state locality, and network--storage coordination, while expressly disclaiming first-mechanism novelty. |
| U07 | Satisfied | The frozen PDF is exactly eight pages and centers the combined network-plus-data question through separate network-transfer-volume and storage-placement sections. |
| U08 | Satisfied | Author, affiliation, corresponding-author, and all funding text are byte-preserved across the comparison, frozen, and eight round copies and visibly intact on page 1. |

## Terminal finding

| ID | Status | Independent finding |
|---|---|---|
| T01 | Satisfied | The exact eight-page PDF is frozen at SHA-256 `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`; the recorded hash, live bytes, frozen backup, and all eight round backups agree. |

T02 remains **Pending / separately adjudicated**. This static/visual report neither advances nor completes the required consecutive-round sequence.

## Blockers

None within the authorized static/visual frozen-state scope. The only outstanding terminal item is T02, which is intentionally outside this report and remains pending.
