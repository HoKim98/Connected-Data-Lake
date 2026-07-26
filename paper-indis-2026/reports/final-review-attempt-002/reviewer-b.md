# Final review attempt 002 — PDF-only reviewer B (verbatim; attempt superseded)

- Frozen input: SHA-256 `b74589b84a2513e6455726af04d147702576f417d59b5685441152ebdc4f1b17`

PDF read: pages 1-8

Milestone labels: all 114 applicable milestones `Accept` except G01, G03, G04, G05, G28, G34 `Minor Revision`.

Element labels: all 24 elements `Accept` except Table IV, Table V, discussion, prose readability `Minor Revision`.

Arithmetic verified before findings: 1 − 26.3 KiB/4.547 GiB = 99.99945% → printed 99.999% (consistent); 1 − 19.113/59.491 = 67.87% → printed 67.9% (consistent); 59.491 − 19.113 = 40.378 (matches Table V); 2^6 = 64 sign assignments, 1/64 = 0.015625 → printed 0.0156 < 0.025 threshold (consistent); all three Table V elapsed-time intervals are symmetric about their means; inset magnitude ~2 Mb/s over ~0.1 s ≈ 25 KB, consistent with 26.3 KiB total; abstract ≈ 290–295 words, one paragraph, within the 250–300 band; abstract, Section V, Fig. 1 caption, Table V, and conclusion all agree on 4.547 GiB, 26.3 KiB, 59.491 s, 19.113 s, 99.999%, 67.9%.

## Non-Accept findings

1. **G01 — Minor Revision.** Location: page 7, Section VII, sentence "Both reductions arise while the mean compute-pulls-data bandwidth remains below one percent of the 100 Gbit/s link rate, so the gain follows from payload form rather than link saturation," read against Table III (page 5), rows "Client host" and "Storage host". Requirement violated: the paper must satisfy expert readers of the field, who will demand a mechanism for the headline 67.9% elapsed-time reduction. Failure chain: (a) Table III prints unequal execution hardware across the two arms; (b) the Query 6 filter and aggregate therefore execute on a slower processor in the compute-pulls-data arm and a faster one in the offload arm; (c) an expert asking whether the 40.378 s reduction stems from the network path or from the faster execution site finds only the Section VII sentence, which excludes link saturation but not execution-site capability; (d) no printed measurement decomposes the elapsed-time gain, so the expert's central mechanism question is left unanswered.

2. **G03 — Minor Revision.** Location: same evidence pair — Table III (page 5) client/storage rows and Section VII (page 7). Requirement violated: the paper must by itself withstand anticipated reviewer attack scenarios. Failure chain: the obvious attack — "your elapsed-time gain merely reflects running the operation on a bigger CPU" — is constructible entirely from the paper's own Table III; the design contains no control equalizing compute across placement sites and no measurement separating execution time from transfer time, and the only causal sentence offered rebuts a different attack (saturation).

3. **G04 — Minor Revision.** Location: pages 1, 6, 7 — the two headline percentages are printed five times in near-identical sentences: Abstract, Section V, Section VI, Section VII, Section VIII. The raw means likewise appear in the Figure 1 caption, twice in Section V, and in Table V. Requirement violated: the paper must be easy to read without wasting expert time. Failure chain: Sections V, VI, and VII each restate the same two-path description and the same two numbers already given in the abstract and repeated in the conclusion; a top-to-bottom reader encounters the identical result statement five times with no new information added at three of those occurrences.

4. **G05 — Minor Revision.** Location: page 7, Section VII: "Both reductions arise while the mean compute-pulls-data bandwidth remains below one percent of the 100 Gbit/s link rate, so the gain follows from payload form rather than link saturation." Requirement violated: the paper must claim nothing beyond what its evidence proves. Failure chain: the printed evidence establishes (i) the payload contrast and (ii) non-saturation (arithmetic confirmed). From ¬saturation the sentence concludes "the gain follows from payload form," but for the elapsed-time component a third cause is visible in the paper itself — the asymmetric execution hardware of Table III — and no printed measurement excludes it. The causal attribution is therefore stronger than the evidence.

5. **G28 — Minor Revision.** Locations and quotes: page 3, Section II-B: "It gives Apache Iceberg with SQL support for advanced analysis as an interface served through dataset provisioning [6]"; page 1, Abstract: "When a query executes those bytes to a compact result, execution placement controls both client-link traffic and completion time." Requirement violated: a full top-to-bottom reading must encounter no obscure sentence. Failure chain: in the first sentence the construction "gives X with Y as an interface served through Z" forces a re-read; in the second, "executes those bytes to a compact result" uses "execute" with a direct object it does not take in standard usage. [Adjudication note recorded at restoration: the abstract actually prints "reduces those bytes", so the second quote was a misquote; the attempt was superseded before formal adjudication.]

6. **G34 — Minor Revision.** Location: page 5, Table IV caption with column header "DataFusion compute-pulls-data"; page 7, Table V caption with row entries "Compute-pulls-data" and "Paired difference (compute-pulls-data minus Wasm+eDMA)". Requirement violated: every table must redefine its coined terms in its own caption. Failure chain: "compute-pulls-data" is a coined term — Section II-B states its formal definition — and the paper itself treats it as caption-definable (Figure 1 caption); Tables IV and V use the coinage but their captions define only eDMA, Query 6, and Wasm, omitting it.

7. **Table IV — Minor Revision.** Same location, requirement, and chain as finding 6: the Table IV caption omits the definition of the coined term "compute-pulls-data" used in its own column header.

8. **Table V — Minor Revision.** Same location, requirement, and chain as finding 6: Table V's rows use "Compute-pulls-data" while its caption defines only "Wasm" and "eDMA".

9. **discussion — Minor Revision.** Location: page 7, Section VII, "so the gain follows from payload form rather than link saturation." Requirement violated: discussion claims must stay within the printed evidence. Failure chain: identical to finding 4 — the sentence eliminates only link saturation, while Table III's cross-arm hardware asymmetry is an unexcluded alternative cause of the elapsed-time share of "the gain".

10. **prose readability — Minor Revision.** Locations: the repetition inventory of finding 3 and the two obscure sentences of finding 5. Requirement violated: prose must read smoothly without redundancy or unparseable constructions. Failure chain: a sequential reader meets the same result sentence five times and must re-parse two malformed sentences.

Process-tagged labels certify only that the PDF exhibits no visible violation; they do not certify external process compliance.

Label counts: Accept 128; Minor Revision 10; Major Revision 0; Reject 0.
