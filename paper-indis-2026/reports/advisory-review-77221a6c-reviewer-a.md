# Advisory PDF-only reviewer A — superseded SHA `77221a6c…` (verbatim)

PDF read: pages 1-8

| ID | Label |
|----|-------|
| G01 | Major Revision |
| G02 | Accept |
| G03 | Major Revision |
| G04 | Minor Revision |
| G05 | Accept |
| G06 | Accept |
| G07 | Accept |
| G08 | Accept |
| G09 | Accept |
| G10 | Accept |
| G11 | Accept |
| G12 | Accept |
| G13 | Minor Revision |
| G14 | Accept |
| G15 | Accept |
| G16 | Accept |
| G17 | Accept |
| G18 | Accept |
| G19 | Accept |
| G20 | Accept |
| G21 | Accept |
| G22 | Accept |
| G23 | Accept |
| G24 | Accept |
| G25 | Major Revision |
| G26 | Accept |
| G27 | Accept |
| G28 | Accept |
| G29 | Accept |
| G30 | Accept |
| G31 | Accept |
| G32 | Accept |
| G33 | Accept |
| G34 | Accept |
| G35 | Accept |
| G36 | Accept |
| G37 | Accept |
| G38 | Accept |
| G39 | Accept |
| G40 | Accept |
| G41 | Accept |
| G42 | Accept |
| G43 | Accept |
| G44 | Accept |
| G45 | Accept |
| G47 | Accept |
| G48 | Accept |
| G49 | Accept |
| G50 | Accept |
| U01–U51 | Accept (all) |
| T01–T14 | Accept (all) |

| Element | Label |
|---------|-------|
| title | Accept |
| abstract | Accept |
| core claim | Accept |
| integrated contribution | Accept |
| hypothesis | Accept |
| experimental design | Accept |
| treatment and controls | Accept |
| statistical rule | Accept |
| results | Minor Revision |
| main figure | Accept |
| Table I | Accept |
| Table II | Accept |
| Table III | Major Revision |
| Table IV | Accept |
| Table V | Accept |
| related work | Accept |
| discussion | Minor Revision |
| conclusion | Accept |
| page count | Accept |
| format | Accept |
| visual readability | Accept |
| terminology | Accept |
| citations | Accept |
| prose readability | Minor Revision |

## Non-Accept findings

1. **G25 — Major Revision.** Location: page 5, Table III ("Experimental environment", rows Client / Storage node / Provisioned lake / Workload), and Sections IV–V generally. Violated requirement: G25 requires the experimental environment to be described in detail — hardware, operating system and kernel, resources, package versions and licenses, and network/transport parameters — preferably in a table. Failure chain: (a) Table III's cells contain only role descriptions ("Plans the Iceberg/Parquet scan...", "Same-rack 100-gigabit-per-second path to the client", "Bidirectional client-link traffic sampled every 100 milliseconds", "scale factor 100"); (b) a sweep of all eight pages finds no CPU, core-count, or memory specification for client or storage node; (c) no operating system or kernel identification anywhere; (d) no version for DataFusion, Iceberg, Parquet, the Wasm runtime, or the S3 service, and no license statement; (e) no transport parameter beyond the nominal link rate (no congestion control, MTU, TLS state, or connection concurrency). A reader attempting reproduction cannot instantiate the client whose planner produces the measured 4.547 GiB pruned scan or the platform that yields the 59.491 s baseline, so the enumerated G25 categories are absent rather than abstracted.

2. **Table III (element) — Major Revision.** Location: page 5, Table III, titled "Experimental environment". Violated requirement: as the paper's designated environment table (G25), it must carry hardware, OS/kernel, resource, version/license, and transport detail. Failure chain: identical to finding 1 — every cell describes responsibilities and measurement roles; none of the sixteen cells contains a hardware, OS/kernel, version, license, or transport-parameter entry, so the table's title promises an environment description its content does not deliver.

3. **G03 — Major Revision.** Location: page 5, Section V ("Compute-pulls-data transferred a mean 4.547 GiB and completed in a mean 59.491 s"); page 6, Fig. 1; page 5, Table III ("Same-rack 100-gigabit-per-second path to the client"). Violated requirement: the paper must by itself withstand anticipated reviewer attack scenarios. Failure chain: from the paper's own numbers, 4.547 GiB over 59.491 s is approximately 0.65 Gbps mean on the stated 100-gigabit-per-second path (under 1% utilization), and Fig. 1's largest mean burst is only ~10.5 Gbps (~10% of line rate); therefore the compute-pulls-data baseline is never network-limited and its duration — hence the 67.9% elapsed-time headline — is set by unspecified client-side execution capability. The standard reviewer attack "the elapsed-time gain reflects an under-provisioned or under-parallelized client/engine rather than operation placement" cannot be answered from the PDF, because no client hardware, core count, engine version or configuration, request concurrency, or client utilization measurement is printed anywhere. The traffic headline (99.999%) survives this attack; the elapsed-time headline does not.

4. **G01 — Major Revision.** Location: page 5, Table III and Section V (same passages as findings 1 and 3). Violated requirement: the paper must satisfy expert readers of the field. Failure chain: an expert reader of a measured network-performance paper evaluates the elapsed-time claim against the platform that produced it; the PDF provides no environment specification (finding 1) and no baseline-capability evidence (finding 3), so the expert cannot assess whether the 59.491 s baseline — and therefore the 67.9% core result — reflects the compute-pulls-data model or an unstated client configuration; expert satisfaction fails on one of the two headline results.

5. **G04 — Minor Revision.** Location: six near-verbatim occurrences of one ~20-word clause: page 1 abstract; page 3, end of Section II; page 4, Section IV-A; page 5, Section IV-C (row-group variant); page 6, Section V final paragraph; page 7, Section VIII. Violated requirement: G04 — easy to read without wasting expert time. Failure chain: a top-to-bottom reader encounters the same full clause six times; after its second occurrence the repetitions add no information, so each subsequent occurrence is pure re-reading cost.

6. **G13 — Minor Revision.** Location: page 7, Section VII, third paragraph (2 sentences); page 6, Section VI first paragraph (4 sentences); pages 6–7, Section VI second paragraph (3 sentences); pages 3–4, Section III-A paragraph (8 sentences). Violated requirement: body paragraphs should run five to seven sentences. Failure chain: counting sentences in each cited paragraph yields 2, 4, 3, and 8 respectively, all outside the 5–7 band.

7. **results (element) — Minor Revision.** Location: page 5, Section IV-C; page 6, Section V and Table V ("identical scalar" in all three rows). Violated requirement: results must let the reader check the printed decision criterion; a required measured quantity may not be absent. Failure chain: the scalar's numeric value is printed nowhere in the PDF; both paths could return an identical but incorrect scalar and every printed check would still pass; therefore the printed evidence cannot distinguish a correct Query 6-derived aggregate from a consistent miscomputation, and the equality control cannot be verified by the reader.

8. **discussion (element) — Minor Revision.** Location: page 7, Section VII. Violated requirement: readability without redundancy (G04) and 5–7-sentence paragraphs (G13). Failure chain: the third paragraph is 2 sentences and restates what Section V already states without new analysis; the first and second paragraphs restate the 99.999% and 67.9% figures and the Ops–Dev role mapping already given in Sections V and VI, so most of the Discussion re-delivers earlier content rather than extending it.

9. **prose readability (element) — Minor Revision.** Location: the six clause repetitions cited in finding 5 and the paragraph-length deviations cited in finding 6. Violated requirement: prose must be readable without wasted expert time and with well-formed paragraphs. Failure chain: identical to findings 5 and 6.

Process-tagged labels certify only that the PDF exhibits no visible violation; they do not certify external process compliance.

Counts: Accept = 129 (109 milestones, 20 elements); Minor Revision = 5 (G04, G13, results, discussion, prose readability); Major Revision = 4 (G01, G03, G25, Table III); Reject = 0.
