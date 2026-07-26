# Advisory PDF-only reviewer B — superseded SHA `77221a6c…` (verbatim)

PDF read: pages 1-8

Milestone labels: all Accept except G01 Minor Revision, G04 Minor Revision,
G13 Minor Revision, G23 Minor Revision, G25 Major Revision, U18 Minor
Revision.

Element labels: all Accept except Table III Major Revision, Table IV Minor
Revision, Discussion Minor Revision, Format Minor Revision, Citations Minor
Revision, Prose readability Minor Revision.

Arithmetic verified before findings: 1 − 26.3 KiB/4.547 GiB = 99.99945% → printed 99.999% (consistent); 1 − 19.113/59.491 = 67.87% → printed 67.9% (consistent); 59.491 − 19.113 = 40.378 (matches Table V); 2^6 = 64 sign assignments, 1/64 = 0.015625 → printed 0.0156 < 0.025 threshold (consistent); all three Table V elapsed-time intervals are symmetric about their means; inset magnitude ~2 Mb/s over ~0.1 s ≈ 25 KB, consistent with 26.3 KiB total; abstract ≈ 290–295 words, one paragraph, within the 250–300 band; abstract, Section V, Fig. 1 caption, Table V, and conclusion all agree on 4.547 GiB, 26.3 KiB, 59.491 s, 19.113 s, 99.999%, 67.9%.

## Non-Accept findings

1. **G25 — Major Revision.** Location: page 5, Table III, rows Client / Storage node / Provisioned lake / Workload; also Sections IV–V. Requirement violated: G25 mandates hardware, operating system and kernel, resources, package versions and licenses, and network/transport parameters, preferably in a table. Failure chain: (a) Table III's cells contain role descriptions, the sampling interval, the link, S3 flow membership, and workload counts; (b) a search of the entire PDF finds no CPU model or class, memory size, node resource allocation, operating system name, kernel version, engine version, or license; (c) five of the six required categories are absent; (d) the elapsed-time results depend directly on compute capability and software versions, so a reader cannot reproduce or contextualize the 67.9% reduction. Compliance was achievable without violating the paper's own constraints.

2. **Table III (element) — Major Revision.** Location: page 5. Requirement violated: same as finding 1, plus float-citation convention. Failure chain: the table describes roles already in body prose while omitting every environment fact, and the string "Table III" never occurs in any body paragraph, so the designated environment table is both uncited and incomplete for its declared purpose.

3. **G23 — Minor Revision.** Location: page 4 right column last line into page 5. Requirement violated: top-to-bottom readability. Failure chain: the sentence beginning "It selects ship dates from 1994," is severed by the page boundary; the reader of page 5 first encounters two full-width tables before the sentence resumes; neither table is cited from prose, so the flow offers no anchor.

4. **Format (element) — Minor Revision.** Location: page 5 versus body text. Requirement violated: every numbered float must be cited in the text. Failure chain: citations exist for Table I, Table II, Table V, and Figure 1, but zero occurrences of "Table III" or "Table IV"; two of five tables are orphaned floats.

5. **Table IV (element) — Minor Revision.** Location: page 5. Requirement violated: uncited float. Failure chain: content is sound and consistent with Section IV.B, but no sentence refers the reader to it; the citation belongs where Section IV.B lists the fixed factors.

6. **G04 — Minor Revision.** Location: pages 1, 3, 4, 5, 6, 7. The clause "plans the scan from Iceberg metadata and applies column projection and predicate-based Parquet pruning before client execution" appears six times; "abstracted input/output instruction-set interface" recurs across the abstract, introduction, Section II.B, Section III, and all captions. Requirement violated: no wasted expert reading time. Failure chain: after the first occurrence each repetition conveys zero new information.

7. **G13 — Minor Revision.** Locations: Section VII third paragraph (2 sentences); Section IV.A (4 sentences); Section VI second paragraph (3 sentences); Section III.A paragraph (8 sentences). Requirement violated: five-to-seven-sentence paragraphs. Failure chain: direct sentence counts of 2, 4, 3, 8.

8. **G01 — Minor Revision.** Location: pages 4–6. Requirement violated: expert satisfaction. Failure chain: with no node hardware, OS, kernel, or engine version anywhere, the expert cannot judge whether the 67.9% reduction reflects the network path or asymmetric compute capability; the traffic result is robust to this gap, hence Minor.

9. **U18 — Minor Revision.** Location: page 4, Sections III.A and IV.A. Requirement violated: the experimental question must be the predecessor's explicitly stated follow-up question. Failure chain: the only quoted future-work names hardware acceleration through eDMA expansion, which Section IV does not pursue; no sentence attributes the Query 6 network question to an explicitly stated predecessor question; one attribution sentence would cure it.

10. **Discussion (element) — Minor Revision.** Location: Section VII paragraphs 1–3 versus Section V. Requirement violated: discussion must add interpretation. Failure chain: paragraph 3 maps one-to-one onto sentences already printed in Section V; deleting it removes no information; only the payload-forms paragraph adds interpretive content.

11. **Citations (element) — Minor Revision.** Location: reference [28] "ePipe ... 2026, manuscript." Requirement violated: locatability. Failure chain: no venue, DOI, URL, or archive identifier; two Related Work claims rest on it; a reader cannot retrieve the source. All other 45 references were spot-checked and are locatable.

12. **Prose readability (element) — Minor Revision.** Location: throughout; the pruning-clause repetition plus uniform declarative template; the same three facts restated on six surfaces within two pages. Requirement violated: smooth expert reading. Failure chain: measurable redundancy.

Process-tagged milestones: Accept labels mean only that the PDF exhibits no visible violation; they do not certify external process compliance.

Label counts: Accept 126; Minor Revision 10; Major Revision 2; Reject 0.
