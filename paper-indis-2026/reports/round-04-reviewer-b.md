# Round 04 — PDF-only reviewer B

- SHA-256 before review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- SHA-256 after review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`

1. **Title — Minor Revision.** Locator: p. 1 title; p. 4, Section IV-B; p. 6, Section VI; p. 7, Section VIII. Premise: a title should name the quantities actually manipulated and measured. Failure chain: the title promises separation of “network transfer volume” from “storage placement,” but Section IV-B defines the observations as application bytes at two scheduled connections, while Sections VI and VIII state that the experiment performs neither placement, provisioning, nor migration and does not decompose the predecessor's transfer-volume metric. Readers can therefore infer an empirical placement comparison that never occurs. Minimal correction: retitle around “per-connection application bytes” and “fixed Data Source selection,” or add a true placement intervention.
2. **Abstract — Minor Revision.** Locator: p. 1, Abstract. Premise: an abstract should expose the question, method, decisive result, and scope compactly. Failure chain: the single dense paragraph includes predecessor topology, cache policy, metric exclusions, fixed-copy details, schedule policy, exact counts, all four condition outcomes, and repeated limitations before reaching the matched-pair implication. The central result is therefore obscured by details restated in Sections I, IV, V, and VIII. Minimal correction: retain the two-factor design, the 6,966,888-byte matched result, the differing first-connection state, and one scope sentence; move implementation details into the body.
3. **Core claim — Accept.**
4. **Contributions — Accept.**
5. **Experimental question — Accept.**
6. **Design — Accept.**
7. **Controls — Accept.**
8. **Decision rule — Accept.**
9. **Result evidence — Minor Revision.** Locator: p. 5, Section IV-C, “Physical Environment.” Premise: the claimed complete, digest-identified companion record must be discoverable for independent replay. Failure chain: Section IV-C gives the archive name and SHA-256 digest but no URL, DOI, repository identifier, or retrieval instruction. A digest verifies bytes already obtained; it cannot locate them. A reader possessing only the PDF therefore cannot retrieve the executable, schedule, endpoint records, or checksums needed to reproduce the four attempts. Minimal correction: add a persistent artifact URL/DOI tied to the stated archive digest.
10. **Related work — Accept.**
11. **Conclusion — Accept.**
12. **Figure 1 — Accept.**
13. **Table I — Accept.**
14. **Table II — Accept.**
15. **Table III — Accept.**
16. **Table IV — Accept.**
17. **Table V — Accept.**
18. **Format — Accept.**
19. **Readability — Minor Revision.** Locator: p. 1 Abstract and Section I; p. 2, Sections I–II; p. 3, Table I; pp. 4–5, Sections IV–V; pp. 6–7, Sections VI–VIII. Premise: the central four-condition argument and its scope boundaries should be defined once and referenced compactly. Failure chain: non-additivity with the predecessor total recurs on pp. 1, 2, 5, and 7; absence of placement change recurs in the p. 1 Abstract, p. 2 Section I, p. 3 Table I, p. 4 Section IV-A, p. 6 Section VI, and p. 7 Section VIII. These repetitions disperse the matched-pair result and force readers to reconstruct the same distinction repeatedly. Minimal correction: introduce one compact factors-and-scope table, shorten narrative captions, and consolidate recurring caveats into one limitations paragraph.
