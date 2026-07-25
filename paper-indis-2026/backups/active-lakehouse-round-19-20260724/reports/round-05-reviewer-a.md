# Round 05 — PDF-only reviewer A

- SHA-256 before review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- SHA-256 after review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`

1. **Title — Minor Revision.** Locator: p. 1 title; p. 4, Sections IV-A–B; p. 5, Section V; pp. 6–7, Section VI. Premise: a title should identify the quantities whose relationship the experiment actually resolves. Failure chain: the title says network transfer volume is separated from storage placement; Sections IV-B and V state that the observed per-connection application bytes are a different, non-additive metric supporting no inference about Connected's network-transfer total; Sections IV-A and VI state that both copies stay fixed and no placement operation occurs. Thus neither side of the titled relationship is tested directly.
2. **Abstract — Accept.**
3. **Core claim — Accept.**
4. **Contributions — Accept.**
5. **Experimental question — Accept.**
6. **Design — Accept.**
7. **Controls — Accept.**
8. **Decision rule — Accept.**
9. **Result evidence — Accept.**
10. **Related work — Minor Revision.** Locator: p. 2, Section II-B, first paragraph; p. 6, Section VI, first paragraph. Premise: the conclusion introduced by “therefore” must be entailed by the preceding provisioning distinction. Failure chain: the paper first defines dataset provisioning as virtual/logical allocation and storage provisioning as physical allocation, then says dataset provisioning “must therefore” provide physical migration. A metadata rebind from one logical dataset name to an already-existing fixed physical copy satisfies logical reallocation without moving data, reproducing a counterexample to the claimed necessity; the PDF gives no premise excluding it.
11. **Conclusion — Accept.**
12. **Figure 1 — Accept.**
13. **Table I — Accept.**
14. **Table II — Accept.**
15. **Table III — Accept.**
16. **Table IV — Accept.**
17. **Table V — Accept.**
18. **Format — Minor Revision.** Locator: p. 1 funding footnote beneath Abstract/Index Terms. Premise: parenthetical expansions in camera-ready front matter require normal separation. Reproducible counterexamples: `IITP(Institute`, `ITRC(Information`, `government(Ministry`, `Program(RS-2025-25448249`, and `Resources(MOTIR` visibly omit spaces.
19. **Readability — Minor Revision.** Locator: p. 1 Abstract and Section I; p. 2, Section I contribution discussion; p. 5, Section V; p. 7, Sections VII–VIII. Premise: each recurrence of the scope statement should advance a distinct step. Failure chain: these locations repeatedly present the same two byte counts, fixed-copy/no-placement limitation, non-additivity disclaimer, and prohibition on predecessor inference. Reading them sequentially shows that Sections V and VII devote substantial space to material already established, obscuring their new content.
