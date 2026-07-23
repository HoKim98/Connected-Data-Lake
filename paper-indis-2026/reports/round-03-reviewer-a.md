# Round 03 — PDF-only reviewer A

- SHA-256 before review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- SHA-256 after review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`

1. **Title — Minor Revision.** Locator: p. 1 title; p. 4, Sections IV-A–B; pp. 5–7, Sections V–VI. Premise: the title should name the relationship directly evaluated. Failure chain: the title says “Separating Network Transfer Volume from Storage Placement”; Sections IV-B and V define the observations as per-connection application bytes, expressly non-additive with and supporting no inference about Connected's network-transfer total; Sections IV-A and VI state that both copies remain fixed and no storage placement, provisioning, or migration occurs. Thus the experiment does not directly compare or separate the two quantities named in the title.
2. **Abstract — Accept.**
3. **Core claim — Accept.**
4. **Contributions — Accept.**
5. **Experimental question — Accept.**
6. **Design — Accept.**
7. **Controls — Accept.**
8. **Decision rule — Accept.**
9. **Result evidence — Accept.**
10. **Related work — Minor Revision.** Locator: p. 2, Section II-B, first paragraph; p. 6, Section VI, first paragraph. Premise: a claimed causal/logical implication in the lineage analysis must follow from its stated distinction. Failure chain: the text distinguishes dataset provisioning as logical-space allocation from storage provisioning as physical-space allocation, then concludes that dataset provisioning “must therefore” provide migration changing physical location. The premise does not entail that conclusion: rebinding logical metadata to an existing physical copy is a reproducible counterexample that changes logical allocation without migrating bytes. No additional premise in the PDF closes this gap.
11. **Conclusion — Accept.**
12. **Figure 1 — Accept.**
13. **Table I — Accept.**
14. **Table II — Accept.**
15. **Table III — Accept.**
16. **Table IV — Accept.**
17. **Table V — Accept.**
18. **Format — Minor Revision.** Locator: p. 1 funding footnote below the Abstract/Index Terms block. Premise: camera-ready front matter must preserve normal word/parenthesis spacing. Counterexamples visible on p. 1: `IITP(Institute`, `ITRC(Information`, `government(Ministry`, and `Resources(MOTIR` all omit a space before the parenthetical expansion.
19. **Readability — Minor Revision.** Locator: p. 1 Abstract and Section I; p. 2, Section I contribution discussion; p. 5, Section V; p. 7, Sections VII–VIII. Premise: each section should add a distinct analytical step. Failure chain: reading these locations in order reproduces the same input/result byte pair, fixed-copy/no-placement qualification, non-additivity disclaimer, and no-predecessor-inference boundary several times; the repetition obscures what new analytical content Sections V and VII contribute.
