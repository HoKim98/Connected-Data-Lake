# Round 04 — PDF-only reviewer A

- SHA-256 before review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- SHA-256 after review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`

1. **Title — Minor Revision.** Locator: p. 1, title; p. 4, Sections IV-A–B; p. 5, Section V; pp. 6–7, Section VI. Premise: the title should identify the relationship the experiment actually tests. Failure chain: the title pairs network transfer volume with storage placement; Sections IV-B and V say the experiment observes a different metric—application bytes on two scheduled connections—which is non-additive with and supports no inference about Connected's volume; Sections IV-A and VI state that storage placement is not manipulated. Therefore the two titled domains are discussed but not experimentally separated from each other.
2. **Abstract — Accept.**
3. **Core claim — Accept.**
4. **Contributions — Accept.**
5. **Experimental question — Accept.**
6. **Design — Accept.**
7. **Controls — Accept.**
8. **Decision rule — Accept.**
9. **Result evidence — Accept.**
10. **Related work — Minor Revision.** Locator: p. 2, Section II-B, first paragraph; p. 6, Section VI, first paragraph. Premise: a “therefore” claim must follow from the preceding distinction. Failure chain: logical-space dataset provisioning is distinguished from physical-space storage provisioning, after which the paper says dataset provisioning “must therefore” provide migration changing physical location. A logical binding can instead be redirected to an already-existing physical copy without moving data, so the stated premise does not entail mandatory migration; the PDF provides no additional premise resolving this counterexample.
11. **Conclusion — Accept.**
12. **Figure 1 — Accept.**
13. **Table I — Accept.**
14. **Table II — Accept.**
15. **Table III — Accept.**
16. **Table IV — Accept.**
17. **Table V — Accept.**
18. **Format — Minor Revision.** Locator: p. 1 funding footnote beneath Abstract/Index Terms. Premise: camera-ready front matter requires normal separation before parenthetical expansions. Reproducible counterexamples visible in the PDF: `IITP(Institute`, `ITRC(Information`, `government(Ministry`, and `Resources(MOTIR`.
19. **Readability — Minor Revision.** Locator: p. 1 Abstract and Section I; p. 2, Section I contribution discussion; p. 5, Section V; p. 7, Sections VII–VIII. Premise: repeated scope statements should add a new analytical function. Failure chain: these locations repeat the same 31,788,301,041/6,966,888-byte contrast, fixed-copy/no-placement boundary, non-additivity statement, and no-predecessor-inference qualification. Reading the sequence shows that substantial portions of Sections V and VII restate earlier material, reducing the visibility of their section-specific contribution.
