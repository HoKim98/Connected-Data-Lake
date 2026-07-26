# Advisory review disposition — superseded SHA `77221a6c…`

Two independent PDF-only reviewers were launched against the frozen PDF
SHA-256 `77221a6cc4dfe99dcdf749cf0e70df05eb86c36079b30511b7920167a8462ccc`
under the neutral rubric. During their run the user identified a guideline-7
violation (reader-underestimating unit and API glosses), whose correction
changed the working source. The attempt therefore became nonqualifying and
superseded before adjudication; both reviews were received as advisory
pre-count input. The consecutive count was `0/8` before and remains `0/8`.

## Reviewer A (advisory)

Accept 129, Minor 5, Major 4, Reject 0. Majors: G01, G03, G25, Table III —
one root cause: the environment table carried role prose while every
guideline-25 category (hardware, operating system and kernel, resources,
package versions and licenses, transport parameters) was absent, leaving the
elapsed-time headline open to the under-provisioned-client attack.

## Reviewer B (advisory)

Accept 126, Minor 10, Major 2, Reject 0. Majors: G25 and Table III, matching
reviewer A's root exactly. Independent arithmetic verification passed for
every printed reduction, interval, probability, and the inset magnitude.
Additional Minors: uncited Table III/IV floats and a mid-sentence float
interruption (G23, Format, Table IV); missing predecessor attribution of the
experimental question (U18); the unpublished ePipe manuscript reference
(Citations); clause repetition and paragraph-length deviations (G04, G13,
Discussion, prose readability); environment-dependent expert judgment (G01).

## Triage

Both Major clusters and the following Minors were repaired in one pre-freeze
batch (no count existed to protect):

1. Table III rebuilt as a guideline-25 environment specification. Every value
   is evidence-backed: versions, kernels, MTU, link rate, HTTP/TLS state,
   request depth, and target partitions from the admitted r10 freeze;
   container limits from the registered r10 deployment; processor models,
   node capacities, and BBR congestion control from read-only observation of
   the still-running zero-restart r10 pods and their pinned nodes through the
   sole authorized cluster context, cross-validated by byte-identical kernel
   and OS identities against the frozen capture; licenses are public facts of
   the named versions. Only driver and firmware identifiers remain excluded,
   per the user's narrow directive.
2. Experimental Design now opens by attributing the question to Connected's
   explicitly stated input/output-versus-computing follow-up (U18).
3. Table III and Table IV are referenced from Workload and Decision Rule.
4. The registered expected scalar 12,330,426,888.4637 is printed in the
   workload definition and the results (reader-checkable decision criterion).
5. The pruning clause was reduced from six occurrences to two (abstract and
   the precise Experimental Design definition); Conclusion, Background,
   Experimental Question, and the figure paragraph use short variants.
6. The two-sentence Discussion paragraph was deleted; the payload-form
   paragraph gained the sub-one-percent link-utilization analysis; Storage
   Execution and the taxonomy paragraph were merged into the five-to-seven
   sentence band.

Held with documented basis (valid but not repaired):

- Citations [28] (ePipe, unpublished manuscript): a legitimate IEEE
  unpublished-citation form for a real manuscript; removal would ripple
  through Related Work structure without strengthening any claim.
- Mid-sentence interruption by the two Experimental Design floats: standard
  IEEE top-of-page float placement; both floats are now referenced, giving
  the reader the missing anchor.
- Caption repetitions of eDMA's definition: mandated by guideline 34
  caption self-containment.
- Residual declarative cadence: style tail within the expert-readability bar.

Both advisory reports are preserved verbatim in this file's companion records
within the session task archive and are superseded for counting purposes.
The corrected candidate proceeds to a fresh pre-freeze gate and freeze.
