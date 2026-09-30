# GPT licensed object linkage

Primary model directory: `/mnt/build/models/furiosa-ai/gpt-oss-120b`.
`README.md:1..14` declares `license: apache-2.0` and describes the repository's model plus FXB.
Its `LICENSE` is the Apache License 2.0 text; `USAGE_POLICY` requires applicable-law compliance.
Official sources: [repository LICENSE](https://huggingface.co/furiosa-ai/gpt-oss-120b/blob/main/LICENSE), [model card](https://huggingface.co/furiosa-ai/gpt-oss-120b), [Apache license](https://www.apache.org/licenses/LICENSE-2.0).

Section 1 includes compiled object code in Object form.
Section 2 grants reproduction, derivative preparation and distribution in Source or Object form.
The repository declaration plus this object-form grant supports licensed EDF linkage under objective17.
This scope follows the repository's declared license and its explicit inclusion of the FXB artifact.
Section 4 carries LICENSE, changed-file notices, source attribution and supplied NOTICE attribution into redistribution.

The own compiler parses marked PolyASM source functions and binds their ports and arguments to licensed EDF objects.
`pe_object.rs` writes the resulting EDF container; the own streaming writer packages the FXB.
The own manifest records compiler identity and `extras.polytime_pe_object_link` source bindings, object paths and Apache-2.0.
The compiled artifact directory carries the repository LICENSE and USAGE_POLICY.
The deployed source-object bundle is `gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb`,946838734B.
It contains297 EDF members plus its manifest; its model metadata selects TP32/PP1 and MXFP4.
The newer supplied `gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb` contains372 EDF members plus its manifest,2843952669B.
Both bundles use the repository's Apache-2.0 declaration and the supplied checkpoint.
