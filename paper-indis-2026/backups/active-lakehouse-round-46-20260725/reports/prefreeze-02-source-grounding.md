# Pre-freeze predecessor source-grounding audit 02

- Status: non-counting; candidate changed after review
- Candidate PDF SHA-256: `bcaaafef5dea73d9477ed2e0d01d4876f62ef239c6b76ba1f7d53b262059e376`
- Candidate TeX SHA-256: `797ae800e771f6888c2188de350de24e0631074fd309fad0679e038954f77c5c`
- Connectable PDF SHA-256: `072e91896d389c05c3c9ef5fe68bbd6fb468e535e939dd28339ef058ab818dcd`
- Connected PDF SHA-256: `e31f7001a49a0c321bd5de1a9044a4b573f9fd1b8ea7923bab05b49510b290fb`
- Reject: 0; Major Revision: 0; Minor Revision: 1

## Element labels and source anchors

1. **Accept — Connectable scope and Data Pond.** Paper pp. 1--3; Connectable PDF p. 1 and PDF pp. 5--6/printed pp. 187--188. Provisioning, inter-regional synchronization, independent Data Ponds, and dataset-space allocation/reference/synchronization/movement match.
2. **Accept — Connectable resources and synchronization.** Paper p. 2; Connectable PDF pp. 7--9/189--191. Model, ModelStorage, ModelStorageBinding, Pull/Push rules, and continuous one-directional one-to-one storage mirroring retain source scope.
3. **Accept — Connectable endpoints and values.** Paper p. 2; Connectable PDF p. 11/193. The approximately 110 s and 67 s readiness results for 500 items match.
4. **Accept — initial Connected meaning and future directions.** Paper pp. 1--2, 4, 6--7; Connectable PDF pp. 5--6/187--188 and p. 12/194. Active synchronization/relocation, Direct Node Access, “Decentralized Page Group,” topology-aware placement, and Accelerated Data Transfer are attributed correctly.
5. **Accept — independent and complementary layers.** Paper pp. 1--2, 6--7; Connected PDF p. 4, Section IV-A and p. 6, Figure 2.
6. **Accept — dataset/storage provisioning and migration.** Paper pp. 2, 5--6; Connected PDF pp. 5--6, Section IV-B.
7. **Accept — five-step workflow and Result Return.** Paper pp. 1--3; Connected PDF pp. 4--5, Section IV-A and Figure 3.
8. **Accept — compute-pulls-data, data operation offloading, and in-storage-node.** Paper pp. 1--6; Connected PDF pp. 1--2, p. 5, and p. 14.
9. **Accept — Group B topology and execution role.** Paper pp. 1--3, 5, 7; Connected PDF pp. 13--15 and Figure 8.
10. **Accept — Table 6 Data Source and role tension.** Paper pp. 1--4; Connected PDF p. 17, Table 6. The paper preserves storage-node Data Source and server-node execution without inventing a reconciliation.
11. **Accept — cache, workload, trials, and predecessor values.** Paper pp. 1--2, 5, 7; Connected PDF pp. 13--18. Cache invalidation, physical-storage input/output, Thunderbird `ERROR`, 100 trials, 29.61 GiB, about 6.64 MiB, and 99.978% match.
12. **Accept — absent position-specific predecessor report.** Paper pp. 1--5, 7; Connected PDF Figure 8, metric definition, Table 6, Figure 11, and full text. No separate application-byte values are reported for the two named positions.
13. **Minor Revision — `whole-network total`.** Exact paper locators: p. 3, Table I, Connected row; p. 4, Table II caption; p. 4, Table II, Connected row. Source locators: Connected PDF p. 16, Section VII-A.2 item 4; p. 18, Figure 11; p. 15, Figure 8; p. 17, Table 6. Premise: Connected defines one network transfer volume for each Group B condition but does not define it as an aggregate of every physical link. Failure chain: the topology separates storage, server, and client; B2/B3 execute on the server while Table 6 names storage-node access; Figure 11 nevertheless reports only about the filtered-result size and gives no per-link summation method. Thus `whole-network` overstates the source. Required replacement: `reported condition-level network transfer volume`.
14. **Accept — present Data Source factor.** Paper pp. 1, 3--4, 6. It is explicitly fixed-copy selection rather than predecessor attribution, provisioning, migration, or placement change.
15. **Accept — metric separation.** Paper pp. 1--5, 7. Endpoint-reconciled application bytes exclude framing, headers, retransmissions, and ambient/storage-internal traffic and are not a decomposition.
16. **Accept — storage-placement boundary.** Paper pp. 1--2, 4--7. Fixed-copy selection is separated from provisioning, migration, copy removal, and placement change.
17. **Accept — role-level substrate.** Paper pp. 4--6. Local fourth extended filesystem, Transmission Control Protocol, and warm buffered reads are disclosed rather than called a Connected reproduction.
18. **Accept — conclusion attribution.** Paper p. 7. The conclusion is bounded to the client-facing result and preceding connection observation.

## Disposition

All three `whole-network` expressions were replaced by the source-supported condition-level wording before the next build. No other source-attribution change was required. This audit cannot count because the PDF changed.
