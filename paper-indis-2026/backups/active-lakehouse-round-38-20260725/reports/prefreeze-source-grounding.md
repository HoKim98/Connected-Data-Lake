# Pre-freeze predecessor source-grounding audit

- Candidate PDF SHA-256: `ebbb3e4ba00cde3fd8699d04660b12f9c53ff2ca77492099689cf7dde6c959df`
- Manuscript SHA-256: `66fac328f7e6d3d5c7fa709da6f3b0879ca84feb3464f1eb2fee83221018e2a3`
- Sources: the supplied 2026 Connectable Data Lake and Connected Data Lake PDFs only
- Independent audit result: `Reject 0 / Major Revision 0 / Minor Revision 0`

## Connected Data Lake evidence

- Section VII-A states that the native and WebAssembly Group B operations execute on the server node.
- Figure 8 places the gateway on the server node and the Ceph block device behind four storage nodes.
- Table 6 lists gateway retrieval for B1 and storage-node access for B2 and B3 in its `Data Source` column.
- Step 5, `Result Return`, sends only filtered data across the network to the client.
- The Group B evaluation defines network transfer volume as total data transmitted over the network and reports one value per condition: 29.61 GiB versus approximately 6.64 MiB, including the predecessor's 99.978% result. It does not report the storage-node--server-node and server-node--client-node positions separately.
- The paper describes Connectable and Connected as independent but complementary, assigns physical and logical storage-infrastructure orchestration to Connectable, and assigns programmable compute in provisioned storage to Connected.
- Its provisioning discussion distinguishes logical dataset space from physical storage space and requires migration capable of changing physical data location.
- Its definition of `in-storage-node` is same-node code execution without an additional network hop.

## Connectable Data Lake evidence

- A Data Pond is an independently deployed and managed object-storage unit.
- Connectable coordinates dataset-space allocation, reference, synchronization, and movement across Data Ponds.
- `Model`, `ModelStorage`, and `ModelStorageBinding`, the Pull/Push rules, and continuous one-directional one-to-one storage mirroring match the supplied paper.
- The evaluation endpoints are allocation and synchronization readiness; the reported 500-item results are approximately 110 s and 67 s.
- The initial meaning of Connected as the next stage for active synchronization and relocation and the future directions concerning node access, decentralized pages, topology-aware placement, and network/storage acceleration match the supplied paper.

## Dispositions applied before this audit closed

- `Physical and logical orchestration` is attributed to the later Connected paper's characterization of Connectable, not presented as a direct expression of the earlier Connectable paper.
- The present two-connection observation is described as lying between predecessor evaluation scopes, not as a connection interface measured by Connectable.
- Connectable's predecessor result is called a dataset-synchronization readiness evaluation, not a transfer-volume measurement.
- The named infrastructure items are called Connected-stage future directions presented by the Connectable paper; no claim is made that their current status was rechecked.

No paper source or evidence file was changed by the independent auditors. No Git operation was used.
