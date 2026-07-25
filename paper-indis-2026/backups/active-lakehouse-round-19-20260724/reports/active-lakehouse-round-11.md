# Active Lakehouse Round 11

Round 11 closed after `1570.29 s` of conservatively continuous code,
validation, build, and deployment work. This is below its independent
`3600 s` ceiling. Experiment runtime was exempt. No warm-up, timed record,
performance analysis, or manuscript result binding occurred, and the completed-
PDF review count remains `0/8`.

## Strict packet classification

The deferred network-namespace capture contained 169,389 packets with no
kernel drop. Every frame was nonfragmented IPv4 TCP between the exact client
and storage peer; IPv6, ARP, UDP, other IP protocols, fragments, and other peer
addresses each had count zero. Revision r09 therefore registers an empty non-
application-control allowlist.

The client now serializes every processed packet in exactly one of three
categories: allowed IPv4 TCP transport, registered non-application control, or
rejected. Per-flow packet counts, category totals, and typed breakdowns satisfy
the registered A/C/R conservation identities. The capture-admission validator
and independent analyzer reproduce those identities, require zero control and
rejected packets for r09, bind every flow to the frozen IPv4 TCP endpoints, and
reject the version-two schema and tampering. Integrated formatting and all 35
client, evidence, and analysis tests passed.

## Revision r09 launch

Revision r09, its byte-identical thirty-row run sheet, new namespace and PVC
names, rejected-resource sequence, and strict flow contract were registered
before any r09 resource existed. The exact `mobilex` access checks confirmed
that the permitted Control Plane and A100 nodes were Ready. The rebuilt r09
client image was imported only on the Control Plane host.

Server-side validation preceded creation of the isolated r09 namespace, new
256-gibibyte PVC, and new namespaced credential object. The PVC reached Bound,
and no credential value was exposed. The new materialization pod was server-
side validated and launched on the exact A100. Its state, logs, and result were
not read in Round 11 and are deferred to Round 12.

## Paper state

The network-and-storage taxonomy is now an in-flow two-column table that
visually completes Related Work before Experimental Design. A separate audit
found no prior-work distinction outside that taxonomy and no limitation
narrative. Three defensive causal-attribution phrases were removed. The latest
result-free source build is seven pages with no overfull box, but empty result
bindings and nonfinal float diagnostics keep it ineligible. Every TODO and
milestone remains unchecked.
