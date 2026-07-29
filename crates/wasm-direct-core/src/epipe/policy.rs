use crate::{error::bail, result::Result};

/// Admission limits for one `ePipe` construction.
///
/// The default is compatibility-oriented: every limit is the host address
/// space maximum.  Embedders accepting untrusted graphs should derive a
/// stricter policy from their runtime configuration and install it on the
/// `EPipeInterpreter`. Allocation failures remain fallible even
/// under the compatibility policy.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EPipeResourcePolicy {
    max_command_bytes: usize,
    max_parsed_nodes: usize,
    max_graph_nodes: usize,
    max_graph_edges: usize,
    max_buffer_pools: usize,
    max_queue_entries: usize,
    max_queue_allocation_bytes: usize,
}

impl Default for EPipeResourcePolicy {
    #[inline]
    fn default() -> Self {
        Self::compatibility()
    }
}

impl EPipeResourcePolicy {
    /// A policy that preserves the historical address-space limits.
    pub const fn compatibility() -> Self {
        Self {
            max_command_bytes: usize::MAX,
            max_parsed_nodes: usize::MAX,
            max_graph_nodes: usize::MAX,
            max_graph_edges: usize::MAX,
            max_buffer_pools: usize::MAX,
            max_queue_entries: usize::MAX,
            max_queue_allocation_bytes: usize::MAX,
        }
    }

    /// Sets the maximum UTF-8 command length in bytes.
    pub const fn with_max_command_bytes(mut self, max: usize) -> Self {
        self.max_command_bytes = max;
        self
    }

    /// Sets the maximum number of nodes produced by the command parser.
    pub const fn with_max_parsed_nodes(mut self, max: usize) -> Self {
        self.max_parsed_nodes = max;
        self
    }

    /// Sets the maximum number of nodes in a guest graph.
    pub const fn with_max_graph_nodes(mut self, max: usize) -> Self {
        self.max_graph_nodes = max;
        self
    }

    /// Sets the maximum number of source and sink entries in a guest graph.
    pub const fn with_max_graph_edges(mut self, max: usize) -> Self {
        self.max_graph_edges = max;
        self
    }

    /// Sets the maximum number of guest buffer pools.
    pub const fn with_max_buffer_pools(mut self, max: usize) -> Self {
        self.max_buffer_pools = max;
        self
    }

    /// Sets the maximum capacity of each submission or completion queue.
    pub const fn with_max_queue_entries(mut self, max: usize) -> Self {
        self.max_queue_entries = max;
        self
    }

    /// Sets the aggregate byte budget for queue and scheduler storage.
    pub const fn with_max_queue_allocation_bytes(mut self, max: usize) -> Self {
        self.max_queue_allocation_bytes = max;
        self
    }

    /// Returns the command-byte limit.
    pub const fn max_command_bytes(&self) -> usize {
        self.max_command_bytes
    }

    /// Returns the parsed-node limit.
    pub const fn max_parsed_nodes(&self) -> usize {
        self.max_parsed_nodes
    }

    /// Returns the guest-graph node limit.
    pub const fn max_graph_nodes(&self) -> usize {
        self.max_graph_nodes
    }

    /// Returns the guest-graph edge limit.
    pub const fn max_graph_edges(&self) -> usize {
        self.max_graph_edges
    }

    /// Returns the guest buffer-pool limit.
    pub const fn max_buffer_pools(&self) -> usize {
        self.max_buffer_pools
    }

    /// Returns the per-queue entry limit.
    pub const fn max_queue_entries(&self) -> usize {
        self.max_queue_entries
    }

    /// Returns the aggregate queue-allocation byte limit.
    pub const fn max_queue_allocation_bytes(&self) -> usize {
        self.max_queue_allocation_bytes
    }

    pub(crate) fn admit_command(&self, bytes: usize) -> Result<()> {
        if bytes > self.max_command_bytes {
            super::record_epipe_rejection(
                super::EPipeRejection::CommandBytesExceedPolicy,
            );
            bail!(
                InvalidInput,
                "ePipe command has {bytes} bytes; policy allows {}",
                self.max_command_bytes
            )
        }
        Ok(())
    }

    pub(crate) fn admit_parsed_nodes(&self, nodes: usize) -> Result<()> {
        if nodes > self.max_parsed_nodes {
            super::record_epipe_rejection(
                super::EPipeRejection::ParsedNodesExceedPolicy,
            );
            bail!(
                InvalidInput,
                "ePipe command has {nodes} nodes; policy allows {}",
                self.max_parsed_nodes
            )
        }
        Ok(())
    }

    pub(crate) fn admit_graph(&self, nodes: usize, edges: usize) -> Result<()> {
        if nodes > self.max_graph_nodes {
            bail!(
                InvalidInput,
                "ePipe guest graph has {nodes} nodes; policy allows {}",
                self.max_graph_nodes
            )
        }
        if edges > self.max_graph_edges {
            bail!(
                InvalidInput,
                "ePipe guest graph has {edges} edges; policy allows {}",
                self.max_graph_edges
            )
        }
        Ok(())
    }

    pub(crate) fn admit_buffer_pools(&self, buffers: usize) -> Result<()> {
        if buffers > self.max_buffer_pools {
            bail!(
                InvalidInput,
                "ePipe graph has {buffers} buffer pools; policy allows {}",
                self.max_buffer_pools
            )
        }
        Ok(())
    }

    /// Admits a set of queue allocations, expressed as `(entries, bytes per
    /// entry)`.  All arithmetic is checked before any caller allocation.
    pub(crate) fn admit_queue_allocations(
        &self,
        allocations: &[(usize, usize)],
    ) -> Result<usize> {
        let mut total = 0usize;
        for &(entries, entry_size) in allocations {
            if entries > self.max_queue_entries {
                super::record_epipe_rejection(
                    super::EPipeRejection::QueueEntriesExceedPolicy,
                );
                bail!(
                    InvalidInput,
                    "ePipe queue has {entries} entries; policy allows {}",
                    self.max_queue_entries
                )
            }
            let bytes = match entries.checked_mul(entry_size) {
                Some(bytes) => bytes,
                None => bail!(OutOfMemory, "ePipe queue byte size overflow"),
            };
            total = match total.checked_add(bytes) {
                Some(total) => total,
                None => bail!(OutOfMemory, "ePipe queue allocation overflow"),
            };
        }
        if total > self.max_queue_allocation_bytes {
            bail!(
                InvalidInput,
                "ePipe queues require {total} bytes; policy allows {}",
                self.max_queue_allocation_bytes
            )
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use core::mem;

    use crate::error::ErrorKind;

    use super::*;
    use crate::epipe::EPipeEntry;

    #[test]
    fn every_policy_limit_accepts_n_and_rejects_n_plus_one() {
        let policy = EPipeResourcePolicy::default()
            .with_max_command_bytes(8)
            .with_max_parsed_nodes(3)
            .with_max_graph_nodes(5)
            .with_max_graph_edges(7)
            .with_max_buffer_pools(2)
            .with_max_queue_entries(4)
            .with_max_queue_allocation_bytes(8 * mem::size_of::<EPipeEntry>());

        policy.admit_command(8).unwrap();
        assert_eq!(
            policy.admit_command(9).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
        policy.admit_parsed_nodes(3).unwrap();
        assert_eq!(
            policy.admit_parsed_nodes(4).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
        policy.admit_graph(5, 7).unwrap();
        assert_eq!(
            policy.admit_graph(6, 7).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
        assert_eq!(
            policy.admit_graph(5, 8).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
        policy.admit_buffer_pools(2).unwrap();
        assert_eq!(
            policy.admit_buffer_pools(3).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
        let queue_pair = |policy: EPipeResourcePolicy, cq, sq| {
            policy.admit_queue_allocations(&[
                (cq, mem::size_of::<EPipeEntry>()),
                (sq, mem::size_of::<EPipeEntry>()),
            ])
        };
        queue_pair(policy, 4, 4).unwrap();
        assert_eq!(
            queue_pair(policy, 5, 4).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
        let byte_limited = policy.with_max_queue_allocation_bytes(
            8 * mem::size_of::<EPipeEntry>() - 1,
        );
        assert_eq!(
            queue_pair(byte_limited, 4, 4).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
    }

    #[test]
    fn huge_advertised_queue_metadata_is_rejected_without_allocation() {
        let policy = EPipeResourcePolicy::default()
            .with_max_graph_nodes(1024)
            .with_max_graph_edges(4096)
            .with_max_buffer_pools(256)
            .with_max_queue_entries(1024)
            .with_max_queue_allocation_bytes(64 * 1024);
        assert_eq!(
            policy
                .admit_graph(usize::MAX, usize::MAX)
                .unwrap_err()
                .kind(),
            &ErrorKind::InvalidInput
        );
        assert_eq!(
            policy.admit_buffer_pools(usize::MAX).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
        assert_eq!(
            policy
                .admit_queue_allocations(&[
                    (usize::MAX, mem::size_of::<EPipeEntry>()),
                    (usize::MAX, mem::size_of::<EPipeEntry>()),
                ])
                .unwrap_err()
                .kind(),
            &ErrorKind::InvalidInput
        );

        let compatibility = EPipeResourcePolicy::compatibility();
        assert_eq!(
            compatibility
                .admit_queue_allocations(&[(usize::MAX, 2)])
                .unwrap_err()
                .kind(),
            &ErrorKind::OutOfMemory
        );
    }
}
