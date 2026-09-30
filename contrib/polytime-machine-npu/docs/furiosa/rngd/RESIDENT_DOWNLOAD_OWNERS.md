# Resident output download ownership

`resident.rs::download_owners` assigns each CPU-visible byte to the highest
chip ordinal that writes it. This preserves the final byte produced by the
previous ascending-chip serial download order. Upload plans retain every chip.

The input is one list of `(host_offset,device_offset,length)` spans per chip.
Visit chips in descending order. Subtract the union of higher-chip host spans
from each current span. Each remaining interval keeps its original device
address plus the interval's displacement. Add the current chip's original
intervals to the covered union and merge adjacent or overlapping intervals.

The resulting download intervals occupy disjoint host ranges across chips.
`ResidentPort` stores these beside its upload spans. Output and mutable-input
downloads use the assigned intervals; indexed mutable downloads intersect the
assigned intervals with changed-row ranges. Each chip performs its retained
DMA spans through the existing parallel session pool.

GPT T4 hidden output partitions token rows across four chips. The Copy node
places chip c at host offset c*5760, with 5760 bytes from device offset zero.
A one-row CPU prefix therefore reads chip0. Query and KV partition columns
and retain every chip's distinct range. Replicas and partial overlaps follow
the same byte-level ownership rule.

The implementation uses EDF Copy coordinates and arbitrary chip counts.
`record_downloads` updates output generations and host contents after all
retained transfers complete. The original task bindings and PE execution
remain the producers of every returned byte.
