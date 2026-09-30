# Indexed mutable download lookup

`ResidentPort` prepares one `ordered_downloads` flag per chip. The flag
records increasing, disjoint host intervals in the selected download plan.
For these plans, `clip_host_spans` uses binary search to find the first span
ending after each changed range's start, then visits intersecting spans.
The general interval walk remains available for other Copy arrangements.

GPT KV plans contain8192 rows while each Decode changes one row. The new
lookup selects that row directly and retains its exact host/device offsets.
Its ranges already arrive sorted and merged from the ordinary call ABI.
