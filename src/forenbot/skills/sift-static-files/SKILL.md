---
name: sift-static-files
description: Identify and correlate recovered files with read-only static tools.
---

Select a file from inventory. In analyze, set path to the quoted absolute
/evidence path. Start with `file -- "$path"` and `sha256sum -- "$path"`.
Use these to identify the file format and tie results to the manifest.
For PE metadata use pefile or `objdump -p "$path"`. Read headers, imports,
sections and version records according to the question. Record whether a
location is a file offset, RVA or VA. For candidate strings use
`strings -a -t x "$path"` or `strings -el -t x "$path"` with a specific filter.
Correlate a name or digest with an execution record or filesystem artifact.
Print the field, value, location and artifact path. Never execute samples
natively; for packed samples follow sift-malware-unpack.
