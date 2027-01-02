<!-- unified870-1: one tree, identical hashes -->
# Unified tree identity

The changed-files zip and the unified patch describe one and
the same tree. Packaging is deterministic (sorted entries,
fixed zip timestamps) and verifies before delivery that:

1. applying the patch to the original vc30600 text tree,
2. overlaying the changed-files zip on the same original, and
3. the merged working tree

are byte-identical file for file. The delivery report carries
the SHA-256 of the zip, the patch, the report, and the tree
hash (SHA-256 over sorted `path + file-sha256` lines).
