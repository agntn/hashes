---
name: hashes-checksum
description: Compute a checksum or verify an expected digest with the hashes tools. Use for text, hex or base64 input, especially when two checksums disagree.
license: MIT
---

# Check the bytes first

Is `616263` three bytes or six characters? SHA-256 is happy to hash the wrong six.

Use `hashes_compute` for a new digest. If there's already a checksum to compare against, use `hashes_verify` with the full `expected` value and report its verdict.

- Keep the original text, including any final newline. The default `inputEncoding` is `utf8`.
- For encoded bytes, set `inputEncoding` to `hex` (without `0x`) or `base64`. `encoding` controls the digest, not the input.
- Use the algorithm named by the source. Length alone can't tell SHA-256 from SHA3-256.

This `hashes_verify` call checks the bytes of `abc` and returns `MATCH`:

```json
{
  "algorithm": "sha256",
  "input": "616263",
  "inputEncoding": "hex",
  "expected": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
}
```

A match only ties those bytes to that digest. Check where the expected checksum came from before trusting a download.
