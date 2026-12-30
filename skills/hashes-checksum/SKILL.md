---
name: hashes-checksum
description: Compute or verify a digest with @agntn/hashes. Use when checksums disagree, the input might be hex or base64, or a protocol hashes a digest twice.
compatibility: Requires the hashes CLI or the hashes tools.
license: MIT
---

# Check the bytes first

Is `616263` three bytes or six characters? SHA-256 is happy to hash the wrong six.

Use `hashes hash` or `hashes_compute` for a new digest. Already have a checksum? Verify the full value instead. Both examples below check the bytes of `abc` and return `MATCH`.

```sh
hashes verify sha256 616263 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad --input-encoding hex
```

With `hashes_verify`:

```json
{
  "algorithm": "sha256",
  "input": "616263",
  "inputEncoding": "hex",
  "expected": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
}
```

## When the result differs

- Keep the original text, including any final newline. The default is UTF-8. For encoded bytes, use `--input-encoding` (`inputEncoding`) with `hex` without `0x`, or `base64`. `--encoding` (`encoding`) describes the digest instead.
- Check the algorithm against the source. `hashes identify` or `hashes_digest_identify` can suggest candidates. Length alone can't tell SHA-256 from SHA3-256.
- For two rounds, check what the second round takes. `hashes hash sha256 abc --rounds 2 --chain bytes` hashes 32 bytes on the second pass. `--chain hex` hashes 64 lowercase characters instead. In the tools, put `rounds` and `chain` inside `parameters`.

A match only ties those bytes to that digest. Check where the expected checksum came from before trusting a download.
