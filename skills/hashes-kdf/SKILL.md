---
name: hashes-kdf
description: Reproduce a public key derivation test vector with @agntn/hashes. Use when PBKDF2, scrypt or Argon2 results differ between implementations or between runs.
compatibility: Requires the hashes CLI or the hashes tools.
license: MIT
---

# Reproduce a derivation

Same input, different output? Check the salt first. PBKDF2, scrypt and Argon2 draw a new one when omitted. A second call gets a second salt, not a second opinion.

Use public test inputs only. Keep real passwords and derived keys out of chat, tool calls and command history.

1. Look up the algorithm with `hashes algorithms pbkdf2` or `hashes_algorithms`. Match the variant and cost settings to the reference, not the local defaults.
2. Supply the original salt in hex. Record the input encoding, salt, parameters and output encoding alongside the result. Without the original salt, report what's missing.
3. Compare the full result with the reference. For PBKDF2, check the underlying digest and the output length in bytes. For Argon2, check the memory units too.

## PBKDF2 with HMAC-SHA256

Here `73616c74` encodes the four bytes of `salt`. One iteration is for this test only.

```sh
hashes hash pbkdf2 password --salt 73616c74 --digest sha256 --iterations 1 --key-length 32
```

With `hashes_compute`, `salt` stays outside `parameters`:

```json
{
  "algorithm": "pbkdf2",
  "input": "password",
  "salt": "73616c74",
  "parameters": { "digest": "sha256", "iterations": 1, "keyLength": 32 }
}
```

Both should give `120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b`.
