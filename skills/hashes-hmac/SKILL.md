---
name: hashes-hmac
description: Reproduce a public HMAC test vector with the hashes tools. Use when a keyed message digest disagrees with a reference tag or the key and message use different encodings.
license: MIT
---

# Reproduce an HMAC

Use `hashes_hmac_compute` with public test data. Keep production keys out of tool calls and chat. For a live verifier, use the application's local verification API.

Set `keyEncoding` and `inputEncoding` independently. Both default to `utf8`. Keep the message exactly as signed, including spaces and line endings. Set `encoding` to the reference tag's format (hex by default).

In RFC 4231 test case 1, the key is 20 bytes of `0b`. The message is just `Hi There`.

```json
{
  "algorithm": "sha256",
  "key": "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
  "keyEncoding": "hex",
  "input": "Hi There"
}
```

Compare the full tag with `b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7`. Got a different tag? Check the key length after decoding. Forty bytes is twice the key you ordered.
