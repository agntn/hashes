---
name: hashes-hmac
description: Reproduce a public HMAC test vector with @agntn/hashes. Use when a keyed message digest disagrees with a reference tag or the key and message use different encodings.
compatibility: Requires the hashes CLI or the hashes tools.
license: MIT
---

# Reproduce an HMAC

Use public test data. Keep production keys out of command arguments, tool calls and chat. For a live verifier, use the application's local verification API.

Check `hashes algorithms sha256` or `hashes_algorithms` for HMAC support. A plain hash of the key and message won't do.

In RFC 4231 test case 1, the key is 20 bytes of `0b`. The message is just `Hi There`.

The CLI takes the key last:

```sh
hashes hmac sha256 'Hi There' 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b --key-encoding hex
```

With `hashes_hmac_compute`:

```json
{
  "algorithm": "sha256",
  "key": "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
  "keyEncoding": "hex",
  "input": "Hi There"
}
```

Compare the full tag with `b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7`. Got a different tag? Check the key length after decoding. Forty bytes is twice the key you ordered.

Set `--key-encoding` (`keyEncoding`) and `--input-encoding` (`inputEncoding`) independently. Both default to `utf8`. Keep the message exactly as signed, including spaces and line endings. Set `--encoding` (`encoding`) to the reference tag's format (hex by default).
