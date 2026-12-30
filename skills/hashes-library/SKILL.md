---
name: hashes-library
description: Integrate @agntn/hashes in JavaScript or TypeScript. Use when choosing between the registry and a byte function, hashing a batch or checking a digest in application code.
compatibility: Requires a JavaScript or TypeScript project with @agntn/hashes installed.
license: MIT
---

# Pick the import by the result

Need the algorithm name, encoding and digest together? Use the registry. `create` takes an exact name. For a label like `SHA-256`, use `resolveAlgorithm` instead. Reuse the instance for a batch.

```ts
import { create, digestMatches } from "@agntn/hashes";

const hash = create("sha256");
const expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const results = hash.hash(["abc", "616263"]);
console.log(results.map((result) => digestMatches(result, expected)));
```

Expect `[true, false]`. The registry treats strings as UTF-8. Hex doesn't decode itself.

## Keep bytes as bytes

For a fixed algorithm and a binary result, import the byte function directly. Pass a `Uint8Array`. Only use `TextEncoder` when starting from text.

```ts
import { sha256 } from "@agntn/hashes/sha2";

const bytes = new Uint8Array([0x61, 0x62, 0x63]);
const digest = sha256(bytes);
console.log(digest.length, digest[0]);
```

Expect `32 186`. That's 32 bytes starting with `0xba`, the same digest as `abc`. For a full comparison, pass `bytes` to the registry and use `digestMatches` with the complete expected value.
