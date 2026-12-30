---
name: hashes-files
description: Hash files or stdin and verify a directory against a checksum manifest with @agntn/hashes. Use for downloads, build artifacts and release checks, including unexpected extra files.
compatibility: Requires the hashes CLI and local access to the files.
license: MIT
---

# Check the files, not their names

`hashes hash sha256 archive.zip` hashes eleven characters. Want the archive? Use `hashes hash sha256 --file archive.zip`. For a stream, `hashes hash sha256 -` reads stdin byte for byte.

## Check a release

Start with a trusted manifest. Run this from the directory containing `SHA256SUMS` and the downloaded `release/` tree. The paths in the manifest are relative to `release/`.

```sh
hashes check SHA256SUMS release --algorithm sha256 --strict
```

Use `--algorithm` for untagged lines from `sha256sum`. Tagged lines carry their own algorithm. Keep `--strict` when the manifest describes the whole release. Otherwise omit it and report that extra files went unchecked.

Report missing, unreadable or mismatched files by path. A failed check is no reason to regenerate the manifest.

## Publish a baseline

Only create a manifest from known good files. Pick an unused output path outside the tree. For a local `build/` directory:

```sh
hashes manifest sha256 build --output build.sums
hashes check build.sums build --strict
```

That second command checks the round trip. It doesn't establish who built the files.
