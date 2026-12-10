---
name: unpack
description: Detect and unpack executable packers (UPX, ASPack, AP32, GZIP, ZLIB, XZ, LZMA) using the unpack CLI. Run `unpack detect <FILE>` or `unpack <FILE> [OUTPUT]` directly without inspecting help or binary headers first.
---

# unpack

Use installed `unpack`; if absent in the repo, run `cargo run --quiet --release --` (or `.\unpack.exe` on Windows).

Default to compact text output. Do not pass `--json` unless machine-readable output, full `history` layers, or structured `warnings` are required.

## Core commands

- **Detect packer**: `unpack detect <FILE>`
- **Unpack (default output `<stem>_unpacked.<ext>`)**: `unpack <FILE>`
- **Unpack to specific output**: `unpack <FILE> <OUTPUT>`
- **JSON output**: add `--json`

## One-liner (natural language)

A single quoted sentence, English or Chinese, is translated into the flags above. Always quote paths inside the sentence.

- `unpack 'unpack "in.exe" to "out.exe" as json'`
- `unpack 'what packer is "app.exe"'`
- `unpack 'recover "old.exe" to "fixed.exe"'`
- `unpack '解包 "a.exe" 到 "b.exe"'` · `unpack '识别 "a.exe" json'`
- Pipe: `echo 'detect "app.exe" as json' | unpack`

Unrecognized sentences exit with `invalid: could not understand`; fall back to explicit flags instead of rephrasing repeatedly.

Do not run `unpack help`, `unpack formats`, `strings`, or hex dumps before calling `unpack detect <FILE>` or `unpack <FILE>`.

## Error & edge-case routing

- **LZMA-Alone**: if detection/unpacking reports LZMA-Alone or fails on a raw LZMA stream, retry once with `--format LZMA`.
- **Corrupt or partial payload**: retry once with `--recover`.
- **Existing output file**: do not pass `--force` unless the user explicitly asks to overwrite.
- **Multi-layer packing**: default depth is unlimited (cap 1024); pass `--depth <N>` only when asked to limit layers.
