# Security Policy

## Overview

ShellXray is a **static analysis tool** — it deobfuscates and analyzes shell scripts
**without executing them**. This is a core security guarantee of the project.

## Analysis Safety

- **No script execution**: ShellXray never runs, sources, or evaluates the input script.
- **No network calls**: Analysis is performed entirely offline. No telemetry, no
  external lookups, no data transmission.
- **No temp files**: All analysis happens in memory. Nothing is written to disk
  unless the user explicitly requests output via `--output`.
- **Depth limits**: Recursive deobfuscation is capped to prevent infinite loops
  from maliciously nested `eval` constructs.

## Reporting Security

- IOC extraction is informational only — extracted URLs, IPs, and commands are
  reported for analyst review and are **not** automatically acted upon.
- No user input is logged or transmitted externally.

## Dependency Security

Dependencies are pinned in `Cargo.lock`:
- `clap` (CLI parsing)
- `serde` / `serde_json` (serialization)
- `base64` (decoding)

No dependencies with known CVEs are used. Run `cargo audit` to check for
advisories.

## Reporting a Vulnerability

If you discover a vulnerability in ShellXray, please open a private security
advisory on GitHub or email the maintainer. Do not open a public issue for
security vulnerabilities.
