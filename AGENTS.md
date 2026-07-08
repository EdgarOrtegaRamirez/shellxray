# AGENTS.md — ShellXray

## Project Overview

ShellXray is a Rust CLI tool and library for deobfuscating and analyzing shell/bash scripts for security. It statically detects obfuscation techniques, recursively unwraps `eval` layers, decodes base64/hex/octal payloads, extracts indicators of compromise (IOCs), scores risk, and beautifies scripts — **without executing anything**.

## Architecture

The analysis pipeline flows through these modules:

```
Input → Detector → Deobfuscator → Extractor → Risk Scorer → Report Generator
```

| Module | File | Responsibility |
|--------|------|----------------|
| `tokenizer` | `src/tokenizer.rs` | Shell-aware tokenizer (handles quotes, escapes, comments, heredocs) |
| `detector` | `src/detector.rs` | Detects obfuscation techniques via byte-level pattern matching |
| `deobfuscator` | `src/deobfuscator.rs` | Recursively unwraps eval layers, decodes payloads, resolves variables |
| `decoder` | `src/decoder.rs` | Decoding primitives: base64, hex, octal, ROT13, reverse, ANSI-C |
| `extractor` | `src/extractor.rs` | Extracts IOCs: URLs, IPs, domains, commands, file paths, emails, crypto addresses |
| `risk` | `src/risk.rs` | Computes 0–100 risk score from techniques, IOCs, and deobfuscation depth |
| `beautifier` | `src/beautifier.rs` | Reformats obfuscated one-liners into readable scripts |
| `report` | `src/report.rs` | Generates text, JSON, and Markdown reports |
| `model` | `src/model.rs` | Data models: `AnalysisReport`, `ObfuscationTechnique`, `Ioc`, `RiskScore` |

## Build & Test

```bash
cargo build          # Build
cargo test           # Run all tests (30 unit + 1 doc)
cargo clippy         # Lint (must be clean)
cargo fmt --check    # Format check (must be clean)
cargo run -- analyze --help  # Run CLI
```

## Key Design Decisions

- **No regex dependency** — detection uses byte-level parsing for reliability and zero external regex crate overhead
- **Static analysis only** — the script is never executed; all analysis is pattern-based
- **Recursive deobfuscation** — eval layers are unwrapped up to a configurable depth limit to prevent infinite loops
- **Serde serialization** — all models derive `Serialize`/`Deserialize` for JSON output and future API integration

## CI

GitHub Actions workflow at `.github/workflows/ci.yml` runs `cargo fmt --check`, `cargo clippy`, and `cargo test` on push/PR.

## Conventions

- Follow standard Rust conventions: `snake_case` for functions/variables, `PascalCase` for types
- All public functions have doc comments
- Tests are co-located in each module under `#[cfg(test)] mod tests`
- Commit messages follow conventional commits: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `ci:`, `security:`
