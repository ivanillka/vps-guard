# AGENTS.md - ponytail rules for vps-guard

## Defaults

- Minimal code. Prefer deletion over addition.
- No new dependencies without a concrete reason. Allowed: `std`, `clap` (derive), `serde` / `serde_json`. Nothing that needs a C toolchain.
- No network egress. No writes to the audited host. No LLM.
- Checks are read-only. Missing tools or `EACCES` => skip with a note, never crash.
- Subprocesses only when needed: `ss`, `ufw`, `systemctl`, `docker`. Each optional.
- `--root DIR` prefixes every filesystem read and command mock path (fixtures for tests).

## Style

- Small modules per check area under `src/checks/`.
- Parsers stay pure and unit-tested against fixtures.
- Do not invent checks outside the v0 spec.
- No em dashes in docs or user-facing strings.

## Validation before done

```
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```
