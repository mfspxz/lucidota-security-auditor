# auditor — organelle mapping decisions

Migration reviewed 2026-10-10 under the corrected doctrine (decompose ACTUAL
capabilities; map-or-design per unit, justified here).

## Capability units found (from src/lib.rs + src/bin/audit.rs)

| Unit | Source | Organelle op | Decision |
|---|---|---|---|
| Mechanical audit of a source tree | `audit(target)` (lib.rs:213-383) — walks the target with walkdir; checks secret-literals (Critical), unsafe blocks (High), panic-paths (High), TODO/FIXME/XXX (Medium), secret-file permissions (High), wildcard deps (Medium); attaches `// audit-allow:` waivers; returns `AuditReport` | `scan` | **Bespoke** (`ad`). Justification: the checks are security-domain heuristics over source text (e.g. `secret_literal()` key-pattern matching, test-context tracking via `#[cfg(test)]`/`#[test]` state). No reference organelle scans source trees. `ref-scrape-extract` fetches *web pages* and extracts title/text/links — different domain (network vs. local source), different computation. Adopting it would be a category error. |
| CLI wrapper | `src/bin/audit.rs` (42 lines) — parses argv, calls `audit()`, prints JSON, exits 1 on blocking findings / 2 on error | — (not a separate organelle) | **Covered by `scan`.** The binary is a thin entrypoint over the same `audit()` capability; it adds no computation of its own. One organelle, one op covers both the library and the CLI. Recorded here so the non-duplication is visible. |

## Why one organelle, one op

The crate has exactly one computation (`audit`) and one delivery wrapper (the
CLI). There is nothing to split: the finding pipeline (checks → waivers →
report) is a single pass over the target. One organelle (`ad`), one ReadOnly
op.

## Reference-organelle check (all 12 considered, none adopted)

- `ref-scrape-extract`: fetches an http:// page and extracts title, visible
  text, links. Our unit scans a *local directory of source files* with
  security heuristics. Different input domain, different computation, different
  output. Rejected.
- `ref-text-transform`: pure string transforms (upper/lower/reverse/slug/...).
  Our line-level matching is embedded in per-check logic with test-context
  state — not a named string transform. Rejected.
- `ref-json-validate`: validates a JSON value against a schema. We emit JSON;
  we don't validate caller JSON. Rejected.
- `ref-notify`: queues notifications. `scan` returns findings; it does not
  notify anyone. Rejected.
- `ref-file-cas`, `ref-kv-store`, `ref-ledger-append`, `ref-hash-seal`,
  `ref-http-fetch`, `ref-model-call`, `ref-time-oracle`, `ref-geo-point`: no
  overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Execution facts

- `scan`: ReadOnly (never modifies the target), no capability required.
- Valence **Candidate** — honest, and the crate's own docs say it: "Heuristic,
  not a proof." Findings are evidence-backed (file + line + matched text) but
  the scan is not exhaustive (naive string handling, no parser). Proven would
  be valence inflation.
- fs: read-only, per-call target allowlist (`${AUDIT_TARGET}`).
- No network, no secrets (audit *detects* secret literals; it holds none and
  manifests no capability values — `granted_capabilities` is empty).
- Stateless: suspend = no-op, kill = drop in-flight; host emits final receipt.
- Envelope: 1 cpu / 256 MB / 120 s wall-time (directory scans can be slow).
