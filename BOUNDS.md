# BOUNDS — auditor (sec-007)

**Date:** 2026-10-10 (brutal-audit R-2). Heuristic, not a proof — every
finding is evidence-backed (file + line + matched text), but absence of
findings is not absence of bugs.

## What this crate catches (best-effort signature game, R-5)

- Secret-bearing files with wrong permissions (`secret-file-permissions`).
- Secret literals in source (`secret-literal` keyword scan).
- `unsafe` blocks, panic paths, TODO/FIXME/XXX in security code,
  wildcard dependencies.
- Fixed complexity budget: keyword heuristics only. No dataflow, no taint
  tracking, no semantic analysis — that is the documented bound, not a
  roadmap.

## What it does NOT catch (documented residuals)

- Logic bugs, cryptographic misuse, protocol flaws, or anything requiring
  understanding code semantics. The heuristics are tripwires, not analysis.
- Findings outside the keyword vocabulary (adversarial naming evades the
  scan trivially — declared, not hidden).
- Waived findings: reported but non-blocking by design; a waiver is a
  human decision recorded in the report, not a machine override.

## Enforcement (R-6)

- Consumer + gate: the `audit` binary exits 1 when any non-waived (blocking)
  finding exists. The gate is the exit code; the consumer is CI/human
  invoking the binary. A detector with this gate is a control; without it,
  it would be deleted per R-6.

## UNKNOWN (R-11)

- False-negative rate of the heuristics on real codebases: unmeasured.
- Whether the waiver reasons recorded are actually sound: human judgment,
  not machine-checked.
