# AUDIT-APPLICATION — auditor (sec-007)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## R-1 (instance-only fix claims; one book)
N/A — no fix-verification claims exist in this repo.

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: the checks are a best-effort signature game
(R-5) with a fixed complexity budget (keyword heuristics only — no dataflow,
no taint tracking, declared as the bound not a roadmap). Residuals: logic
bugs, adversarial naming evasion, waiver soundness.

## R-3 (out-of-band head)
N/A — no hash-chained log. Marker in `oob-heads/auditor.json`.

## R-4 (backlog triage)
**Applied.** No standing findings against this crate. Dogfood note (R-12):
the workspace dogfood run measured 2026-10-10 yields 32 blocking
`panic-path` findings — all in redteam attack-body fixtures and two
organelle glue lines (the check's test-context heuristic doesn't cover
`pub(crate)` attack fns; known R-5 limitation), not in this crate's code.
The old "0 blocking, 10 waived" note in REDTEAM-REPORT.md has been
corrected to the measured 32 blocking / 17 waived. Backlog for this crate
is empty.

## R-5 (signature games best-effort)
**Applied.** All six checks (`secret-file-permissions`, `secret-literal`,
`unsafe-block`, `panic-path`, `todo-in-security-code`, `wildcard-dependency`)
declared best-effort tripwires with a FIXED complexity budget. No expansion
waves; effort goes to structural answers, not more keywords.

## R-6 (detector + consumer + gate)
**Applied (verified, not changed).** Every finding has a named consumer and
gate: the `audit` binary (`src/bin/audit.rs`) exits 1 when any non-waived
finding exists — consumer = CI/human invoking the binary, gate = exit code.
This is the positive example of the R-6 rule in this workspace. Waived
findings are reported but non-blocking by design (documented, not a missing
gate).

## R-7 (property vs change-detection tests)
**Partially applied.** Policy in `TEST-POLICY.md`. This repo's 11 tests are
behavioral tests over `audit()` (a fixture tree yields the expected
findings). Classification: mostly change-detection (they pin the heuristic
vocabulary — e.g. `audit-allow` comments exist precisely because the checks
are vocabulary-coupled, which is honest for a signature game). Individual
labeling is a LOW backlog item; no expectation rewritten in this pass.

## R-8 (honest signing / unsigned provenance)
N/A — findings are JSON records; no provenance or signature claims.

## R-9 (frozen schemas)
**Partially applied.** `Severity` is already a closed enum; `Finding.check`
is a free string (check names are the signature vocabulary — freezing them
is a LOW backlog item). No verdict/status free-text fields.

## R-10 (record in the same motion)
**Applied.** Findings are emitted during the scan (`findings.push` at the
check site), not reconstructed after. The report is the record.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: heuristic false-negative rate unmeasured; waiver soundness is
human judgment.

## R-12 (no unsourced footnotes)
**Applied.** Module docs already say "Heuristic, not a proof". The dogfood
claim (0 blocking, 10 waived) is in REDTEAM-REPORT.md as a recorded result.
No oral footnotes.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p auditor`: 12 passed, 0 failed (11 lib + 1 organelle/bin)

## Wont-fix list (R-4)
None. No standing findings.

## BRUTAL-AUDIT ROLLOUT ROUND 2 — LANE 1 (2026-10-10)

**Scope:** resolve organelle-host/hmac build collision + CallOk API fallout.
**Pin strategy:** hmac 0.12.1 estate-wide — see `~/workspace/dogfood/audit/rollout/HMAC-PIN-STRATEGY.md`.

**This repo:**
- Commit(s): 1a004f5
- Tests: 12/12
- Change: CallOk API: X[".."] => X.output[".."]. Lane .secrets-allowlist WIP left uncommitted.
- Method: mechanical, test-only, zero behavior change. Selective staging; lane WIP (if any) left untouched.
