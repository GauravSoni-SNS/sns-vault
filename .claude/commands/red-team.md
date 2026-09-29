---
description: Run an adversarial security pass against a build-ladder level before closing it
argument-hint: <L1|L2|L3|L4|L5|L6|L7|L8|L9> [optional focus area]
allowed-tools: Read, Grep, Glob, Bash, Agent
---

Run a red-team pass against SNS Vault at ladder level **$1**.

Read `src/docs/ROADMAP_AND_PHASES.md` Section 1 to establish what level $1 claims to defend against and — importantly — what it is *allowed* to still be weak at. Findings that a level is weak at something a higher level addresses are noise, not findings.

Then launch the `vault-breaker` agent with that level's scope, plus any focus area given in `$2`.

Alongside it, run the mechanical checks for this level from **Part XVI** §6:

- `cargo test` and `cargo clippy -- -D warnings`
- `cargo audit` and `cargo deny check`
- `cargo miri test -p sns_vault_core` if configured
- the fuzz targets for this level, short runs
- the adversarial-server harness if the level is L6 or above
- canary sweeps over the local store, logs and temp directories
- a grep for the prohibited-log list in **Part VI** §6

Consolidate everything into one report:

1. Findings, most severe first, in the `vault-breaker` output format
2. The verdict: **CLOSE** or **DO NOT CLOSE** — do not close with any open Critical or High
3. Which acceptance tests from this level's exit gate pass, and which do not, with actual output
4. What was not covered, and why

Append every new finding to `src/docs/ROADMAP_AND_PHASES.md` Section 4 with date, level, source, severity, reproduction, affected spec part, and the regression test that must be added.

Do not fix anything in this pass. Finding and fixing in one motion is how a reviewer talks themselves out of a real finding.
