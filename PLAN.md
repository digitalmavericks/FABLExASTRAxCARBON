# PLAN.md — FABLExASTRAxCARBON 1.0 Architecture & Verification Spec

## Goal
Deliver `FABLExASTRAxCARBON`, a zero-pip-dependency Python 3.10+ CLI and universal agent skill package that orchestrates a 3-way asymmetric AI Model Council across three distinct model ecosystems:
- **Carbon**: Google Gemini / Antigravity family (`agy` CLI -> `gemini` CLI -> `GEMINI_API_KEY` stdlib HTTPS fallback).
- **Astra**: OpenAI GPT / Codex reasoning family (`codex` CLI -> `OPENAI_API_KEY` stdlib HTTPS fallback).
- **Fable**: Anthropic Claude family (`claude` CLI -> `ANTHROPIC_API_KEY` stdlib HTTPS fallback).

## Observable Acceptance Criteria
1. **Zero External Dependencies**: Runs on Python 3.10+ standard library only (`pyproject.toml` `dependencies = []`). Automatically re-execs into an installed Python 3.10+ interpreter if invoked via a legacy macOS system Python 3.9 shim.
2. **Explicit Backend Precedence (`doctor`)**:
   - `python3 scripts/council.py doctor [--json]` checks Python `>=3.10`, `git`, optional `gitleaks`, and binds each seat (`carbon`, `astra`, `fable`) to its highest-precedence installed backend with version output.
   - Zero silent mid-run fallbacks: once a backend binds, a runtime failure is surfaced directly instead of switching providers or faking approval.
3. **Parallel Read-Only Plan Review (`review` / `plan-review`)**:
   - Locks `PLAN.md` exact resolved path and SHA-256 before launching reviewers and re-verifies SHA-256 on completion (TOCTOU guard).
   - Runs active reviewer seats concurrently via `ThreadPoolExecutor` with read-only tool sandboxing (`claude --safe-mode --tools Read,Glob,Grep --permission-mode dontAsk`, `codex exec -s read-only -c approval_policy="never" --ignore-user-config`, `agy --mode plan --sandbox --disable-slash-commands`, `gemini --sandbox --approval-mode plan`).
   - Isolates all temporary prompts, schemas, stdout/stderr logs, and receipts outside the target repository checkout.
   - Enforces strict JSON Schema (`verdict: APPROVED|REVISE|BLOCKED`, `summary`, `findings[{id, severity, path, evidence, fix}]`, `coverage[]`, `limitations[]`).
   - Rejects `APPROVED` if any finding has `high` or `medium` severity; requires `council_verdict == "APPROVED"` only when every active seat completes with `APPROVED` and zero `high`/`medium` findings.
4. **Plan Hash Gate & Clean Delegated Build (`check`, `build`)**:
   - `check` verifies an `APPROVED` `council_result.json` matches the current `PLAN.md` path and SHA-256 and covers the required non-chair critic quorum.
   - `build` enforces a clean git working tree, records pre-build `HEAD`, verifies `--approval` (or explicit `--unreviewed-spec`), runs the builder CLI, independently executes `--proof` (via `shlex.split` without shell expansion), kills child process groups on timeout/interruption, verifies `HEAD` did not advance, and atomically records the post-build snapshot.
5. **Fresh Cross-Provider Diff Inspection (`inspect`)**:
   - Fingerprints tracked diffs, staged index diffs, deletions, symlinks, and untracked files against `--base <commit>` without staging.
   - Disallows `--resume` so final code inspection always runs in fresh cross-provider sessions.
   - Rejects inspection results if pre-inspection and post-inspection workspace snapshot hashes differ (in-place review assumes no concurrent external actor writes and reverts mid-run; use a dedicated git worktree for isolation).
6. **Automated Leakage Gate (`leak-scan`)**:
   - Discovers the enclosing git repository root and scans working-tree files (including relative paths, symlinks, and untracked/ignored local files outside `.git`/cache dirs) plus full `git log --all -m -p --text` commit and merge history (and `gitleaks` when installed) for secret token patterns, private key headers, secret-vault URIs, absolute user home/mount paths, current-host username leaks, and `.council-denylist` / `COUNCIL_DENYLIST` patterns.

## Key Trade-Offs & Non-Goals
- **Single-Turn Runner vs Autonomous Loop**: Like `claudex-loop`, `scripts/council.py` executes bounded, deterministic parallel turns and writes structured receipts. The host session owns human interaction, finding arbitration, and round budgets.
- **Stateless REST Scope**: Pure-stdlib REST fallbacks attach bounded repository file excerpts confined inside `--repo` and disclose stateless limitations explicitly; delegated `build` requires an installed local CLI.
- **Non-Goal**: `review` and `inspect` never authorize production deployment or external publication automatically (`review_is_release_authorization: false`).

## Verification Commands
- Unit test suite: `python3 -m unittest discover -s tests -v`
- Backend health check: `python3 scripts/council.py doctor`
- Repository leak check: `python3 scripts/council.py leak-scan --repo .`
