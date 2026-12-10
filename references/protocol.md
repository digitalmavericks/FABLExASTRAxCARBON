# Council Arbitration & Verification Protocol

## 1. Deltas & Failure Modes Only

Every reviewer and inspector prompt enforces a strict anti-noise contract:
- Zero praise, zero executive summary fluff, zero restating of `PLAN.md`.
- Zero artificial finding quotas: an `APPROVED` review with `findings: []` is valid when no concrete defects exist.
- Every finding must cite an exact `path`, concrete `evidence` (failure mechanism, race window, unhandled error, or spec mismatch), and an actionable `fix`.

## 2. Mechanical Verdict Rules

`validate_review()` rejects contradictory model outputs before aggregation:
- `APPROVED` **cannot** include any `high` or `medium` finding (`low` non-blocking polish items are allowed).
- `REVISE` **must** include at least one concrete finding.
- `BLOCKED` **must** explain what evidence or file could not be inspected in `limitations`.
- Non-`BLOCKED` verdicts **must** list the files or sections actually checked in `coverage`.

`aggregate_council_verdict()` computes `council_verdict` conservatively:
1. Any failed/timed-out seat -> `status: "failed"`, `council_verdict: "BLOCKED"`.
2. Any seat returning `BLOCKED` -> `council_verdict: "BLOCKED"`.
3. Any seat returning `REVISE` -> `council_verdict: "REVISE"`.
4. All active seats returning `APPROVED` (with 0 `high`/`medium` findings) -> `council_verdict: "APPROVED"`.

## 3. Chair Arbitration & Bounded Rounds

- The Chair (host agent) owns technical judgment. If two critics disagree or a critic misreads an existing file, the Chair verifies the actual code, documents the disposition with file/line evidence in `--feedback`, and either updates `PLAN.md` or records why the suggestion was declined.
- Cap plan-review loops at **3 rounds** and post-build fix/inspect loops at **2 rounds** to prevent infinite bikeshedding.
- Any edit to `PLAN.md` changes `plan_sha256` and invalidates prior approvals (`council.py check` enforces exact byte-level SHA-256 equality).

## 4. Process-Group & TOCTOU Guarantees

- Every child CLI launches in its own POSIX session / Windows process group (`start_new_session=True`).
- Timeout expiry or `SIGTERM`/`SIGHUP` on the parent terminates all active child process groups immediately so background CLI workers never linger or mutate files after abort.
- Both `review` (on `PLAN.md`) and `inspect` (on `snapshot(repo, base)`) re-hash workspace state after parallel workers return; mid-run file mutations invalidate the run automatically.

## 5. Pre-Publish Leakage Hygiene (`leak-scan`)

Run `python3 scripts/council.py leak-scan --repo .` prior to pushing or opening a pull request. It checks both working-tree files and full `git log --all -p` commit patches (including commit author metadata) against:
- Common API key and OAuth/PAT token patterns
- Private key PEM headers and secret-vault `op://` URIs
- Hardcoded macOS/Linux/Windows user home directories, external volume mounts, and current-host usernames
- Custom project rules in `.council-denylist` or `COUNCIL_DENYLIST`
- `gitleaks detect` when `gitleaks` is installed on `PATH`
