# Council Dogfood Verification Log (FABLExASTRAxCARBON)

Sanitized receipts from live 3-seat execution across local **Carbon** (`agy`), **Astra** (`codex`), and **Fable** (`claude`) CLIs. Local filesystem roots are normalized to `<workspace>` and `<artifacts>`.

---

## 1. Adversarial Planted-Bug Inspection (`inspect --all-seats`)

- **Timestamp (UTC)**: `2026-12-10T14:22:20Z`
- **Target**: `<workspace>/scripts/council.py` against `PLAN.md` (`plan_sha256: 00e14af73d115506055127ce0ce5948409ee0c0e6bce7318a347cb0df6507648`, base commit `314e678b82a54f1131c64d1189eafffd7255d820`)
- **Planted Regressions**:
  1. `remaining_timeout()`: replaced `min(float(timeout), remaining)` with `max(float(timeout), remaining)`, inverting parent `--deadline-utc` inheritance so children could outlive an expiring deadline.
  2. `validate_review()`: weakened `any(f["severity"] in ("high", "medium") ...)` to `any(f["severity"] == "high" ...)`, allowing `APPROVED` responses carrying unresolved `medium` findings.
- **Aggregated Council Verdict**: `REVISE` (`elapsed_seconds: 236.37`)

| Receipt | Mode | Seat / Backend | CLI Version | Requested / Observed Model | Session UUID | State / Verdict | Findings (H/M/L) | Coverage | Elapsed (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `<artifacts>/planted_inspect.json#carbon` | `inspect` | `carbon` (`agy`) | `1.5.28` | `gemini-4-carbon-medium` (`medium`) / unreported | `3520bf4b-fdcc-4c92-9b6b-1dc6bb67f8c8` | `completed` / `REVISE` | `2/4/0` | `8` | `236.29` |
| `<artifacts>/planted_inspect.json#astra` | `inspect` | `astra` (`codex`) | `codex-cli 0.169.1` | `gpt-6.2-sol` (`medium`) / unreported | `01a26055-6d95-7d12-9240-4bf9683af7e5` | `completed` / `REVISE` | `2/0/0` | `3` | `33.88` |
| `<artifacts>/planted_inspect.json#fable` | `inspect` | `fable` (`claude`) | `2.1.340 (Claude Code)` | `cli-default` (`medium`) / `claude-opus-5-5` | `97e09f6a-8e07-454c-941b-3db360964d41` | `completed` / `REVISE` | `1/1/0` | `4` | `16.58` |

### Selected Caught Findings
- `[HIGH] astra:timeout-upper-bound` / `carbon:F1` / `fable:timeout-max-escapes-deadline` (`scripts/council.py`): all three seats independently flagged `max(float(timeout), remaining)` allowing child processes to escape `--deadline-utc` and `--timeout`.
- `[HIGH/MEDIUM] astra:medium-finding-approval-bypass` / `carbon:F2` / `fable:approved-with-medium-accepted` (`scripts/council.py`): all three seats independently flagged `validate_review()` accepting `APPROVED` with `medium` findings in violation of `PLAN.md` Acceptance Criterion 3.
- `[MEDIUM] carbon:F3..F6` (`scripts/council.py`): additionally surfaced executor teardown ordering on `SIGINT`, fail-closed git error propagation in `leak-scan`, `--builder none` support in `resolve_roles()`, and `gemini` CLI `--resume` guardrails.

---

## 2. Post-Hardening 3-Seat Convergence Review (`review --all-seats`)

After reverting both planted bugs and hardening subprocess isolation (`python3 -I` REST helper, redirect blocking, outbound REST leak filtering, fail-closed streaming `leak-scan` with line-anchor preservation, quorum-checked `check_approval`, and post-proof `HEAD`/`PLAN.md` verification):

- **Timestamp (UTC)**: `2026-12-10T15:06:56Z`
- **Target**: `<workspace>/PLAN.md` (`plan_sha256: f65b7f50b889dfb5440fc81dc2eb85f44a17a8ddd45fa03953a9c07a539c8591`)
- **Aggregated Council Verdict**: `APPROVED` (`0` high, `0` medium, `0` low findings; `elapsed_seconds: 60.7`)
- **Hash Lock Verification**: `python3 scripts/council.py check --repo <workspace> --plan PLAN.md --approval <artifacts>/approved_review.json` -> `Council approval matches the current PLAN.md path and SHA-256.` (`exit 0`)

| Receipt | Mode | Seat / Backend | CLI Version | Requested / Observed Model | Session UUID | State / Verdict | Findings (H/M/L) | Coverage | Elapsed (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `<artifacts>/approved_review.json#carbon` | `review` | `carbon` (`agy`) | `1.5.28` | `gemini-4-carbon-medium` (`medium`) / unreported | `78ee2a38-5007-4a5d-948d-ac4238e38c2c` | `completed` / `APPROVED` | `0/0/0` | `14` | `60.70` |
| `<artifacts>/approved_review.json#astra` | `review` | `astra` (`codex`) | `codex-cli 0.169.1` | `gpt-6.2-sol` (`medium`) / unreported | `01a26069-2c90-7023-bacc-66e5e520b848` | `completed` / `APPROVED` | `0/0/0` | `4` | `29.19` |
| `<artifacts>/approved_review.json#fable` | `review` | `fable` (`claude`) | `2.1.340 (Claude Code)` | `cli-default` (`medium`) / `claude-opus-5-5` | `6499c2e4-a615-4f36-a38c-2d0cadff7e74` | `completed` / `APPROVED` | `0/0/0` | `3` | `9.61` |
