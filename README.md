# FABLExASTRAxCARBON

Zero-dependency Python 3.10+ CLI and universal agent skill (`ASTRAGEN+`) for **3-way asymmetric AI Model Councils** across **Carbon** (Gemini / Antigravity), **Astra** (OpenAI Codex / GPT), and **Fable** (Anthropic Claude).

- **Sub-minute 1-paste agent install**: paste [ASTRAGEN.md](ASTRAGEN.md) (`ASTRAGEN+`) directly into Claude Code, Codex, or Antigravity (`doctor` -> sample `PLAN.md` -> live 3-seat parallel review with zero manual config edits).
- **Live 3-seat dogfood verified**: see [examples/COUNCIL_LOG.md](examples/COUNCIL_LOG.md) for sanitized timestamps, planted-bug catches across all three model families (`REVISE`), and post-hardening unanimous `APPROVED` receipts.

## Why 3-Way Asymmetric Review

When the same model plans, codes, and reviews its own diff, correlated blind spots survive into production. Two-provider loops improve recall, but single-critic blind spots still leave edge cases unchallenged.

`FABLExASTRAxCARBON` separates **Chair/Planner**, **2 Parallel Adversarial Critics** (or all 3 seats simultaneously via `--all-seats`), **Builder**, and **2 Fresh Cross-Provider Diff Inspectors** across three independent model stacks using only the Python 3.10+ standard library (`dependencies = []`).

```text
                         +------------------------+
                         |     PLAN.md (SHA-256)  |
                         |   Authored by Chair    |
                         +-----------+------------+
                                     |
                   ThreadPoolExecutor (read-only sandboxes)
                    +----------------+----------------+
                    |                                 |
                    v                                 v
        +-----------------------+         +-----------------------+
        |   Critic 1 (e.g.      |         |   Critic 2 (e.g.      |
        |   Astra / Codex CLI)  |         |   Fable / Claude CLI) |
        +-----------+-----------+         +-----------+-----------+
                    |                                 |
                    +----------------+----------------+
                                     |
                                     v
                    +---------------------------------+
                    |       council_result.json       |
                    |  APPROVED iff 0 High/Med Deltas |
                    +----------------+----------------+
                                     |
                        check (SHA-256 lock) -> build
                                     |
                                     v
                    +---------------------------------+
                    |   git diff + untracked snapshot |
                    |  2 Fresh Cross-Provider Seats   |
                    +---------------------------------+
```

## Seat Adapters & Deterministic Precedence

Each seat is a **model-family role adapter** with explicit backend binding reported by `doctor` and zero silent mid-run fallbacks:

| Council Seat | Precedence 1 (Primary CLI) | Precedence 2 (Alt CLI / REST) | Precedence 3 (Pure-Stdlib REST) |
|---|---|---|---|
| `carbon` | `agy` (`--mode plan --sandbox`) | `gemini` (`--sandbox --approval-mode plan`) | `GEMINI_API_KEY` (`generativelanguage.googleapis.com`) |
| `astra` | `codex` (`exec -s read-only --ignore-user-config`) | `OPENAI_API_KEY` (`api.openai.com`) | - |
| `fable` | `claude` (`--safe-mode --tools Read,Glob,Grep`) | `ANTHROPIC_API_KEY` (`api.anthropic.com`) | - |

## Quickstart

### Option A - `ASTRAGEN+` One-Paste Agent Bootstrap
Open [ASTRAGEN.md](ASTRAGEN.md) and paste the single `ASTRAGEN+` prompt block into Claude Code, Codex, or Antigravity.

### Option B - Terminal Quickstart

```bash
git clone https://github.com/digitalmavericks/FABLExASTRAxCARBON.git ~/.agents/skills/fablexastraxcarbon
python3 ~/.agents/skills/fablexastraxcarbon/scripts/council.py doctor
```

Run parallel adversarial plan review on any project's `PLAN.md`:

```bash
python3 ~/.agents/skills/fablexastraxcarbon/scripts/council.py review \
  --repo /path/to/your-repo \
  --plan PLAN.md \
  --chair carbon \
  --out /tmp/council_result.json
```

Verify plan SHA-256 lock and critic quorum before building, then run fresh cross-provider diff inspection after implementation:

```bash
python3 ~/.agents/skills/fablexastraxcarbon/scripts/council.py check \
  --repo /path/to/your-repo \
  --plan PLAN.md \
  --approval /tmp/council_result.json

# After implementing against pre-build commit <BASE_SHA>:
python3 ~/.agents/skills/fablexastraxcarbon/scripts/council.py inspect \
  --repo /path/to/your-repo \
  --plan PLAN.md \
  --builder carbon \
  --base <BASE_SHA> \
  --out /tmp/inspect_result.json

python3 ~/.agents/skills/fablexastraxcarbon/scripts/status_view.py \
  /tmp/council_result.json /tmp/inspect_result.json --format markdown
```

## CLI Subcommands (`scripts/council.py` / `./fablexastraxcarbon`)

- `doctor [--json] [--require-seats carbon,astra,fable]` - Verify Python `>=3.10`, `git`, optional `gitleaks`, and exact bound backend + binary version for each seat.
- `roles [--chair carbon|astra|fable|none] [--builder carbon|astra|fable|none]` - Print asymmetric role map (`chair`, `critics`, `builder`, `inspectors`).
- `review` (alias `plan-review`) - Lock `PLAN.md` SHA-256, run non-chair critics (or `--all-seats`) concurrently in read-only sandboxes, enforce **Deltas & Failure Modes Only** JSON Schema, and aggregate into `council_result.json`.
- `check --approval <council_result.json>` - Verify `APPROVED` verdict covers required non-chair critics and matches exact `PLAN.md` path and SHA-256.
- `build --approval <council_result.json> --proof "<cmd>"` - Clean-checkout guard, pre-build git baseline, delegated CLI build, independent `--proof` execution, process-group timeout cleanup, and post-build snapshot.
- `inspect --base <commit>` - Fresh-session (no `--resume`) parallel cross-provider audit of `git diff` + staged index diff + untracked/deleted/symlink snapshot manifest.
- `leak-scan [--repo .] [--json]` - Stream-scan working-tree files and full `git log --all -m -p --text` commit and merge history (plus `gitleaks` if installed) for API tokens, private keys, secret-vault URIs, hardcoded user home/volume paths, and `.council-denylist` terms.

## Structured JSON Review Schema

Every seat must emit valid JSON conforming to `REVIEW_SCHEMA`:

```json
{
  "verdict": "APPROVED | REVISE | BLOCKED",
  "summary": "Concise technical summary of findings or clean verification scope.",
  "findings": [
    {
      "id": "F1",
      "severity": "high | medium | low",
      "path": "scripts/council.py",
      "evidence": "Concrete failure mechanism, race condition, or spec mismatch.",
      "fix": "Specific code or plan correction."
    }
  ],
  "coverage": ["PLAN.md", "scripts/council.py"],
  "limitations": []
}
```

Mechanical invariants enforced by `validate_review()` and `aggregate_council_verdict()`:
- `APPROVED` with any `high` or `medium` finding is rejected as invalid.
- `REVISE` with empty `findings` is rejected.
- `BLOCKED` with empty `limitations` is rejected.
- `council_verdict` reaches `APPROVED` only when every active seat completes with `APPROVED` and zero `high`/`medium` findings.
- Any modification to `PLAN.md` during `review` or workspace files during `inspect` invalidates the run (`TOCTOU` check).

## Universal Skill Installation

Works identically across `.agents/skills`, `.claude/skills`, and `.codex/skills`:

```bash
mkdir -p ~/.agents/skills ~/.claude/skills ~/.codex/skills
git clone https://github.com/digitalmavericks/FABLExASTRAxCARBON.git ~/.agents/skills/fablexastraxcarbon
ln -snf ~/.agents/skills/fablexastraxcarbon ~/.claude/skills/fablexastraxcarbon
ln -snf ~/.agents/skills/fablexastraxcarbon ~/.codex/skills/fablexastraxcarbon
```

## Running Tests & Hygiene Checks

```bash
python3 -m unittest discover -s tests -v
python3 scripts/council.py leak-scan --repo .
```

## License & Attribution

MIT License ([LICENSE](LICENSE)). Built by operators at [AI Operator HQ](https://aioperatorhq.com) (Digital Mavericks).
