---
name: fablexastraxcarbon
description: "Run a 3-way asymmetric AI Model Council across Carbon (Gemini/Antigravity), Astra (OpenAI Codex), and Fable (Anthropic Claude) to harden plans in parallel, gate builds on SHA-256 plan locks, and inspect git diffs with fresh cross-provider sessions. Trigger on ASTRAGEN+, model council, 3-seat review, fablexastraxcarbon, or cross-provider plan/diff audit."
---

# FABLExASTRAxCARBON - 3-Way Asymmetric Model Council (ASTRAGEN+)

Single-family self-review shares blind spots. `FABLExASTRAxCARBON` coordinates three distinct model families as an asymmetric engineering council using zero external Python dependencies:

| Seat | Model Family | Primary CLI Adapter | Fallback Adapter(s) |
|---|---|---|---|
| `carbon` | Google Gemini / Antigravity | `agy` (`--mode plan --sandbox`) | `gemini` CLI -> `GEMINI_API_KEY` stdlib REST |
| `astra` | OpenAI GPT / Codex | `codex` (`exec -s read-only`) | `OPENAI_API_KEY` stdlib REST |
| `fable` | Anthropic Claude | `claude` (`--safe-mode --tools Read,Glob,Grep`) | `ANTHROPIC_API_KEY` stdlib REST |

Resolve `scripts/council.py` relative to this installed `SKILL.md` file (never relative to the target project under review), and keep all council run artifacts outside the target repository checkout.

Read [references/runtime.md](references/runtime.md) for CLI invocation flags and receipt structure, and [references/protocol.md](references/protocol.md) for arbitration rules.

## Asymmetric Role Assignment

Identify which model family hosts the current user conversation and pass it as `--chair`:
- Running in Antigravity or Gemini CLI -> `--chair carbon` (Critics: `astra` + `fable` in parallel)
- Running in Codex -> `--chair astra` (Critics: `carbon` + `fable` in parallel)
- Running in Claude Code -> `--chair fable` (Critics: `carbon` + `astra` in parallel)
- Auditing an existing standalone `PLAN.md` across all three families simultaneously -> `--all-seats` (`carbon` + `astra` + `fable` in parallel)

```bash
SKILL_DIR="$(cd "$(dirname "$0")" && pwd)"
python3 "$SKILL_DIR/scripts/council.py" doctor
python3 "$SKILL_DIR/scripts/council.py" roles --chair carbon --builder carbon
```

## Workflow Phases

### Phase 1 — Draft and Lock `PLAN.md`
1. Inspect affected code paths, callers, shared state writers, and test commands.
2. Settle only consequential open requirements with the user; resolve routine reversible details directly.
3. Write `PLAN.md` containing:
   - Concrete goal and falsifiable acceptance criteria
   - Architectural approach, trade-offs, and explicit non-goals
   - Security, timeout, and failure-recovery invariants
   - Exact verification proof command(s)

### Phase 2 — Parallel Adversarial Plan Review (`review`)
Launch the two non-chair critics (or `--all-seats`) in parallel:

```bash
python3 "$SKILL_DIR/scripts/council.py" review \
  --repo /path/to/project \
  --plan PLAN.md \
  --chair carbon \
  --out /tmp/council_plan_review.json
```

- Every reviewer operates in a read-only sandbox under **Deltas & Failure Modes Only** rules.
- `council_verdict` is `APPROVED` only when **every** active seat completes and returns `APPROVED` with zero `high` or `medium` findings.
- On `REVISE`: arbitrate each finding against repository evidence, update `PLAN.md`, write concise chair dispositions to a feedback file outside the repo, and re-run `review` (using `--resume /tmp/council_plan_review.json --feedback /tmp/dispositions.md` or a fresh round, bounded to at most 3 review rounds).
- On `BLOCKED` or failed process: inspect `<artifacts>/<seat>/stderr.txt` and report the concrete operational gap; never silently substitute a weaker seat or fabricate convergence.

### Phase 3 — Build and Fresh Cross-Provider Inspection (`build` + `inspect`)
1. Record the pre-build `HEAD` commit SHA (`git rev-parse HEAD`).
2. Verify plan lock before building:
   ```bash
   python3 "$SKILL_DIR/scripts/council.py" check \
     --repo /path/to/project \
     --plan PLAN.md \
     --approval /tmp/council_plan_review.json
   ```
3. Implement either directly in the host session or via `council.py build --approval /tmp/council_plan_review.json --proof "<test command>"` in a clean worktree.
4. Run the agreed verification test suite and `leak-scan` before final inspection:
   ```bash
   python3 "$SKILL_DIR/scripts/council.py" leak-scan --repo /path/to/project
   ```
5. Run fresh cross-provider diff inspection (`--resume` is prohibited on `inspect`):
   ```bash
   python3 "$SKILL_DIR/scripts/council.py" inspect \
     --repo /path/to/project \
     --plan PLAN.md \
     --builder carbon \
     --base <PRE_BUILD_COMMIT_SHA> \
     --out /tmp/council_diff_inspect.json
   ```
6. Render compact audit tables with `scripts/status_view.py`:
   ```bash
   python3 "$SKILL_DIR/scripts/status_view.py" /tmp/council_plan_review.json /tmp/council_diff_inspect.json --format markdown
   ```
