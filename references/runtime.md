# Runtime & Adapter Reference

`scripts/council.py` requires Python 3.10+ and uses only the Python standard library (`dependencies = []`). If invoked on macOS via `/usr/bin/python3` (Python 3.9), the entrypoint automatically locates an installed Python 3.10+ interpreter (`python3.14` down to `python3.10`, including `~/.local/bin`, Homebrew, and `uv` toolchains) and re-execs cleanly.

## Seat Precedence & Hard Contracts

`doctor` probes and prints the exact bound backend and binary version (or environment-key status) for all three seats. Once a backend binds for a run, the runner **never** falls back silently to another backend mid-run.

### 1. `carbon` (3-Backend Strict Precedence)
1. **`agy` CLI** (if `agy` is on `PATH` or supplied via `--carbon-cli` / `FAC_CARBON_CLI`):
   - Review/Inspect flags: `--output-format json --json-schema <schema.json> --mode plan --sandbox --disable-slash-commands -p <prompt>`
   - Build flags: `--output-format json --mode accept-edits --disable-slash-commands -p <prompt>`
2. **`gemini` CLI** (if `agy` is absent and `gemini` is on `PATH`):
   - Review/Inspect flags: `--output-format json --sandbox --approval-mode plan --include-directories <seat_dir> -p <prompt>`
   - Build flags: `--output-format json --approval-mode auto_edit -p <prompt>`
3. **`GEMINI_API_KEY` stdlib REST** (if neither CLI is installed and `GEMINI_API_KEY` is set):
   - Endpoint: `https://generativelanguage.googleapis.com/v1beta/models/<model>:generateContent` via `x-goog-api-key` header (default model `gemini-2.5-pro`, configurable via `--carbon-model` / `FAC_CARBON_MODEL`).

### 2. `astra` (2-Backend Strict Precedence)
1. **`codex` CLI** (if `codex` is on `PATH` or supplied via `--astra-cli` / `FAC_ASTRA_CLI`):
   - Review/Inspect flags: `exec -s read-only -c approval_policy="never" --json -o <reply.txt> --skip-git-repo-check --output-schema <schema.json> --ignore-user-config -`
   - Build flags: `exec -s workspace-write -c approval_policy="never" --json -o <reply.txt> -`
   - Model selection: uses native authenticated CLI default unless overridden via `--astra-model` / `FAC_ASTRA_MODEL`; effort via `--astra-effort` / `FAC_ASTRA_EFFORT`.
2. **`OPENAI_API_KEY` stdlib REST** (if `codex` is absent and `OPENAI_API_KEY` is set):
   - Endpoint: `https://api.openai.com/v1/chat/completions` with strict `json_schema` response format (default model `o4-mini`).

### 3. `fable` (2-Backend Strict Precedence)
1. **`claude` CLI** (if `claude` is on `PATH` or supplied via `--fable-cli` / `FAC_FABLE_CLI`):
   - Review/Inspect flags: `-p --output-format json --safe-mode --strict-mcp-config --mcp-config '{"mcpServers":{}}' --tools Read,Glob,Grep --allowedTools Read,Glob,Grep --permission-mode dontAsk --no-chrome --json-schema <inline_schema>`
   - Build flags: `-p --output-format json --permission-mode acceptEdits`
2. **`ANTHROPIC_API_KEY` stdlib REST** (if `claude` is absent and `ANTHROPIC_API_KEY` is set):
   - Endpoint: `https://api.anthropic.com/v1/messages` (default model `claude-sonnet-4-6`).

## Environment Variables

| Variable | Purpose |
|---|---|
| `FAC_CHAIR` | Default chair seat (`carbon`, `astra`, `fable`, or `none`) |
| `FAC_CARBON_MODEL` / `FAC_ASTRA_MODEL` / `FAC_FABLE_MODEL` | Per-seat model override |
| `FAC_CARBON_EFFORT` / `FAC_ASTRA_EFFORT` / `FAC_FABLE_EFFORT` | Per-seat reasoning effort (`low`, `medium`, `high`, `xhigh`, `max`) |
| `FAC_CARBON_CLI` / `FAC_ASTRA_CLI` / `FAC_FABLE_CLI` | Absolute CLI binary path override |
| `COUNCIL_DENYLIST` | Comma-separated extra patterns for `leak-scan` (prefix regex patterns with `re:`) |
| `FAC_STRICT_PATH` | Set to `1` to disable `~/.local/bin` and `/opt/homebrew/bin` convenience lookup |

## Exit Codes

- `0`: Command succeeded (`doctor` all required seats bound; `review`/`inspect` all active seats returned valid structured reviews; `check` matched SHA-256; `leak-scan` found 0 hits). Note: a completed `review` with verdict `REVISE` exits `0` unless `--require-approved` is set.
- `1`: Runtime, validation, timeout, dirty-checkout, SHA-256 mismatch, or `leak-scan` failure.
- `2`: Returned when `--require-approved` is passed to `review` or `inspect` and the completed `council_verdict` is `REVISE` or `BLOCKED`.

## Artifact Layout

Every `review` or `inspect` run creates an isolated directory outside `--repo` (defaulting to the system temporary directory, e.g. `/tmp/fac-review-xxxxxxxx/`):
- `council_result.json` — Unified council verdict, plan SHA-256, snapshot hash, per-seat receipts, and severity-sorted `aggregated_findings`.
- `<seat>/prompt.txt` — Exact prompt sent to that seat.
- `<seat>/command.json` — Exact argv list or REST descriptor.
- `<seat>/schema.json` — Enforced JSON Schema.
- `<seat>/stdout.txt` and `<seat>/stderr.txt` — Raw process streams.
- `<seat>/result.json` — Per-seat receipt with PID/PGID, elapsed seconds, session UUID, and structured output.
