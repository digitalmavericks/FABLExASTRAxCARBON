# ASTRAGEN+ - 1-Paste Bootstrap for FABLExASTRAxCARBON

Copy the single `ASTRAGEN+` prompt block below and paste it directly into **Claude Code**, **OpenAI Codex**, or **Google Antigravity** (`agy`). Your agent will clone `FABLExASTRAxCARBON`, verify your bound seats with `doctor`, create a sample `PLAN.md` if your current folder does not already have one, and execute a live 3-seat parallel council review in one turn with zero manual edits.

```text
ASTRAGEN+ Bootstrap: Install and verify FABLExASTRAxCARBON (the zero-dependency 3-way Carbon + Astra + Fable Model Council) and run a live 3-seat plan review right now without asking me to edit config files:

1. Clone https://github.com/digitalmavericks/FABLExASTRAxCARBON.git into ~/.agents/skills/fablexastraxcarbon (or pull latest if already cloned), and link it into ~/.claude/skills/fablexastraxcarbon and ~/.codex/skills/fablexastraxcarbon when those parent skill directories exist.
2. Run `python3 ~/.agents/skills/fablexastraxcarbon/scripts/council.py doctor` and report which backend bound to Carbon, Astra, and Fable. (If fewer than 3 seats are bound on this machine, pass `--seats` with the bound seats in step 4 and tell me which optional CLI or API key would unlock the remaining seat.)
3. If `./PLAN.md` already exists in my current directory, review `./PLAN.md` in place without modifying it. If `./PLAN.md` does NOT exist yet, create a clean scratch folder `/tmp/fac-quickstart-demo`, write a 25-line sample `PLAN.md` for a webhook signature verification service (with goal, acceptance criteria, failure modes, and proof command), and target that demo `PLAN.md` so my current repository stays clean.
4. Run `python3 ~/.agents/skills/fablexastraxcarbon/scripts/council.py review --repo <TARGET_DIR> --plan <TARGET_PLAN> --all-seats --out /tmp/fac-quickstart-result.json` and `python3 ~/.agents/skills/fablexastraxcarbon/scripts/status_view.py /tmp/fac-quickstart-result.json --format markdown`.
5. Print the resulting Markdown verdict table plus the top actionable findings from `aggregated_findings`.
```
