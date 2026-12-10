#!/usr/bin/env python3
"""Unit test suite for FABLExASTRAxCARBON (stdlib unittest only)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import council, status_view  # noqa: E402


def _make_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _init_temp_git_repo(root: Path) -> Path:
    repo = root / "sample-repo"
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test Operator"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "operator@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=repo, check=True, capture_output=True)
    (repo / "PLAN.md").write_text("# Sample Plan\n\n- Goal: ship clean module.\n", encoding="utf-8")
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    subprocess.run(["git", "add", "PLAN.md", "app.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "Initial baseline"], cwd=repo, check=True, capture_output=True)
    return repo


class ReviewValidationTests(unittest.TestCase):
    def test_valid_approved_with_zero_or_low_findings(self) -> None:
        clean = {
            "verdict": "APPROVED",
            "summary": "No material defects found.",
            "findings": [
                {
                    "id": "L1",
                    "severity": "low",
                    "path": "app.py",
                    "evidence": "Docstring omitted on helper.",
                    "fix": "Add one-line docstring if desired.",
                }
            ],
            "coverage": ["PLAN.md", "app.py"],
            "limitations": [],
        }
        self.assertEqual(council.validate_review(clean)["verdict"], "APPROVED")

    def test_rejects_approved_with_medium_or_high_finding(self) -> None:
        for sev in ("medium", "high"):
            bad = {
                "verdict": "APPROVED",
                "summary": "Looks fine overall.",
                "findings": [
                    {
                        "id": "F1",
                        "severity": sev,
                        "path": "app.py",
                        "evidence": "Unhandled edge case causes crash.",
                        "fix": "Guard None input.",
                    }
                ],
                "coverage": ["PLAN.md"],
                "limitations": [],
            }
            with self.assertRaises(council.CouncilError):
                council.validate_review(bad)

    def test_rejects_revise_without_findings_and_blocked_without_limitations(self) -> None:
        with self.assertRaises(council.CouncilError):
            council.validate_review({
                "verdict": "REVISE",
                "summary": "Needs work.",
                "findings": [],
                "coverage": ["PLAN.md"],
                "limitations": [],
            })
        with self.assertRaises(council.CouncilError):
            council.validate_review({
                "verdict": "BLOCKED",
                "summary": "Cannot inspect.",
                "findings": [],
                "coverage": [],
                "limitations": [],
            })

    def test_rejects_duplicate_finding_ids_and_extra_keys(self) -> None:
        dup = {
            "verdict": "REVISE",
            "summary": "Two issues.",
            "findings": [
                {"id": "F1", "severity": "high", "path": "a.py", "evidence": "e1", "fix": "x1"},
                {"id": "F1", "severity": "low", "path": "b.py", "evidence": "e2", "fix": "x2"},
            ],
            "coverage": ["a.py"],
            "limitations": [],
        }
        with self.assertRaises(council.CouncilError):
            council.validate_review(dup)
        extra = dict(dup, findings=[dup["findings"][0]], extra_field=True)
        with self.assertRaises(council.CouncilError):
            council.validate_review(extra)


@unittest.skipIf(os.name == "nt", "POSIX mock shell/python scripts")
class CarbonPrecedenceTests(unittest.TestCase):
    def test_carbon_three_backend_precedence_agy_gemini_rest_unbound(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bindir = Path(tmp) / "bin"
            bindir.mkdir()
            agy_bin = _make_exec(bindir / "agy", "#!/bin/sh\nprintf '1.5.28\\n'\n")
            gem_bin = _make_exec(bindir / "gemini", "#!/bin/sh\nprintf '0.9.0\\n'\n")
            env_all = {"PATH": str(bindir), "GEMINI_API_KEY": "dummy_rest_value_for_precedence_test"}

            # 1. agy wins when all three are present
            res1 = council.resolve_seat_backend("carbon", env=env_all, strict_path=True)
            self.assertTrue(res1["bound"])
            self.assertEqual(res1["backend"], "agy")
            self.assertEqual(res1["version"], "1.5.28")

            # 2. gemini CLI wins when agy is absent
            agy_bin.unlink()
            res2 = council.resolve_seat_backend("carbon", env=env_all, strict_path=True)
            self.assertTrue(res2["bound"])
            self.assertEqual(res2["backend"], "gemini")
            self.assertEqual(res2["version"], "0.9.0")

            # 3. GEMINI_API_KEY REST wins when both CLIs are absent
            gem_bin.unlink()
            res3 = council.resolve_seat_backend("carbon", env=env_all, strict_path=True)
            self.assertTrue(res3["bound"])
            self.assertEqual(res3["backend"], "gemini_rest")
            self.assertEqual(res3["kind"], "rest")
            self.assertNotIn("dummy_rest_value", json.dumps(res3))

            # 4. Unbound when none exist (no fake fallback)
            res4 = council.resolve_seat_backend("carbon", env={"PATH": str(bindir)}, strict_path=True)
            self.assertFalse(res4["bound"])
            self.assertIsNone(res4["backend"])


@unittest.skipIf(os.name == "nt", "POSIX process group & mock CLI tests")
class ParallelCouncilAndGitFlowTests(unittest.TestCase):
    def _create_mock_clis(self, bindir: Path, verdicts: dict[str, dict]) -> None:
        py = sys.executable
        # Mock agy
        _make_exec(
            bindir / "agy",
            f"#!{py}\n"
            "import json, sys, uuid\n"
            "if '--version' in sys.argv:\n"
            "    print('1.5.28')\n"
            "    raise SystemExit(0)\n"
            f"resp = {json.dumps(verdicts['carbon'])}\n"
            "if '--mode' in sys.argv and sys.argv[sys.argv.index('--mode') + 1] == 'accept-edits':\n"
            "    open('built_by_carbon.txt', 'w').write('ok\\n')\n"
            "    print(json.dumps({'conversation_id': str(uuid.uuid4()), 'status': 'SUCCESS', 'response': 'Build complete and proof passed.'}))\n"
            "else:\n"
            "    print(json.dumps({'conversation_id': str(uuid.uuid4()), 'status': 'SUCCESS', 'structured_output': resp, 'response': json.dumps(resp)}))\n",
        )
        # Mock codex
        _make_exec(
            bindir / "codex",
            f"#!{py}\n"
            "import json, sys, uuid\n"
            "if '--version' in sys.argv:\n"
            "    print('codex-cli 0.169.1')\n"
            "    raise SystemExit(0)\n"
            "out_idx = sys.argv.index('-o') + 1\n"
            "reply_path = sys.argv[out_idx]\n"
            f"resp = {json.dumps(verdicts['astra'])}\n"
            "open(reply_path, 'w').write(json.dumps(resp))\n"
            "tid = str(uuid.uuid4())\n"
            "print(json.dumps({'type': 'thread.started', 'thread_id': tid}))\n"
            "print(json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 10, 'output_tokens': 10}}))\n",
        )
        # Mock claude
        _make_exec(
            bindir / "claude",
            f"#!{py}\n"
            "import json, sys, uuid\n"
            "if '--version' in sys.argv:\n"
            "    print('2.1.340 (Claude Code)')\n"
            "    raise SystemExit(0)\n"
            f"resp = {json.dumps(verdicts['fable'])}\n"
            "print(json.dumps({'type': 'result', 'subtype': 'success', 'is_error': False, 'session_id': str(uuid.uuid4()), 'structured_output': resp, 'modelUsage': {'claude-sonnet-4-6': {}}}))\n",
        )

    def test_parallel_review_plan_lock_dirty_guard_build_and_inspect(self) -> None:
        approved_payload = {
            "verdict": "APPROVED",
            "summary": "Plan and code are sound.",
            "findings": [],
            "coverage": ["PLAN.md", "app.py"],
            "limitations": [],
        }
        revise_payload = {
            "verdict": "REVISE",
            "summary": "Missing negative input guard.",
            "findings": [{
                "id": "A1",
                "severity": "high",
                "path": "app.py",
                "evidence": "Unvalidated input type causes TypeError.",
                "fix": "Validate numeric arguments.",
            }],
            "coverage": ["PLAN.md", "app.py"],
            "limitations": [],
        }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _init_temp_git_repo(root)
            bindir = root / "bin"
            bindir.mkdir()
            artifacts = root / "artifacts"
            out_revise = root / "revise_result.json"
            out_approved = root / "approved_result.json"

            # Round 1: Astra returns REVISE, Fable returns APPROVED -> aggregated REVISE
            self._create_mock_clis(bindir, {"carbon": approved_payload, "astra": revise_payload, "fable": approved_payload})
            code = council.main([
                "review", "--repo", str(repo), "--plan", "PLAN.md", "--chair", "carbon",
                "--carbon-cli", str(bindir / "agy"),
                "--astra-cli", str(bindir / "codex"),
                "--fable-cli", str(bindir / "claude"),
                "--artifacts", str(artifacts),
                "--out", str(out_revise),
            ])
            self.assertEqual(code, 0)
            rev_data = json.loads(out_revise.read_text(encoding="utf-8"))
            self.assertEqual(rev_data["council_verdict"], "REVISE")
            self.assertEqual(set(rev_data["seats"].keys()), {"astra", "fable"})
            self.assertEqual(len(rev_data["aggregated_findings"]), 1)

            # check must reject REVISE receipt
            self.assertEqual(
                council.main(["check", "--repo", str(repo), "--plan", "PLAN.md", "--approval", str(out_revise)]),
                1,
            )

            # Round 2: All 3 seats return APPROVED
            self._create_mock_clis(bindir, {"carbon": approved_payload, "astra": approved_payload, "fable": approved_payload})
            code2 = council.main([
                "review", "--repo", str(repo), "--plan", "PLAN.md", "--all-seats",
                "--carbon-cli", str(bindir / "agy"),
                "--astra-cli", str(bindir / "codex"),
                "--fable-cli", str(bindir / "claude"),
                "--artifacts", str(artifacts),
                "--out", str(out_approved),
            ])
            self.assertEqual(code2, 0)
            app_data = json.loads(out_approved.read_text(encoding="utf-8"))
            self.assertEqual(app_data["council_verdict"], "APPROVED")
            self.assertEqual(set(app_data["seats"].keys()), {"carbon", "astra", "fable"})

            # status_view renders both JSON and Markdown cleanly
            rows, err = status_view.load_receipt(out_approved)
            self.assertIsNone(err)
            self.assertEqual(len(rows), 3)
            md_table = status_view.render_markdown(rows, [])
            self.assertIn("APPROVED", md_table)

            # check passes on unmodified PLAN.md
            self.assertEqual(
                council.main(["check", "--repo", str(repo), "--plan", "PLAN.md", "--approval", str(out_approved)]),
                0,
            )

            # Mutating PLAN.md invalidates SHA-256 lock
            original_plan = (repo / "PLAN.md").read_bytes()
            (repo / "PLAN.md").write_text("# Sample Plan\n\n- Mutated after approval.\n", encoding="utf-8")
            self.assertEqual(
                council.main(["check", "--repo", str(repo), "--plan", "PLAN.md", "--approval", str(out_approved)]),
                1,
            )
            (repo / "PLAN.md").write_bytes(original_plan)

            # Dirty checkout guard rejects build when untracked file exists
            dirty_file = repo / "dirty.tmp"
            dirty_file.write_text("untracked", encoding="utf-8")
            self.assertEqual(
                council.main([
                    "build", "--repo", str(repo), "--plan", "PLAN.md",
                    "--chair", "carbon", "--builder", "carbon",
                    "--carbon-cli", str(bindir / "agy"),
                    "--approval", str(out_approved),
                    "--proof", "python3 -c 'print(1)'",
                    "--artifacts", str(artifacts),
                ]),
                1,
            )
            dirty_file.unlink()

            # Clean checkout build succeeds and records post-build snapshot
            base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo).decode().strip()
            out_build = root / "build_result.json"
            self.assertEqual(
                council.main([
                    "build", "--repo", str(repo), "--plan", "PLAN.md",
                    "--chair", "carbon", "--builder", "carbon",
                    "--carbon-cli", str(bindir / "agy"),
                    "--approval", str(out_approved),
                    "--proof", "python3 -c 'print(1)'",
                    "--artifacts", str(artifacts),
                    "--out", str(out_build),
                ]),
                0,
            )
            build_rec = json.loads(out_build.read_text(encoding="utf-8"))
            self.assertEqual(build_rec["status"], "completed")
            self.assertTrue((repo / "built_by_carbon.txt").is_file())

            # Fresh cross-provider inspect catches untracked + tracked snapshot changes
            out_inspect = root / "inspect_result.json"
            self.assertEqual(
                council.main([
                    "inspect", "--repo", str(repo), "--plan", "PLAN.md",
                    "--builder", "carbon", "--base", base_sha,
                    "--astra-cli", str(bindir / "codex"),
                    "--fable-cli", str(bindir / "claude"),
                    "--artifacts", str(artifacts),
                    "--out", str(out_inspect),
                ]),
                0,
            )
            insp_rec = json.loads(out_inspect.read_text(encoding="utf-8"))
            self.assertEqual(insp_rec["council_verdict"], "APPROVED")
            self.assertEqual(set(insp_rec["seats"].keys()), {"astra", "fable"})
            paths_in_snap = [f["path"] for f in insp_rec["snapshot"]["files"]]
            self.assertIn("built_by_carbon.txt", paths_in_snap)

    def test_snapshot_tracks_modified_deleted_untracked_and_symlink_without_staging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_temp_git_repo(Path(tmp))
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo).decode().strip()
            (repo / "app.py").unlink()
            (repo / "added.txt").write_text("hello\n", encoding="utf-8")
            os.symlink("added.txt", repo / "link.txt")
            snap = council.snapshot(repo, base)
            by_path = {entry["path"]: entry["kind"] for entry in snap["files"]}
            self.assertEqual(by_path["app.py"], "deleted")
            self.assertEqual(by_path["added.txt"], "file")
            self.assertEqual(by_path["link.txt"], "symlink")
            # Confirm git index remained untouched
            staged = subprocess.check_output(["git", "diff", "--cached", "--name-only"], cwd=repo).decode().strip()
            self.assertEqual(staged, "")

    def test_timeout_kills_entire_child_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pid_file = root / "grandchild.pid"
            script = _make_exec(
                root / "spawn_tree.py",
                f"#!{sys.executable}\n"
                "import subprocess, sys, time\n"
                f"child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                f"open({str(pid_file)!r}, 'w').write(str(child.pid))\n"
                "sys.stdout.flush()\n"
                "time.sleep(60)\n",
            )
            seat_dir = root / "seat"
            seat_dir.mkdir()
            with self.assertRaises(council.CouncilError):
                council.execute_subprocess([str(script)], "", root, seat_dir, timeout=0.8)
            self.assertTrue(pid_file.is_file())
            grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
            time.sleep(0.15)
            with self.assertRaises(ProcessLookupError):
                os.kill(grandchild_pid, 0)


class LeakScanTests(unittest.TestCase):
    def test_leak_scan_detects_working_tree_and_git_history_secrets_and_denylist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_temp_git_repo(Path(tmp))
            clean_report = council.scan_repository_leaks(repo, include_host_identity=False)
            self.assertTrue(clean_report["ok"], msg=json.dumps(clean_report))

            # Plant a token in a commit, then remove it in the next commit -> history scan must still catch it!
            fake_pat = "gh" + "p_" + ("A9b8C7d6" * 3)
            (repo / "config.ini").write_text(f"token = {fake_pat}\n", encoding="utf-8")
            subprocess.run(["git", "add", "config.ini"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "Accidental token commit"], cwd=repo, check=True, capture_output=True)
            (repo / "config.ini").unlink()
            subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "Remove config.ini"], cwd=repo, check=True, capture_output=True)

            hist_report = council.scan_repository_leaks(repo, include_host_identity=False)
            self.assertFalse(hist_report["ok"])
            self.assertTrue(any(f["source"] == "git_history" and f["rule"] == "github_pat_token" for f in hist_report["findings"]))
            # Ensure raw secret value is redacted in findings
            self.assertNotIn(fake_pat, json.dumps(hist_report))

            # Denylist term check on working tree without history
            (repo / ".council-denylist").write_text("INTERNAL_PROJECT_CODENAME\n", encoding="utf-8")
            (repo / "notes.md").write_text("Refers to INTERNAL_PROJECT_CODENAME here.\n", encoding="utf-8")
            deny_report = council.scan_repository_leaks(repo, scan_history=False, include_host_identity=False)
            self.assertFalse(deny_report["ok"])
            self.assertTrue(any(f["source"] == "working_tree" for f in deny_report["findings"]))


if __name__ == "__main__":
    unittest.main()
