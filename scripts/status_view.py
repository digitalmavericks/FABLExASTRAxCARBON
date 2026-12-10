#!/usr/bin/env python3
"""Render compact JSON or Markdown evidence tables from council_result.json and seat result.json receipts."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
import math
from pathlib import Path
import re
import uuid


STATES = {"completed", "failed", "running"}
MODES = {"review", "plan-review", "build", "inspect"}
SEATS = {"carbon", "astra", "fable"}
BACKENDS = {"agy", "gemini", "gemini_rest", "codex", "openai_rest", "claude", "anthropic_rest"}
VERDICTS = {"APPROVED", "REVISE", "BLOCKED"}
EFFORTS = {"low", "medium", "high", "xhigh", "max"}


def _model_name(value: object) -> str | None:
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", value):
        return value
    return None


def _session_uuid(value: object) -> str | None:
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        return None


def _number(value: object) -> int | float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0:
        return value
    return None


def _deadline(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value if parsed.tzinfo is not None else None
    except ValueError:
        return None


def summarize_seat(receipt: dict, source_path: str) -> dict:
    if not isinstance(receipt, dict):
        raise ValueError("invalid_receipt")
    state = receipt.get("status")
    mode = receipt.get("mode")
    seat = receipt.get("seat")
    backend = receipt.get("backend")
    if state not in STATES or mode not in MODES or seat not in SEATS or backend not in BACKENDS:
        raise ValueError("invalid_receipt")

    models = receipt.get("observed_models")
    observed = [m for m in models if _model_name(m)] if isinstance(models, list) else []
    response = receipt.get("response") if state == "completed" else None
    review = response if mode != "build" and isinstance(response, dict) else None
    verdict = review.get("verdict") if review and review.get("verdict") in VERDICTS else None
    findings = review.get("findings") if review and isinstance(review.get("findings"), list) else []
    counts = {
        sev: sum(1 for f in findings if isinstance(f, dict) and f.get("severity") == sev)
        for sev in ("high", "medium", "low")
    }
    coverage = review.get("coverage") if review and isinstance(review.get("coverage"), list) else None
    rep_limits = review.get("limitations") if review and isinstance(review.get("limitations"), list) else []
    deadline = _deadline(receipt.get("deadline_utc"))

    notes: list[str] = []
    if state == "failed":
        notes.append("Seat failed; inspect stdout.txt and stderr.txt.")
    elif state == "running":
        notes.append("Seat still marked running.")
        if deadline and datetime.fromisoformat(deadline.replace("Z", "+00:00")) < datetime.now(timezone.utc):
            notes.append("Deadline elapsed while running; reconcile child process group.")
    if mode != "build" and state == "completed" and verdict in ("REVISE", "BLOCKED"):
        notes.append(f"Seat returned {verdict} ({counts['high']}H/{counts['medium']}M/{counts['low']}L).")
    if rep_limits:
        notes.append(f"{len(rep_limits)} reported limitation(s).")
    if not observed:
        notes.append("Observed model not reported by CLI stream.")

    return {
        "receipt_path": source_path,
        "artifact_path": receipt.get("artifacts") if isinstance(receipt.get("artifacts"), str) else None,
        "mode": mode,
        "seat": seat,
        "backend": backend,
        "requested_model": _model_name(receipt.get("requested_model")),
        "requested_effort": receipt.get("requested_effort") if receipt.get("requested_effort") in EFFORTS else None,
        "observed_models": observed or None,
        "session_id": _session_uuid(receipt.get("session_id")),
        "state": state,
        "verdict": verdict,
        "findings_counts": counts if mode != "build" else None,
        "coverage_count": len(coverage) if coverage is not None else None,
        "elapsed_seconds": _number(receipt.get("elapsed_seconds")),
        "deadline_utc": deadline,
        "cost_usd": _number(receipt.get("total_cost_usd")),
        "notes": notes,
    }


def load_receipt(path: Path) -> tuple[list[dict], dict | None]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], {"receipt_path": str(path), "error": "file_not_found"}
    except (OSError, UnicodeError):
        return [], {"receipt_path": str(path), "error": "read_error"}
    except json.JSONDecodeError:
        return [], {"receipt_path": str(path), "error": "invalid_json"}

    if not isinstance(payload, dict):
        return [], {"receipt_path": str(path), "error": "invalid_receipt"}

    if isinstance(payload.get("seats"), dict) and "council_verdict" in payload:
        rows: list[dict] = []
        try:
            for seat_name, seat_rec in payload["seats"].items():
                row = summarize_seat(seat_rec, f"{path}#{seat_name}")
                row["council_verdict"] = payload.get("council_verdict")
                rows.append(row)
        except ValueError:
            return [], {"receipt_path": str(path), "error": "invalid_seat_receipt"}
        return rows, None

    try:
        row = summarize_seat(payload, str(path))
        row["council_verdict"] = row["verdict"]
        return [row], None
    except ValueError:
        return [], {"receipt_path": str(path), "error": "invalid_receipt"}


def _cell(value: object) -> str:
    text = "unknown" if value is None else str(value)
    return html.escape(text, quote=False).replace("|", "\\|").replace("\n", "<br>")


def render_markdown(rows: list[dict], errors: list[dict]) -> str:
    headers = (
        "Receipt", "Mode", "Seat / Backend", "Requested", "Observed",
        "Session", "State / Verdict", "Findings (H/M/L)", "Coverage", "Elapsed (s)", "Notes"
    )
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        fc = row["findings_counts"]
        findings_str = f"{fc['high']}/{fc['medium']}/{fc['low']}" if fc else "n/a"
        obs = ", ".join(row["observed_models"] or []) or "unreported"
        req = f"{row['requested_model'] or 'cli-default'} / {row['requested_effort'] or 'default'}"
        verdict_str = f"{row['state']} / {row['verdict'] or 'n/a'} (council={row.get('council_verdict') or 'n/a'})"
        vals = (
            row["receipt_path"],
            row["mode"],
            f"{row['seat']} ({row['backend']})",
            req,
            obs,
            row["session_id"] or "n/a",
            verdict_str,
            findings_str,
            row["coverage_count"] if row["coverage_count"] is not None else "n/a",
            row["elapsed_seconds"],
            "; ".join(row["notes"]) or "none",
        )
        lines.append("| " + " | ".join(_cell(v) for v in vals) + " |")
    if errors:
        lines += ["", "## Receipt Errors", "", "| Receipt | Error |", "| --- | --- |"]
        for err in errors:
            lines.append(f"| {_cell(err['receipt_path'])} | {_cell(err['error'])} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipts", nargs="+", type=Path, help="One or more council_result.json or seat result.json paths.")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    rows: list[dict] = []
    errors: list[dict] = []
    for path in args.receipts:
        part_rows, err = load_receipt(path)
        rows.extend(part_rows)
        if err:
            errors.append(err)
    if args.format == "markdown":
        print(render_markdown(rows, errors))
    else:
        print(json.dumps({"runs": rows, "errors": errors}, ensure_ascii=False, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
