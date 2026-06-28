"""Command-line interface for CyberTactic AI.

Usage:
  python cli.py path/to/email.eml
  cat email.txt | python cli.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from detector import analyze_email


def main() -> int:
    if len(sys.argv) > 1:
        path = Path(sys.argv[1])
        raw = path.read_text(encoding="utf-8", errors="replace")
        is_eml = path.suffix.lower() == ".eml"
    else:
        raw = sys.stdin.read()
        is_eml = raw.lstrip().lower().startswith(("from:", "received:", "return-path:"))

    if not raw.strip():
        print("No input. Pass a file path or pipe email content via stdin.", file=sys.stderr)
        return 1

    report = analyze_email(raw, is_eml=is_eml)

    print(f"\n  CyberTactic AI — verdict: {report['verdict'].upper()}  "
          f"(risk {report['score']}/100, engine: {report['engine']})\n")
    if report["llm"]:
        print(f"  AI rationale: {report['llm']['rationale']}\n")
    print("  Signals:")
    if report["heuristics"]["findings"]:
        for f in report["heuristics"]["findings"]:
            print(f"   [{f['severity']:>6}] +{f['weight']:<3} {f['category']}: {f['detail']}")
    else:
        print("   (none)")
    print("\n  Full JSON below:\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
