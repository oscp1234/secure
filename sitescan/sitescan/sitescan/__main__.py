"""Command line: python -m sitescan example.com [--html report.html] [--json report.json]"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .context import BlockedTarget
from .report import render_standalone
from .scanner import scan


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sitescan", description="Passive website security score.")
    p.add_argument("domain", help="domain or URL, e.g. example.com")
    p.add_argument("--html", metavar="FILE", help="write an HTML report")
    p.add_argument("--json", metavar="FILE", help="write raw results as JSON")
    p.add_argument("--safe-browsing-key", default=os.environ.get("GSB_API_KEY"),
                   help="Google Safe Browsing API key (or set GSB_API_KEY)")
    args = p.parse_args(argv)

    try:
        result = scan(args.domain, safe_browsing_key=args.safe_browsing_key,
                      progress=lambda m: print(f"  … {m}", file=sys.stderr))
    except (ValueError, BlockedTarget) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"\n{result.domain}: {result.score}/100 (grade {result.grade})\n")
    for f in result.problems:
        print(f"  [{f.severity.upper():8}] {f.title}  (-{f.penalty})")
    print(f"\n  {result.counts['passed']} checks passed.")

    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_standalone(result))
        print(f"  HTML report: {args.html}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, indent=2)
        print(f"  JSON: {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
