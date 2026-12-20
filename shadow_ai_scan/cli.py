from __future__ import annotations
import argparse, json, sys
from shadow_ai_scan.core import scan_directory, to_markdown, to_sarif

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="shadow-ai-scan", description="Inventory Shadow AI providers, MCP configs, and leaked API keys.")
    p.add_argument("path", default=".", nargs="?")
    p.add_argument("--allow", action="append", default=[], help="Sanctioned provider ID (repeatable).")
    p.add_argument("--format", choices=["json", "sarif", "markdown"], default="json")
    args = p.parse_args(argv)
    rep = scan_directory(args.path, sanctioned_providers=args.allow)
    if args.format == "sarif":
        print(to_sarif(rep))
    elif args.format == "markdown":
        print(to_markdown(rep))
    else:
        print(json.dumps(rep, indent=2))
    return 0 if rep["clean"] else 1

if __name__ == "__main__":
    sys.exit(main())
