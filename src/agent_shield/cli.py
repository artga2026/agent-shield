import argparse
import json
import sys

from .core import audit_path, render


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="agent-shield",
        description="Audit an agent skill / instruction folder / .zip before "
                    "installing it. Local only, no network, no API keys.")
    p.add_argument("path", help="folder, SKILL.md file, or .zip to audit")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.add_argument("--report", metavar="OUT.md",
                   help="also write the Markdown report to this file")
    a = p.parse_args(argv)
    try:
        result = audit_path(a.path)
    except FileNotFoundError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    report = render(result)
    if a.report:
        with open(a.report, "w", encoding="utf-8") as fh:
            fh.write(report)
    print(json.dumps(result, ensure_ascii=False, indent=2) if a.json else report)
    return 1 if (result["counts"]["critical"] or result["counts"]["high"]) else 0


if __name__ == "__main__":
    sys.exit(main())
