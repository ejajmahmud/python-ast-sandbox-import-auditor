"""CLI entrypoint for python-ast-sandbox-import-auditor."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import audit_python_source


def _demo_scripts() -> dict:
    return {
        "safe_math": "import math\nimport json\nprint(json.dumps({'sqrt': math.sqrt(16)}))",
        "gadget_escape": "import importlib\nm = importlib.import_module('os')\nprint(().__class__.__mro__[1].__subclasses__())",
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python-ast-sandbox-import-auditor",
        description="Statically audit Python scripts via AST before sandbox execution.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in Python AST audit scenarios")
    parser.add_argument("--input", type=str, help="Path to .py file or JSON {source}")
    args = parser.parse_args(argv)

    if args.demo:
        out = {name: audit_python_source(src).to_dict() for name, src in _demo_scripts().items()}
        print(json.dumps({"demo": True, "results": out}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <script.py> or --demo")

    try:
        raw = Path(args.input).read_text(encoding="utf-8")
        src = json.loads(raw)["source"] if args.input.endswith(".json") else raw
        rep = audit_python_source(src)
    except (OSError, KeyError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
