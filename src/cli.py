import sys
from pathlib import Path
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import argparse
import json
import sys
from pathlib import Path

from src.preflight import evaluate


def main(argv=None):
    parser = argparse.ArgumentParser(description="Preflight gate for dispatch payloads")
    parser.add_argument("--draft", required=True, help="Path to draft markdown file")
    parser.add_argument("--payload", default="", help="Path to payload file (optional)")
    args = parser.parse_args(argv)

    draft_path = Path(args.draft)
    payload_path = Path(args.payload) if args.payload else None

    draft_text = draft_path.read_text(encoding="utf-8")
    payload_text = payload_path.read_text(encoding="utf-8") if payload_path and payload_path.exists() else ""

    result = evaluate(draft_text, payload_text)
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0 if result["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
