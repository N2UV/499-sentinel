from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return

    with env_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")

            if not key:
                continue

            if os.environ.get(key) is None:
                os.environ[key] = val


_load_dotenv(ROOT_DIR / ".env")


def main() -> None:

    parser = argparse.ArgumentParser(
        description="AI Threat Intelligence Platform HTTP server."
    )
    parser.add_argument("--host", default=os.getenv("API_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("API_PORT", "5000")))
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    from api import create_app

    app = create_app()
    print(
        f"[sentinel-api] listening on http://{args.host}:{args.port}  "
        f"(debug={args.debug})"
    )
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
