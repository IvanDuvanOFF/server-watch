"""Command entry point. Collection is a separate systemd operation."""

import argparse
import sqlite3
import sys
from pathlib import Path

from . import __version__
from .config import DATABASE, GEO_DIR


def main() -> int:
    parser = argparse.ArgumentParser(description="Local SSH and UFW record dashboard")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--database", type=Path, default=DATABASE)
    parser.add_argument("--geo-dir", type=Path, default=GEO_DIR)
    parser.add_argument("--collect", action="store_true", help="run one collector cycle (service account only)")
    args = parser.parse_args()
    try:
        if args.collect:
            from .collector import collect
            return collect(args.database)
        from .ui import view
        return view(args.database, args.geo_dir)
    except KeyboardInterrupt:
        return 130
    except ImportError:
        print("server-watch: required Python dependency unavailable. Check installation.", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, RuntimeError) as error:
        print(f"server-watch: operation failed ({type(error).__name__}). Check service logs and permissions.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
